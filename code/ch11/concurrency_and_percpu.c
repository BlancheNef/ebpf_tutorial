// code/ch11/concurrency_and_percpu.c
// Chapter 11: Reproducing lost counter updates across parallel logical CPUs in Ring 0,
// then fixing them two ways: hardware `BPF_ATOMIC` (`lock +=`) vs. per-CPU
// `BPF_MAP_TYPE_PERCPU_ARRAY` lanes, with strict syscall and verdict verification.
#define _GNU_SOURCE
#include "raw_bpf.h"
#include <pthread.h>
#include <sched.h>
#include <stdbool.h>
#include <stdlib.h>

#define MAX_WORKERS     8
#define RUNS_PER_WORKER 250000U

/* Compact disassembler supporting BPF_LD_MAP_FD and BPF_ATOMIC (`lock +=`). */
static void print_ch11_prog(const struct bpf_insn *insns, size_t cnt) {
    for (size_t pc = 0; pc < cnt; pc++) {
        const struct bpf_insn *in = &insns[pc];
        if (in->code == (BPF_LD | BPF_DW | BPF_IMM) && pc + 1 < cnt) {
            printf("  %2zu: (%02x) r%u = map_fd(%d)  [2-slot BPF_LD_MAP_FD]\n",
                   pc, in->code, in->dst_reg, in->imm);
            pc += 1;
            continue;
        }
        printf("  %2zu: (%02x) ", pc, in->code);
        if (in->code == (BPF_ST | BPF_W | BPF_MEM)) {
            printf("*(u32 *)(r%u %+d) = %d\n", in->dst_reg, in->off, in->imm);
        } else if (in->code == (BPF_ALU64 | BPF_MOV | BPF_X)) {
            printf("r%u = r%u\n", in->dst_reg, in->src_reg);
        } else if (in->code == (BPF_ALU64 | BPF_MOV | BPF_K)) {
            printf("r%u = %d\n", in->dst_reg, in->imm);
        } else if (in->code == (BPF_ALU64 | BPF_ADD | BPF_K)) {
            printf("r%u += %d\n", in->dst_reg, in->imm);
        } else if (in->code == (BPF_LDX | BPF_DW | BPF_MEM)) {
            printf("r%u = *(u64 *)(r%u %+d)\n", in->dst_reg, in->src_reg, in->off);
        } else if (in->code == (BPF_STX | BPF_DW | BPF_MEM)) {
            printf("*(u64 *)(r%u %+d) = r%u\n", in->dst_reg, in->off, in->src_reg);
        } else if (in->code == (BPF_STX | BPF_DW | BPF_ATOMIC) && in->imm == BPF_ADD) {
            printf("lock *(u64 *)(r%u %+d) += r%u\n", in->dst_reg, in->off, in->src_reg);
        } else if (in->code == (BPF_JMP | BPF_JEQ | BPF_K)) {
            printf("if r%u == %d goto pc%+d  [-> %zu]\n",
                   in->dst_reg, in->imm, in->off, pc + 1 + (size_t)in->off);
        } else if (in->code == (BPF_JMP | BPF_CALL)) {
            printf("call bpf_map_lookup_elem#%d\n", in->imm);
        } else if (in->code == (BPF_JMP | BPF_EXIT)) {
            printf("exit\n");
        } else {
            printf("opcode 0x%02x\n", in->code);
        }
    }
}

//> snippet: counter-progs
/* Build an 11- or 12-slot XDP counter program:
 * - `use_atomic == false`: plain read-add-write (`r1 = [r0]; r1 += 1; [r0] = r1`)
 * - `use_atomic == true` : single atomic add (`r1 = 1; lock *(u64 *)(r0 + 0) += r1`) */
static size_t build_counter_prog(struct bpf_insn out[12], int map_fd, bool use_atomic) {
    size_t n = 0;
    out[n++] = BPF_ST_MEM(BPF_W, BPF_REG_10, -4, 0);          /*  0: key = 0 at fp-4 */
    out[n++] = BPF_MOV64_REG(BPF_REG_2, BPF_REG_10);          /*  1: r2 = fp0        */
    out[n++] = BPF_ALU64_IMM(BPF_ADD, BPF_REG_2, -4);         /*  2: r2 = fp-4       */

    struct bpf_insn ld_map[2] = { BPF_LD_MAP_FD(BPF_REG_1, map_fd) };
    out[n++] = ld_map[0];                                     /*  3: r1 = map_ptr    */
    out[n++] = ld_map[1];                                     /*  4: (wide slot 2)   */
    out[n++] = BPF_EMIT_CALL(BPF_FUNC_map_lookup_elem);       /*  5: R0 = &val / 0   */

    if (!use_atomic) {
        out[n++] = BPF_JMP_IMM(BPF_JEQ, BPF_REG_0, 0, 4);     /*  6: if !r0 -> exit  */
        out[n++] = BPF_LDX_MEM(BPF_DW, BPF_REG_1, BPF_REG_0, 0);
        out[n++] = BPF_ALU64_IMM(BPF_ADD, BPF_REG_1, 1);
        out[n++] = BPF_STX_MEM(BPF_DW, BPF_REG_0, BPF_REG_1, 0);
    } else {
        out[n++] = BPF_JMP_IMM(BPF_JEQ, BPF_REG_0, 0, 3);     /*  6: if !r0 -> exit  */
        out[n++] = BPF_MOV64_IMM(BPF_REG_1, 1);
        out[n++] = BPF_ATOMIC_OP(BPF_DW, BPF_ADD, BPF_REG_0, BPF_REG_1, 0);
    }

    out[n++] = BPF_MOV64_IMM(BPF_REG_0, XDP_PASS);
    out[n++] = BPF_EXIT_INSN();
    return n;
}
//< snippet: counter-progs

struct start_gate {
    pthread_mutex_t mu;
    pthread_cond_t  cv;
    int             ready_cnt;
    bool            go;
    bool            abort;
};

struct worker_arg {
    int                prog_fd;
    int                cpu_id;
    struct start_gate *gate;
    int                rc;
    int                saved_errno;
    uint32_t           verdict;
    uint32_t           avg_duration_ns;
};

static void *hammer_ring0_worker(void *arg) {
    struct worker_arg *w = (struct worker_arg *)arg;
    struct start_gate *g = w->gate;

    /* Pin worker thread to a known allowed logical CPU and verify affinity succeeded. */
    cpu_set_t cpuset;
    CPU_ZERO(&cpuset);
    CPU_SET(w->cpu_id, &cpuset);
    int aff_err = (sched_setaffinity(0, sizeof(cpuset), &cpuset) < 0) ? errno : 0;

    pthread_mutex_lock(&g->mu);
    g->ready_cnt++;
    pthread_cond_broadcast(&g->cv);
    while (!g->go && !g->abort) {
        pthread_cond_wait(&g->cv, &g->mu);
    }
    bool should_abort = g->abort;
    pthread_mutex_unlock(&g->mu);

    if (should_abort) {
        w->rc = -1;
        w->saved_errno = ECANCELED;
        return NULL;
    }
    if (aff_err != 0) {
        w->rc = -1;
        w->saved_errno = aff_err;
        return NULL;
    }

    uint8_t pkt[18] = {0};
    w->rc = raw_bpf_prog_test_run(w->prog_fd, pkt, sizeof(pkt), NULL, NULL,
                                  RUNS_PER_WORKER, &w->verdict, &w->avg_duration_ns);
    if (w->rc < 0) {
        w->saved_errno = errno;
    }
    return NULL;
}

static int run_parallel_benchmark(int prog_fd, const int *usable_cpus,
                                  int nworkers, uint32_t *out_avg_ns) {
    pthread_t tids[MAX_WORKERS];
    struct worker_arg args[MAX_WORKERS];
    struct start_gate gate = {
        .mu = PTHREAD_MUTEX_INITIALIZER,
        .cv = PTHREAD_COND_INITIALIZER,
        .ready_cnt = 0, .go = false, .abort = false,
    };

    int started = 0;
    int create_err = 0;
    for (int i = 0; i < nworkers; i++) {
        memset(&args[i], 0, sizeof(args[i]));
        args[i].prog_fd = prog_fd;
        args[i].cpu_id  = usable_cpus[i];
        args[i].gate    = &gate;
        create_err = pthread_create(&tids[i], NULL, hammer_ring0_worker, &args[i]);
        if (create_err != 0) {
            break;
        }
        started++;
    }

    pthread_mutex_lock(&gate.mu);
    if (create_err != 0) {
        gate.abort = true;
        pthread_cond_broadcast(&gate.cv);
    } else {
        while (gate.ready_cnt < started) {
            pthread_cond_wait(&gate.cv, &gate.mu);
        }
        gate.go = true;
        pthread_cond_broadcast(&gate.cv);
    }
    pthread_mutex_unlock(&gate.mu);

    uint64_t dur_sum = 0;
    int failed = (create_err != 0) ? -1 : 0;
    if (create_err != 0) {
        fprintf(stderr, "    [FAIL] pthread_create failed: %s\n", strerror(create_err));
    }

    for (int i = 0; i < started; i++) {
        int jerr = pthread_join(tids[i], NULL);
        if (jerr != 0) {
            fprintf(stderr, "    [FAIL] pthread_join failed: %s\n", strerror(jerr));
            failed = -1;
            continue;
        }
        if (args[i].rc < 0 || args[i].verdict != XDP_PASS) {
            fprintf(stderr,
                    "    [FAIL] Worker %d (CPU %d) test_run failed: rc=%d errno=%d (%s) verdict=%u\n",
                    i, args[i].cpu_id, args[i].rc, args[i].saved_errno,
                    strerror(args[i].saved_errno), args[i].verdict);
            failed = -1;
        }
        dur_sum += args[i].avg_duration_ns;
    }

    pthread_cond_destroy(&gate.cv);
    pthread_mutex_destroy(&gate.mu);

    if (failed < 0) {
        return -1;
    }
    *out_avg_ns = (uint32_t)(dur_sum / (uint64_t)nworkers);
    return 0;
}

static int collect_usable_cpus(int out_cpus[MAX_WORKERS], int *out_total_allowed) {
    cpu_set_t allowed;
    CPU_ZERO(&allowed);
    if (sched_getaffinity(0, sizeof(allowed), &allowed) < 0) {
        return -1;
    }
    int total = 0;
    int picked = 0;
    for (int cpu = 0; cpu < CPU_SETSIZE; cpu++) {
        if (CPU_ISSET(cpu, &allowed)) {
            total++;
            if (picked < MAX_WORKERS) {
                out_cpus[picked++] = cpu;
            }
        }
    }
    *out_total_allowed = total;
    return picked;
}

int main(void) {
    printf("=== Crafting eBPF Ch11: Multi-Core Races, BPF_ATOMIC & Per-CPU Maps ===\n\n");

    struct bpf_insn plain_preview[12], atomic_preview[12];
    size_t plain_cnt  = build_counter_prog(plain_preview, 3, false);
    size_t atomic_cnt = build_counter_prog(atomic_preview, 3, true);

    printf("[1] Plain Read-Add-Write Bytecode (%zu slots — safe ONLY on Per-CPU Maps!):\n",
           plain_cnt);
    print_ch11_prog(plain_preview, plain_cnt);

    printf("\n[2] Atomic `BPF_ATOMIC_OP` Bytecode (%zu slots — hardware `lock +=`):\n",
           atomic_cnt);
    print_ch11_prog(atomic_preview, atomic_cnt);

    int possible_cpus = raw_bpf_num_possible_cpus();
    int usable_cpus[MAX_WORKERS];
    int allowed_cpus = 0;
    int nworkers = collect_usable_cpus(usable_cpus, &allowed_cpus);
    if (possible_cpus <= 0 || nworkers <= 0) {
        fprintf(stderr, "\n[FAIL] Failed to query possible (%d) or allowed (%d) CPUs.\n",
                possible_cpus, allowed_cpus);
        return 1;
    }

    printf("\n    Host topology: %d allowed logical CPUs, %d possible CPU slots (/sys/.../possible)\n",
           allowed_cpus, possible_cpus);

    if (nworkers < 2) {
        printf("\n[3] Multi-core contention benchmark: SKIP (need >= 2 allowed CPUs, got %d).\n",
               allowed_cpus);
        return 0;
    }

    int shared_map_fd = raw_bpf_map_create(BPF_MAP_TYPE_ARRAY,
                                           sizeof(uint32_t), sizeof(uint64_t),
                                           1, "shared_cnt");
    if (shared_map_fd < 0) {
        if (errno == EPERM) {
            printf("\n[3] Live Ring 0 multi-core experiments: SKIP (%s).\n", strerror(errno));
            printf("    -> Run `sudo ./code/ch11/concurrency_and_percpu` to pit %d logical CPUs "
                   "against shared ARRAY, BPF_ATOMIC, and PERCPU_ARRAY!\n", nworkers);
            return 0;
        }
        fprintf(stderr, "\n[3] [FAIL] BPF_MAP_CREATE(ARRAY) failed: %s\n", strerror(errno));
        return 1;
    }

    const uint64_t expected = (uint64_t)nworkers * RUNS_PER_WORKER;
    uint32_t key0 = 0;
    uint64_t zero = 0;
    char log_buf[16384];
    int exit_code = 1;
    int race_fd = -1, atomic_fd = -1, percpu_map_fd = -1, percpu_prog_fd = -1;
    uint64_t *lanes = NULL;

    /* --- Experiment A: Plain Read-Add-Write on Shared BPF_MAP_TYPE_ARRAY --- */
    struct bpf_insn race_insns[12];
    size_t race_cnt = build_counter_prog(race_insns, shared_map_fd, false);
    race_fd = raw_bpf_prog_load(BPF_PROG_TYPE_XDP, race_insns, (uint32_t)race_cnt,
                                "ch11_race", 0, NULL, 0);
    if (race_fd < 0) {
        fprintf(stderr, "[3] [FAIL] BPF_PROG_LOAD(ch11_race) failed: %s\n", strerror(errno));
        goto cleanup;
    }
    if (raw_bpf_map_update_elem(shared_map_fd, &key0, &zero, BPF_ANY) < 0) {
        fprintf(stderr, "[3] [FAIL] map reset failed: %s\n", strerror(errno));
        goto cleanup;
    }

    uint32_t race_ns = 0;
    printf("\n[3] Experiment A — Plain Read-Add-Write on Shared ARRAY (%d CPUs x %u runs):\n",
           nworkers, RUNS_PER_WORKER);
    if (run_parallel_benchmark(race_fd, usable_cpus, nworkers, &race_ns) < 0) {
        goto cleanup;
    }
    uint64_t race_total = 0;
    if (raw_bpf_map_lookup_elem(shared_map_fd, &key0, &race_total) < 0 ||
        race_total > expected) {
        fprintf(stderr, "    [FAIL] invalid shared ARRAY lookup after Experiment A\n");
        goto cleanup;
    }
    printf("    Expected packets : %llu\n", (unsigned long long)expected);
    printf("    Recorded packets : %llu  (LOST %llu updates -- %.1f%% lost!)\n",
           (unsigned long long)race_total,
           (unsigned long long)(expected - race_total),
           100.0 * (double)(expected - race_total) / (double)expected);
    printf("    Mean worker time : %u ns/run\n", race_ns);
    close(race_fd);
    race_fd = -1;

    /* --- Experiment B: BPF_ATOMIC (`lock +=`) on Shared BPF_MAP_TYPE_ARRAY --- */
    struct bpf_insn atomic_insns[12];
    size_t atom_cnt = build_counter_prog(atomic_insns, shared_map_fd, true);
    atomic_fd = raw_bpf_prog_load(BPF_PROG_TYPE_XDP, atomic_insns, (uint32_t)atom_cnt,
                                  "ch11_atomic", 2, log_buf, sizeof(log_buf));
    if (atomic_fd < 0) {
        fprintf(stderr, "[4] [FAIL] BPF_PROG_LOAD(ch11_atomic) failed: %s\n", strerror(errno));
        goto cleanup;
    }
    if (raw_bpf_map_update_elem(shared_map_fd, &key0, &zero, BPF_ANY) < 0) {
        fprintf(stderr, "[4] [FAIL] map reset failed: %s\n", strerror(errno));
        goto cleanup;
    }

    uint32_t atomic_ns = 0;
    printf("\n[4] Experiment B — `BPF_ATOMIC` (`lock +=`) on Shared ARRAY:\n");
    if (run_parallel_benchmark(atomic_fd, usable_cpus, nworkers, &atomic_ns) < 0) {
        goto cleanup;
    }
    uint64_t atomic_total = 0;
    if (raw_bpf_map_lookup_elem(shared_map_fd, &key0, &atomic_total) < 0) {
        fprintf(stderr, "    [FAIL] lookup failed: %s\n", strerror(errno));
        goto cleanup;
    }
    const char *lock_line = strstr(log_buf, "8: (db) lock");
    if (lock_line) {
        const char *eol = strchr(lock_line, '\n');
        printf("    Verifier log     : %.*s\n", (int)(eol ? eol - lock_line : 72), lock_line);
    }
    printf("    Expected packets : %llu\n", (unsigned long long)expected);
    printf("    Recorded packets : %llu  (LOST %llu updates!)\n",
           (unsigned long long)atomic_total,
           (unsigned long long)(expected - atomic_total));
    printf("    Mean worker time : %u ns/run  (contended atomic `lock +=` across %d CPUs)\n",
           atomic_ns, nworkers);
    if (atomic_total != expected) {
        fprintf(stderr, "    [FAIL] BPF_ATOMIC count mismatch (%llu != %llu)\n",
                (unsigned long long)atomic_total, (unsigned long long)expected);
        goto cleanup;
    }
    close(atomic_fd);
    atomic_fd = -1;
    close(shared_map_fd);
    shared_map_fd = -1;

    /* --- Experiment C: Plain Read-Add-Write on BPF_MAP_TYPE_PERCPU_ARRAY --- */
    //> snippet: percpu-map-sum
    percpu_map_fd = raw_bpf_map_create(BPF_MAP_TYPE_PERCPU_ARRAY,
                                       sizeof(uint32_t), sizeof(uint64_t),
                                       1, "percpu_cnt");
    if (percpu_map_fd < 0) {
        fprintf(stderr, "[5] [FAIL] BPF_MAP_CREATE(PERCPU_ARRAY) failed: %s\n", strerror(errno));
        goto cleanup;
    }

    struct bpf_insn percpu_insns[12];
    size_t percpu_cnt = build_counter_prog(percpu_insns, percpu_map_fd, false);
    percpu_prog_fd = raw_bpf_prog_load(BPF_PROG_TYPE_XDP, percpu_insns,
                                       (uint32_t)percpu_cnt, "ch11_percpu",
                                       0, NULL, 0);
    if (percpu_prog_fd < 0) {
        fprintf(stderr, "[5] [FAIL] BPF_PROG_LOAD(ch11_percpu) failed: %s\n", strerror(errno));
        goto cleanup;
    }

    uint32_t percpu_ns = 0;
    printf("\n[5] Experiment C — Plain Read-Add-Write on `BPF_MAP_TYPE_PERCPU_ARRAY`:\n");
    if (run_parallel_benchmark(percpu_prog_fd, usable_cpus, nworkers, &percpu_ns) < 0) {
        goto cleanup;
    }

    /* All workers have joined; allocate one 8-byte slot per POSSIBLE CPU and sum! */
    lanes = calloc((size_t)possible_cpus, sizeof(uint64_t));
    if (!lanes || raw_bpf_map_lookup_elem(percpu_map_fd, &key0, lanes) < 0) {
        fprintf(stderr, "    [FAIL] PERCPU_ARRAY lookup failed: %s\n", strerror(errno));
        goto cleanup;
    }

    uint64_t percpu_total = 0;
    for (int cpu = 0; cpu < possible_cpus; cpu++) {
        percpu_total += lanes[cpu];
    }
    //< snippet: percpu-map-sum

    printf("    Expected packets : %llu\n", (unsigned long long)expected);
    printf("    Summed across %2d CPU lanes: %llu  (LOST %llu updates!)\n",
           possible_cpus, (unsigned long long)percpu_total,
           (unsigned long long)(expected - percpu_total));
    printf("    Mean worker time : %u ns/run  (per-CPU lanes, post-join sum: PASS)\n",
           percpu_ns);
    printf("    Per-CPU lane breakdown:\n      ");
    for (int cpu = 0; cpu < possible_cpus; cpu++) {
        printf("CPU%-2d=%llu%s", cpu, (unsigned long long)lanes[cpu],
               (cpu + 1 == possible_cpus) ? "\n" : ((cpu % 4 == 3) ? "\n      " : "  "));
    }
    if (percpu_total != expected) {
        fprintf(stderr, "    [FAIL] PERCPU_ARRAY count mismatch (%llu != %llu)\n",
                (unsigned long long)percpu_total, (unsigned long long)expected);
        goto cleanup;
    }

    exit_code = 0;

cleanup:
    free(lanes);
    if (race_fd >= 0) close(race_fd);
    if (atomic_fd >= 0) close(atomic_fd);
    if (shared_map_fd >= 0) close(shared_map_fd);
    if (percpu_prog_fd >= 0) close(percpu_prog_fd);
    if (percpu_map_fd >= 0) close(percpu_map_fd);
    return exit_code;
}
