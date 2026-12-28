// code/ch11/concurrency_and_percpu.c
// Chapter 11: Reproducing lost counter updates across parallel CPU cores in Ring 0,
// then fixing them two ways: hardware `BPF_ATOMIC` (`lock +=`) vs. lock-free
// `BPF_MAP_TYPE_PERCPU_ARRAY` lanes pinned per CPU core.
#define _GNU_SOURCE
#include "raw_bpf.h"
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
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

struct worker_arg {
    int prog_fd;
    int cpu_id;
    atomic_int *ready_cnt;
    atomic_bool *start_flag;
    uint32_t avg_duration_ns;
};

static void *hammer_ring0_worker(void *arg) {
    struct worker_arg *w = (struct worker_arg *)arg;

    /* Pin each worker thread to its own CPU core so runs collide simultaneously! */
    cpu_set_t cpuset;
    CPU_ZERO(&cpuset);
    CPU_SET(w->cpu_id, &cpuset);
    (void)sched_setaffinity(0, sizeof(cpuset), &cpuset);

    uint8_t pkt[18] = {0};
    uint32_t verdict = 0;

    /* Spin at a start barrier so all cores enter Ring 0 at the exact same instant. */
    atomic_fetch_add(w->ready_cnt, 1);
    while (!atomic_load(w->start_flag)) {
        /* busy-wait barrier */
    }

    raw_bpf_prog_test_run(w->prog_fd, pkt, sizeof(pkt), NULL, NULL,
                          RUNS_PER_WORKER, &verdict, &w->avg_duration_ns);
    return NULL;
}

static uint32_t run_parallel_benchmark(int prog_fd, int nworkers) {
    pthread_t tids[MAX_WORKERS];
    struct worker_arg args[MAX_WORKERS];
    atomic_int ready_cnt = 0;
    atomic_bool start_flag = false;

    for (int i = 0; i < nworkers; i++) {
        args[i].prog_fd         = prog_fd;
        args[i].cpu_id          = i;
        args[i].ready_cnt       = &ready_cnt;
        args[i].start_flag      = &start_flag;
        args[i].avg_duration_ns = 0;
        pthread_create(&tids[i], NULL, hammer_ring0_worker, &args[i]);
    }

    while (atomic_load(&ready_cnt) < nworkers) {
        /* wait until all workers are pinned and ready */
    }
    atomic_store(&start_flag, true);

    uint64_t dur_sum = 0;
    for (int i = 0; i < nworkers; i++) {
        pthread_join(tids[i], NULL);
        dur_sum += args[i].avg_duration_ns;
    }
    return (uint32_t)(dur_sum / (uint64_t)nworkers);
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
    long online_cpus  = sysconf(_SC_NPROCESSORS_ONLN);
    if (possible_cpus <= 0 || online_cpus <= 0) {
        fprintf(stderr, "Failed to query host CPU counts.\n");
        return 1;
    }
    int nworkers = (int)(online_cpus > MAX_WORKERS ? MAX_WORKERS : online_cpus);
    if (nworkers < 1) nworkers = 1;

    printf("\n    Host topology: %ld online CPUs, %d possible CPU slots (/sys/.../possible)\n",
           online_cpus, possible_cpus);

    int shared_map_fd = raw_bpf_map_create(BPF_MAP_TYPE_ARRAY,
                                           sizeof(uint32_t), sizeof(uint64_t),
                                           1, "shared_cnt");
    if (shared_map_fd < 0) {
        printf("\n[3] Live Ring 0 multi-core experiments skipped (%s).\n", strerror(errno));
        if (errno == EPERM) {
            printf("    -> Run `sudo ./code/ch11/concurrency_and_percpu` to pit %d CPU cores "
                   "against shared ARRAY, BPF_ATOMIC, and PERCPU_ARRAY!\n", nworkers);
        }
        return 0;
    }

    const uint64_t expected = (uint64_t)nworkers * RUNS_PER_WORKER;
    uint32_t key0 = 0;
    uint64_t zero = 0;
    char log_buf[16384];

    /* --- Experiment A: Plain Read-Add-Write on Shared BPF_MAP_TYPE_ARRAY --- */
    struct bpf_insn race_insns[12];
    size_t race_cnt = build_counter_prog(race_insns, shared_map_fd, false);
    int race_fd = raw_bpf_prog_load(BPF_PROG_TYPE_XDP, race_insns, (uint32_t)race_cnt,
                                    "ch11_race", 0, NULL, 0);

    raw_bpf_map_update_elem(shared_map_fd, &key0, &zero, BPF_ANY);
    uint32_t race_ns = run_parallel_benchmark(race_fd, nworkers);
    uint64_t race_total = 0;
    raw_bpf_map_lookup_elem(shared_map_fd, &key0, &race_total);

    printf("\n[3] Experiment A — Plain Read-Add-Write on Shared ARRAY (%d cores x %u runs):\n",
           nworkers, RUNS_PER_WORKER);
    printf("    Expected packets : %llu\n", (unsigned long long)expected);
    printf("    Recorded packets : %llu  (LOST %llu updates -- %.1f%% lost!)\n",
           (unsigned long long)race_total,
           (unsigned long long)(expected - race_total),
           expected > race_total
               ? 100.0 * (double)(expected - race_total) / (double)expected
               : 0.0);
    printf("    Avg Ring 0 time  : %u ns/run\n", race_ns);
    close(race_fd);

    /* --- Experiment B: BPF_ATOMIC (`lock +=`) on Shared BPF_MAP_TYPE_ARRAY --- */
    struct bpf_insn atomic_insns[12];
    size_t atom_cnt = build_counter_prog(atomic_insns, shared_map_fd, true);
    int atomic_fd = raw_bpf_prog_load(BPF_PROG_TYPE_XDP, atomic_insns, (uint32_t)atom_cnt,
                                      "ch11_atomic", 2, log_buf, sizeof(log_buf));

    raw_bpf_map_update_elem(shared_map_fd, &key0, &zero, BPF_ANY);
    uint32_t atomic_ns = run_parallel_benchmark(atomic_fd, nworkers);
    uint64_t atomic_total = 0;
    raw_bpf_map_lookup_elem(shared_map_fd, &key0, &atomic_total);

    printf("\n[4] Experiment B — `BPF_ATOMIC` (`lock +=`) on Shared ARRAY:\n");
    const char *lock_line = strstr(log_buf, "8: (db) lock");
    if (lock_line) {
        const char *eol = strchr(lock_line, '\n');
        printf("    Verifier log     : %.*s\n", (int)(eol ? eol - lock_line : 72), lock_line);
    }
    printf("    Expected packets : %llu\n", (unsigned long long)expected);
    printf("    Recorded packets : %llu  (LOST %llu updates!)\n",
           (unsigned long long)atomic_total,
           (unsigned long long)(expected - atomic_total));
    printf("    Avg Ring 0 time  : %u ns/run  (cache-line lock contention across %d cores)\n",
           atomic_ns, nworkers);
    close(atomic_fd);
    close(shared_map_fd);

    /* --- Experiment C: Plain Read-Add-Write on BPF_MAP_TYPE_PERCPU_ARRAY --- */
    //> snippet: percpu-map-sum
    int percpu_map_fd = raw_bpf_map_create(BPF_MAP_TYPE_PERCPU_ARRAY,
                                           sizeof(uint32_t), sizeof(uint64_t),
                                           1, "percpu_cnt");

    struct bpf_insn percpu_insns[12];
    size_t percpu_cnt = build_counter_prog(percpu_insns, percpu_map_fd, false);
    int percpu_prog_fd = raw_bpf_prog_load(BPF_PROG_TYPE_XDP, percpu_insns,
                                           (uint32_t)percpu_cnt, "ch11_percpu",
                                           0, NULL, 0);

    uint32_t percpu_ns = run_parallel_benchmark(percpu_prog_fd, nworkers);

    /* User Space allocates one 8-byte-aligned slot per POSSIBLE CPU and sums them! */
    uint64_t *lanes = calloc((size_t)possible_cpus, sizeof(uint64_t));
    raw_bpf_map_lookup_elem(percpu_map_fd, &key0, lanes);

    uint64_t percpu_total = 0;
    for (int cpu = 0; cpu < possible_cpus; cpu++) {
        percpu_total += lanes[cpu];
    }
    //< snippet: percpu-map-sum

    printf("\n[5] Experiment C — Plain Read-Add-Write on `BPF_MAP_TYPE_PERCPU_ARRAY`:\n");
    printf("    Expected packets : %llu\n", (unsigned long long)expected);
    printf("    Summed across %2d CPU lanes: %llu  (LOST %llu updates!)\n",
           possible_cpus, (unsigned long long)percpu_total,
           (unsigned long long)(expected - percpu_total));
    printf("    Avg Ring 0 time  : %u ns/run  (zero lock traffic, private L1 cache lane!)\n",
           percpu_ns);
    printf("    Per-CPU lane breakdown:\n      ");
    for (int cpu = 0; cpu < possible_cpus; cpu++) {
        printf("CPU%-2d=%llu%s", cpu, (unsigned long long)lanes[cpu],
               (cpu + 1 == possible_cpus) ? "\n" : ((cpu % 4 == 3) ? "\n      " : "  "));
    }

    free(lanes);
    close(percpu_prog_fd);
    close(percpu_map_fd);
    return 0;
}
