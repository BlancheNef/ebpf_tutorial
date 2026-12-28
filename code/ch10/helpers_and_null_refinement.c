// code/ch10/helpers_and_null_refinement.c
// Chapter 10: Calling kernel helpers from hand-crafted bytecode, caller-saved
// register clobbering (R1..R5 vs. callee-saved R6), and flow-sensitive null-check
// refinement (`map_value_or_null` -> `map_value`) in an end-to-end XDP stats Map.
#define _GNU_SOURCE
#include "raw_bpf.h"
#include <stdio.h>

/* Shared 16-byte value stored inside our 'xdp_stats' Map. */
struct xdp_stats {
    uint64_t packets;      /* offset +0: total valid packets (>= 15 bytes) */
    uint64_t payload_sum;  /* offset +8: sum of payload byte pkt[14]       */
};

#include <string.h>

/* Compact disassembler supporting 2-slot LD_IMM64 / BPF_LD_MAP_FD and helper names. */
static void print_ch10_prog(const struct bpf_insn *insns, size_t cnt) {
    static const char *const sz_str[4] = {
        [BPF_W >> 3] = "u32", [BPF_H >> 3] = "u16",
        [BPF_B >> 3] = "u8",  [BPF_DW >> 3] = "u64",
    };
    for (size_t pc = 0; pc < cnt; pc++) {
        const struct bpf_insn *in = &insns[pc];
        uint8_t cls = BPF_CLASS(in->code);

        if (in->code == (BPF_LD | BPF_DW | BPF_IMM) && pc + 1 < cnt) {
            if (in->src_reg == BPF_PSEUDO_MAP_FD) {
                printf("  %2zu: (%02x) r%u = map_fd(%d)  [2-slot BPF_LD_MAP_FD]\n",
                       pc, in->code, in->dst_reg, in->imm);
            } else {
                uint64_t v = ((uint64_t)(uint32_t)insns[pc + 1].imm << 32) |
                             (uint32_t)in->imm;
                printf("  %2zu: (%02x) r%u = 0x%llx ll\n",
                       pc, in->code, in->dst_reg, (unsigned long long)v);
            }
            pc += 1; /* skip companion slot */
            continue;
        }

        printf("  %2zu: (%02x) ", pc, in->code);
        if (cls == BPF_LDX) {
            printf("r%u = *(%s *)(r%u %+d)\n",
                   in->dst_reg, sz_str[BPF_SIZE(in->code) >> 3], in->src_reg, in->off);
        } else if (cls == BPF_STX) {
            printf("*(%s *)(r%u %+d) = r%u\n",
                   sz_str[BPF_SIZE(in->code) >> 3], in->dst_reg, in->off, in->src_reg);
        } else if (cls == BPF_ST) {
            printf("*(%s *)(r%u %+d) = %d\n",
                   sz_str[BPF_SIZE(in->code) >> 3], in->dst_reg, in->off, in->imm);
        } else if (in->code == (BPF_ALU64 | BPF_MOV | BPF_X)) {
            printf("r%u = r%u\n", in->dst_reg, in->src_reg);
        } else if (in->code == (BPF_ALU64 | BPF_MOV | BPF_K)) {
            printf("r%u = %d\n", in->dst_reg, in->imm);
        } else if (in->code == (BPF_ALU64 | BPF_ADD | BPF_K)) {
            printf("r%u += %d\n", in->dst_reg, in->imm);
        } else if (in->code == (BPF_ALU64 | BPF_ADD | BPF_X)) {
            printf("r%u += r%u\n", in->dst_reg, in->src_reg);
        } else if (in->code == (BPF_JMP | BPF_JGT | BPF_X)) {
            printf("if r%u > r%u goto pc%+d  [-> %zu]\n",
                   in->dst_reg, in->src_reg, in->off, pc + 1 + (size_t)in->off);
        } else if (in->code == (BPF_JMP | BPF_JEQ | BPF_K)) {
            printf("if r%u == %d goto pc%+d  [-> %zu]\n",
                   in->dst_reg, in->imm, in->off, pc + 1 + (size_t)in->off);
        } else if (in->code == (BPF_JMP | BPF_JA)) {
            printf("goto pc%+d  [-> %zu]\n", in->off, pc + 1 + (size_t)in->off);
        } else if (in->code == (BPF_JMP | BPF_CALL)) {
            const char *name = (in->imm == BPF_FUNC_map_lookup_elem)
                                   ? "bpf_map_lookup_elem"
                               : (in->imm == BPF_FUNC_ktime_get_ns)
                                   ? "bpf_ktime_get_ns"
                                   : "helper";
            printf("call %s#%d\n", name, in->imm);
        } else if (in->code == (BPF_JMP | BPF_EXIT)) {
            printf("exit\n");
        } else {
            printf("opcode 0x%02x\n", in->code);
        }
    }
}

/* Pitfall B program: lookup key 0, then read [r0 + 0] with NO `if r0 == 0` check. */
static void build_no_null_check_prog(struct bpf_insn out[9], int map_fd) {
    const struct bpf_insn prog[9] = {
        /*  0  */ BPF_ST_MEM(BPF_W, BPF_REG_10, -4, 0),
        /*  1  */ BPF_MOV64_REG(BPF_REG_2, BPF_REG_10),
        /*  2  */ BPF_ALU64_IMM(BPF_ADD, BPF_REG_2, -4),
        /* 3,4 */ BPF_LD_MAP_FD(BPF_REG_1, map_fd),
        /*  5  */ BPF_EMIT_CALL(BPF_FUNC_map_lookup_elem),
        /*  6  */ BPF_LDX_MEM(BPF_DW, BPF_REG_1, BPF_REG_0, 0), /* BUG: no null check! */
        /*  7  */ BPF_MOV64_IMM(BPF_REG_0, XDP_PASS),
        /*  8  */ BPF_EXIT_INSN(),
    };
    memcpy(out, prog, sizeof(prog));
}

/* Build our 23-slot verified XDP telemetry program bound to `map_fd`. */
static void build_xdp_stats_prog(struct bpf_insn out[23], int map_fd) {
    //> snippet: xdp-map-counter-prog
    const struct bpf_insn prog[23] = {
        /* 1. Bounds-check packet length >= 15 bytes (14B Eth + pkt[14]). */
        /*  0 */ BPF_LDX_MEM(BPF_W, BPF_REG_2, BPF_REG_1,
                             offsetof(struct xdp_md, data)),
        /*  1 */ BPF_LDX_MEM(BPF_W, BPF_REG_3, BPF_REG_1,
                             offsetof(struct xdp_md, data_end)),
        /*  2 */ BPF_MOV64_REG(BPF_REG_4, BPF_REG_2),
        /*  3 */ BPF_ALU64_IMM(BPF_ADD, BPF_REG_4, 15),
        /*  4 */ BPF_JMP_REG(BPF_JGT, BPF_REG_4, BPF_REG_3, 16), /* -> 21 (DROP) */

        /* 2. Save pkt[14] in callee-saved R6 BEFORE call wipes R1..R5! */
        /*  5 */ BPF_LDX_MEM(BPF_B, BPF_REG_6, BPF_REG_2, 14),

        /* 3. Prepare helper args: R2 = &key (fp - 4), R1 = map_ptr. */
        /*  6 */ BPF_ST_MEM(BPF_W, BPF_REG_10, -4, 0),
        /*  7 */ BPF_MOV64_REG(BPF_REG_2, BPF_REG_10),
        /*  8 */ BPF_ALU64_IMM(BPF_ADD, BPF_REG_2, -4),
        /*9,10*/ BPF_LD_MAP_FD(BPF_REG_1, map_fd),
        /* 11 */ BPF_EMIT_CALL(BPF_FUNC_map_lookup_elem),

        /* 4. Null-check R0: refines `map_value_or_null` -> `map_value`! */
        /* 12 */ BPF_JMP_IMM(BPF_JEQ, BPF_REG_0, 0, 9),          /* -> 22 (EXIT) */

        /* 5. Safely update stats->packets (+0) and stats->payload_sum (+8). */
        /* 13 */ BPF_LDX_MEM(BPF_DW, BPF_REG_1, BPF_REG_0, 0),
        /* 14 */ BPF_ALU64_IMM(BPF_ADD, BPF_REG_1, 1),
        /* 15 */ BPF_STX_MEM(BPF_DW, BPF_REG_0, BPF_REG_1, 0),
        /* 16 */ BPF_LDX_MEM(BPF_DW, BPF_REG_1, BPF_REG_0, 8),
        /* 17 */ BPF_ALU64_REG(BPF_ADD, BPF_REG_1, BPF_REG_6),
        /* 18 */ BPF_STX_MEM(BPF_DW, BPF_REG_0, BPF_REG_1, 8),
        /* 19 */ BPF_MOV64_IMM(BPF_REG_0, XDP_PASS),
        /* 20 */ BPF_JMP_A(1),                                   /* -> 22 (EXIT) */
        /* 21 */ BPF_MOV64_IMM(BPF_REG_0, XDP_DROP),
        /* 22 */ BPF_EXIT_INSN(),
    };
    //< snippet: xdp-map-counter-prog
    memcpy(out, prog, sizeof(prog));
}

int main(void) {
    printf("=== Crafting eBPF Ch10: Calling Helpers & Null-Check Refinement ===\n\n");

    struct bpf_insn preview[23];
    build_xdp_stats_prog(preview, 3);
    printf("[1] Disassembly of Our 23-Slot XDP Map Telemetry Program:\n");
    print_ch10_prog(preview, 23);

    /* Create our 4-bucket Hash Map ('xdp_stats') holding 16-byte counter structs. */
    int map_fd = raw_bpf_map_create(BPF_MAP_TYPE_HASH,
                                    sizeof(uint32_t), sizeof(struct xdp_stats),
                                    4, "xdp_stats");
    if (map_fd < 0) {
        printf("\n[2] Live Ring 0 helper experiments skipped (%s).\n", strerror(errno));
        if (errno == EPERM) {
            printf("    -> Run `sudo ./code/ch10/helpers_and_null_refinement` to watch "
                   "R1..R5 clobbering, null refinement, and live XDP->Map telemetry!\n");
        }
        return 0;
    }

    /* User Space seeds key 0 with zeroed counters (a Hash Map starts empty). */
    uint32_t seed_key = 0;
    struct xdp_stats seed_val = {0, 0};
    raw_bpf_map_update_elem(map_fd, &seed_key, &seed_val, BPF_ANY);

    char log_buf[16384];

    //> snippet: helper-pitfalls
    /* Pitfall A: Save 99 in caller-saved R4 across `call` -> `R4 !read_ok`! */
    const struct bpf_insn clobber_prog[] = {
        /* 0 */ BPF_MOV64_IMM(BPF_REG_4, 99),
        /* 1 */ BPF_EMIT_CALL(BPF_FUNC_ktime_get_ns),
        /* 2 */ BPF_ALU64_REG(BPF_ADD, BPF_REG_0, BPF_REG_4),
        /* 3 */ BPF_EXIT_INSN(),
    };

    /* Pitfall B: Read `*(u64 *)(r0 + 0)` right after lookup without `if r0 == 0`! */
    struct bpf_insn no_null_check_prog[9];
    build_no_null_check_prog(no_null_check_prog, map_fd);
    //< snippet: helper-pitfalls

    int fd_a = raw_bpf_prog_load(BPF_PROG_TYPE_XDP, clobber_prog, 4,
                                 "ch10_clobber", 2, log_buf, sizeof(log_buf));
    printf("\n[2] Pitfall A — Reading Caller-Saved R4 After Helper Call:\n");
    if (fd_a < 0) {
        printf("    REJECTED as expected (%s):\n%s", strerror(errno), log_buf);
    } else {
        close(fd_a);
    }

    int fd_b = raw_bpf_prog_load(BPF_PROG_TYPE_XDP, no_null_check_prog, 9,
                                 "ch10_no_null", 2, log_buf, sizeof(log_buf));
    printf("\n[3] Pitfall B — Touching R0 Before Checking `if r0 == 0` (Hash Map):\n");
    if (fd_b < 0) {
        printf("    REJECTED as expected (%s):\n%s", strerror(errno), log_buf);
    } else {
        printf("    Unexpectedly approved!\n");
        close(fd_b);
    }

    //> snippet: array-null-elision
    /* Run the same 9 instructions against a 1-entry Array Map with constant key 0. */
    int array_fd = raw_bpf_map_create(BPF_MAP_TYPE_ARRAY,
                                      sizeof(uint32_t), sizeof(struct xdp_stats),
                                      1, "xdp_arr");
    struct bpf_insn elided_prog[9];
    build_no_null_check_prog(elided_prog, array_fd);
    int fd_c = raw_bpf_prog_load(BPF_PROG_TYPE_XDP, elided_prog, 9,
                                 "ch10_elided", 2, log_buf, sizeof(log_buf));
    //< snippet: array-null-elision
    printf("\n[3b] Same Lookup Without NULL Check on 1-Entry Array Map (Constant Key 0):\n");
    if (fd_c >= 0) {
        printf("    APPROVED! Verifier proved key 0 < max_entries, so the lookup cannot fail.\n");
        const char *call = strstr(log_buf, "5: (85) call bpf_map_lookup_elem");
        if (call) {
            const char *eol = strchr(call, '\n');
            printf("    %.*s\n", (int)(eol ? eol - call : 80), call);
        }
        close(fd_c);
    } else {
        printf("    Rejected (%s) -- this kernel predates null-check elision.\n",
               strerror(errno));
    }
    if (array_fd >= 0) close(array_fd);

    //> snippet: run-live-map-telemetry
    struct bpf_insn live_prog[23];
    build_xdp_stats_prog(live_prog, map_fd);

    int prog_fd = raw_bpf_prog_load(BPF_PROG_TYPE_XDP, live_prog, 23,
                                    "ch10_xdp_stats", 2, log_buf, sizeof(log_buf));
    if (prog_fd < 0) {
        printf("Unexpected failure loading live_prog: %s\n%s\n",
               strerror(errno), log_buf);
        close(map_fd);
        return 1;
    }

    printf("\n[4] Approved! Verifier Transcript Showing Null-Check Refinement:\n%s",
           log_buf);

    /* Fire 3 valid 18-byte packets (pkt[14] = 10, 20, 12) + 1 short 14-byte packet! */
    const uint8_t tags[3] = { 10, 20, 12 };
    for (int i = 0; i < 3; i++) {
        uint8_t pkt[18] = {0};
        pkt[14] = tags[i];
        uint32_t verdict = 0;
        raw_bpf_prog_test_run(prog_fd, pkt, sizeof(pkt),
                              NULL, NULL, 1, &verdict, NULL);
    }
    uint8_t short_pkt[14] = {0};
    uint32_t drop_verdict = 0;
    raw_bpf_prog_test_run(prog_fd, short_pkt, sizeof(short_pkt),
                          NULL, NULL, 1, &drop_verdict, NULL);

    /* Read our shared Map back from User Space! */
    uint32_t key = 0;
    struct xdp_stats total = {0, 0};
    raw_bpf_map_lookup_elem(map_fd, &key, &total);

    printf("\n[5] Ring 0 -> Map -> User Space Telemetry Readout:\n");
    printf("    Short 14B packet verdict : %u (XDP_DROP = 1)\n", drop_verdict);
    printf("    Recorded valid packets   : %llu  (expected 3)\n",
           (unsigned long long)total.packets);
    printf("    Recorded payload_sum     : %llu (expected 10 + 20 + 12 = 42!)\n",
           (unsigned long long)total.payload_sum);
    //< snippet: run-live-map-telemetry

    close(prog_fd);
    close(map_fd);
    return 0;
}
