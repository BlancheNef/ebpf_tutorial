// code/ch07/test_run_lab.c
// Chapter 7: Unit-testing and benchmarking a hand-crafted 14-instruction XDP packet
// inspector & rewriter inside Ring 0 using BPF_PROG_TEST_RUN.
// Without sudo: prints our program's full assembly listing (`SKIP` live run).
// With sudo: verifies a 4-length boundary matrix (14B, 15B, 16B, 18B) plus
// 100,000-iteration cumulative in-place editing (`0x30`) and timing.
#define _GNU_SOURCE
#include "raw_bpf.h"
#include <stdbool.h>
#include <stdio.h>

static const char *xdp_action_name(uint32_t act) {
    switch (act) {
    case XDP_ABORTED:  return "XDP_ABORTED (0)";
    case XDP_DROP:     return "XDP_DROP (1)";
    case XDP_PASS:     return "XDP_PASS (2)";
    case XDP_TX:       return "XDP_TX (3)";
    case XDP_REDIRECT: return "XDP_REDIRECT (4)";
    default:           return "UNKNOWN";
    }
}

/* Compact disassembler helper for the instructions used in this chapter. */
static void print_prog_listing(const struct bpf_insn *insns, size_t cnt) {
    static const char *const sz_str[4] = {
        [BPF_W >> 3] = "u32", [BPF_H >> 3] = "u16",
        [BPF_B >> 3] = "u8",  [BPF_DW >> 3] = "u64",
    };
    for (size_t pc = 0; pc < cnt; pc++) {
        const struct bpf_insn *in = &insns[pc];
        uint8_t cls = BPF_CLASS(in->code);
        printf("  %2zu: (%02x) ", pc, in->code);
        if (cls == BPF_LDX) {
            printf("r%u = *(%s *)(r%u %+d)\n",
                   in->dst_reg, sz_str[BPF_SIZE(in->code) >> 3], in->src_reg, in->off);
        } else if (cls == BPF_STX) {
            printf("*(%s *)(r%u %+d) = r%u\n",
                   sz_str[BPF_SIZE(in->code) >> 3], in->dst_reg, in->off, in->src_reg);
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
        } else if (in->code == (BPF_JMP | BPF_JA)) {
            printf("goto pc%+d  [-> %zu]\n", in->off, pc + 1 + (size_t)in->off);
        } else if (in->code == (BPF_JMP | BPF_EXIT)) {
            printf("exit\n");
        } else {
            printf("opcode 0x%02x\n", in->code);
        }
    }
}

int main(void) {
    printf("=== Crafting eBPF Ch07: Running & Benchmarking in Ring 0 ===\n\n");

    //> snippet: xdp-packet-prog
    /*
     * A 14-instruction XDP packet inspector & in-place rewriter:
     *   - R1 enters pointing to `struct xdp_md` (`data` at +0, `data_end` at +4).
     *   - Prove the packet is at least 16 bytes (14B Ethernet + 2B payload).
     *   - If shorter than 16 bytes -> jump to slot 12 and return XDP_DROP (1).
     *   - Otherwise add payload byte [15] into payload byte [14] in place,
     *     record the sum on our stack at fp - 8, and return XDP_PASS (2)!
     */
    const struct bpf_insn xdp_prog[] = {
        /*  0 */ BPF_LDX_MEM(BPF_W, BPF_REG_2, BPF_REG_1,
                             offsetof(struct xdp_md, data)),
        /*  1 */ BPF_LDX_MEM(BPF_W, BPF_REG_3, BPF_REG_1,
                             offsetof(struct xdp_md, data_end)),
        /*  2 */ BPF_MOV64_REG(BPF_REG_4, BPF_REG_2),
        /*  3 */ BPF_ALU64_IMM(BPF_ADD, BPF_REG_4, 16),
        /*  4 */ BPF_JMP_REG(BPF_JGT, BPF_REG_4, BPF_REG_3, 7), /* -> 12 (drop) */
        /*  5 */ BPF_LDX_MEM(BPF_B, BPF_REG_5, BPF_REG_2, 14),
        /*  6 */ BPF_LDX_MEM(BPF_B, BPF_REG_0, BPF_REG_2, 15),
        /*  7 */ BPF_ALU64_REG(BPF_ADD, BPF_REG_5, BPF_REG_0),
        /*  8 */ BPF_STX_MEM(BPF_DW, BPF_REG_10, BPF_REG_5, -8),
        /*  9 */ BPF_STX_MEM(BPF_B, BPF_REG_2, BPF_REG_5, 14),  /* edit pkt[14]! */
        /* 10 */ BPF_MOV64_IMM(BPF_REG_0, XDP_PASS),
        /* 11 */ BPF_JMP_A(1),                                  /* -> 13 (exit) */
        /* 12 */ BPF_MOV64_IMM(BPF_REG_0, XDP_DROP),
        /* 13 */ BPF_EXIT_INSN(),
    };
    //< snippet: xdp-packet-prog

    size_t insn_cnt = sizeof(xdp_prog) / sizeof(xdp_prog[0]);
    printf("[1] Disassembly of Our %zu-Instruction XDP Packet Rewriter:\n", insn_cnt);
    print_prog_listing(xdp_prog, insn_cnt);

    char log_buf[8192];
    int prog_fd = raw_bpf_prog_load(BPF_PROG_TYPE_XDP,
                                    xdp_prog, (uint32_t)insn_cnt,
                                    "ch07_xdp_edit",
                                    1, log_buf, sizeof(log_buf));
    if (prog_fd < 0) {
        if (errno == EPERM) {
            printf("\n[2] Loading into Ring 0: SKIP (%s; requires CAP_BPF + CAP_NET_ADMIN).\n",
                   strerror(errno));
            printf("    -> Run `sudo ./code/ch07/test_run_lab` to execute the "
                   "boundary tests and 100,000-run benchmark in Ring 0.\n");
            return 0;
        }
        fprintf(stderr, "\n[2] [FAIL] BPF_PROG_LOAD failed: %s (errno=%d)\n",
                strerror(errno), errno);
        if (log_buf[0] != '\0') {
            fprintf(stderr, "--- Verifier Log ---\n%s--------------------\n", log_buf);
        }
        return 1;
    }

    //> snippet: unit-tests-and-bench
    /* Boundary test matrix across 14B, 15B, 16B, and 18B inputs (`repeat = 1`). */
    const struct {
        uint32_t len;
        uint32_t expect_verdict;
        bool     has_byte14;
        uint8_t  expect_byte14;
    } tests[] = {
        { 14, XDP_DROP, false, 0x00 }, /* header only: < 16 -> DROP           */
        { 15, XDP_DROP, true,  0x10 }, /* 1B short   : < 16 -> DROP, unedited */
        { 16, XDP_PASS, true,  0x35 }, /* exact bound: ==16 -> PASS, 0x10+0x25*/
        { 18, XDP_PASS, true,  0x35 }, /* extra bytes: > 16 -> PASS, 0x10+0x25*/
    };

    printf("\n[2] Single-Run Boundary Matrix (`repeat = 1`, checking verdict, length & bytes):\n");
    for (size_t i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
        uint8_t pkt_in[18] = {0};
        if (tests[i].len > 14) pkt_in[14] = 0x10;
        if (tests[i].len > 15) pkt_in[15] = 0x25;

        uint8_t out_buf[64] = {0};
        uint32_t out_len = sizeof(out_buf), retval = 0, duration_ns = 0;
        if (raw_bpf_prog_test_run(prog_fd, pkt_in, tests[i].len,
                                  out_buf, &out_len, 1, &retval, &duration_ns) < 0) {
            fprintf(stderr, "    [FAIL] test_run(%uB) failed: %s\n",
                    tests[i].len, strerror(errno));
            close(prog_fd);
            return 1;
        }
        bool byte_ok = !tests[i].has_byte14 || (out_buf[14] == tests[i].expect_byte14);
        if (retval != tests[i].expect_verdict || out_len != tests[i].len || !byte_ok) {
            fprintf(stderr,
                    "    [FAIL] %uB mismatch: verdict=%u (exp %u) out_len=%u out[14]=0x%02x\n",
                    tests[i].len, retval, tests[i].expect_verdict, out_len, out_buf[14]);
            close(prog_fd);
            return 1;
        }
        if (tests[i].has_byte14) {
            printf("    %2uB input -> %-12s | out_len=%2u | out[14]=0x%02x  [PASS]\n",
                   tests[i].len, xdp_action_name(retval), out_len, out_buf[14]);
        } else {
            printf("    %2uB input -> %-12s | out_len=%2u | (no payload)  [PASS]\n",
                   tests[i].len, xdp_action_name(retval), out_len);
        }
    }

    /* Benchmark: Run 100,000 times in one syscall on the same in-kernel xdp_buff! */
    uint8_t bench_pkt[18] = {0};
    bench_pkt[14] = 0x10;
    bench_pkt[15] = 0x25;
    uint8_t bench_out[64] = {0};
    uint32_t out_len = sizeof(bench_out), retval = 0, duration_ns = 0;
    uint32_t repeats = 100000;
    uint8_t expect_cum = (uint8_t)((0x10U + repeats * 0x25U) & 0xffU); /* 0x30 */

    if (raw_bpf_prog_test_run(prog_fd, bench_pkt, sizeof(bench_pkt),
                              bench_out, &out_len, repeats, &retval, &duration_ns) < 0 ||
        retval != XDP_PASS || out_len != sizeof(bench_pkt) ||
        bench_out[14] != expect_cum) {
        fprintf(stderr, "\n[3] [FAIL] 100k benchmark run failed or unexpected output\n");
        close(prog_fd);
        return 1;
    }

    printf("\n[3] Ring 0 Micro-Benchmark (%u runs reusing one kernel xdp_buff):\n", repeats);
    printf("    PASS — mean loop duration = %u ns/run | cumulative out[14] = 0x%02x "
           "((0x10 + %u * 0x25) mod 256)\n",
           duration_ns, bench_out[14], repeats);
    //< snippet: unit-tests-and-bench

    close(prog_fd);
    return 0;
}
