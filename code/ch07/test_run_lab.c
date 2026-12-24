// code/ch07/test_run_lab.c
// Chapter 7: Unit-testing and benchmarking a hand-crafted 14-instruction XDP packet
// inspector & rewriter inside Ring 0 using BPF_PROG_TEST_RUN.
// Without sudo: prints our program's full assembly listing and test packet bytes.
// With sudo: loads into Ring 0, tests XDP_DROP vs XDP_PASS + in-place packet edit,
// and measures average nanosecond execution time across 100,000 in-kernel runs.
#define _GNU_SOURCE
#include "../ch05/bpf_insn_macros.h"
#include <errno.h>
#include <linux/bpf.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

static int sys_bpf(enum bpf_cmd cmd, union bpf_attr *attr, unsigned int size) {
    return (int)syscall(__NR_bpf, cmd, attr, size);
}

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

//> snippet: test-run-helper
/* Run a loaded eBPF program `repeat` times inside Ring 0 on a synthetic packet. */
static int run_xdp_test(int prog_fd,
                        const void *pkt_in, uint32_t pkt_in_len,
                        void *pkt_out, uint32_t *pkt_out_len,
                        uint32_t repeat,
                        uint32_t *out_retval, uint32_t *out_duration_ns) {
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));

    attr.test.prog_fd       = (uint32_t)prog_fd;
    attr.test.data_in       = (uint64_t)(uintptr_t)pkt_in;
    attr.test.data_size_in  = pkt_in_len;
    attr.test.data_out      = (uint64_t)(uintptr_t)pkt_out;
    attr.test.data_size_out = pkt_out_len ? *pkt_out_len : 0;
    attr.test.repeat        = repeat;

    if (sys_bpf(BPF_PROG_TEST_RUN, &attr, sizeof(attr)) < 0) {
        return -1;
    }

    if (pkt_out_len)     *pkt_out_len     = attr.test.data_size_out;
    if (out_retval)      *out_retval      = attr.test.retval;
    if (out_duration_ns) *out_duration_ns = attr.test.duration;
    return 0;
}
//< snippet: test-run-helper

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
    memset(log_buf, 0, sizeof(log_buf));

    union bpf_attr load_attr;
    memset(&load_attr, 0, sizeof(load_attr));
    load_attr.prog_type = BPF_PROG_TYPE_XDP;
    load_attr.insn_cnt  = (uint32_t)insn_cnt;
    load_attr.insns     = (uint64_t)(uintptr_t)xdp_prog;
    load_attr.license   = (uint64_t)(uintptr_t)"GPL";
    load_attr.log_level = 1;
    load_attr.log_size  = sizeof(log_buf);
    load_attr.log_buf   = (uint64_t)(uintptr_t)log_buf;
    strncpy(load_attr.prog_name, "ch07_xdp_edit", sizeof(load_attr.prog_name) - 1);

    int prog_fd = sys_bpf(BPF_PROG_LOAD, &load_attr, sizeof(load_attr));
    if (prog_fd < 0) {
        printf("\n[2] Loading into Ring 0 skipped (%s).\n", strerror(errno));
        if (errno == EPERM) {
            printf("    -> Hint: run `sudo ./code/ch07/test_run_lab` to execute the "
                   "unit tests and 100,000-run benchmark in Ring 0!\n");
        } else if (log_buf[0] != '\0') {
            printf("\n--- Verifier Log ---\n%s--------------------\n", log_buf);
        }
        return 0;
    }

    //> snippet: unit-tests-and-bench
    /* Test A: Too-short 14-byte packet (Ethernet header only, 0 payload bytes). */
    uint8_t short_pkt[14] = {0};
    uint8_t out_buf[64]   = {0};
    uint32_t out_len = sizeof(out_buf), retval = 0, duration_ns = 0;

    if (run_xdp_test(prog_fd, short_pkt, sizeof(short_pkt),
                     out_buf, &out_len, 1, &retval, &duration_ns) == 0) {
        printf("\n[2] Test A — Short 14-byte packet (< 16 bytes required):\n");
        printf("    verdict = %s\n", xdp_action_name(retval));
    }

    /* Test B: Valid 18-byte packet (14B Ethernet header + payload 0x10, 0x25, ...). */
    uint8_t valid_pkt[18] = {0};
    valid_pkt[14] = 0x10;
    valid_pkt[15] = 0x25;
    out_len = sizeof(out_buf);

    if (run_xdp_test(prog_fd, valid_pkt, sizeof(valid_pkt),
                     out_buf, &out_len, 1, &retval, &duration_ns) == 0) {
        printf("\n[3] Test B — Valid 18-byte packet (pkt[14]=0x%02x, pkt[15]=0x%02x):\n",
               valid_pkt[14], valid_pkt[15]);
        printf("    verdict = %s\n", xdp_action_name(retval));
        printf("    returned pkt_out[14] = 0x%02x (0x10 + 0x25 modified inside Ring 0!)\n",
               out_buf[14]);
    }

    /* Benchmark: Run 100,000 times inside Ring 0 in a single system call! */
    out_len = sizeof(out_buf);
    uint32_t repeats = 100000;
    if (run_xdp_test(prog_fd, valid_pkt, sizeof(valid_pkt),
                     out_buf, &out_len, repeats, &retval, &duration_ns) == 0) {
        printf("\n[4] Ring 0 Micro-Benchmark (%u back-to-back runs in one syscall):\n",
               repeats);
        printf("    average duration = %u ns per execution!\n", duration_ns);
    }
    //< snippet: unit-tests-and-bench

    close(prog_fd);
    return 0;
}
