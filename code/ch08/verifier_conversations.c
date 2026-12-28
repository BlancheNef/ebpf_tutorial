// code/ch08/verifier_conversations.c
// Chapter 8: Six miniature conversations with Linux's static Verifier at log_level = 2:
//   Case 1: Reading an uninitialized register       -> rejected ("R2 !read_ok")
//   Case 2: Dereferencing a plain number (scalar)   -> rejected ("R2 invalid mem access 'scalar'")
//   Case 3: Writing past the 512-byte stack limit   -> rejected ("invalid write to stack R10 off=-520 size=8")
//   Case 4: Buggy loop (forgot `r1 -= 1`)           -> rejected ("infinite loop detected at insn 2")
//   Case 5: Bounded loop + 4B stack slot (`BPF_W`)  -> APPROVED ("fp-8=mmmm????", runtime R0 = 30)
//   Case 6: Bounded loop + 8B stack spill (`BPF_DW`)-> APPROVED ("fp-8=10", static R0 = 30 & runtime R0 = 30!)
#define _GNU_SOURCE
#include "raw_bpf.h"
#include <stdbool.h>
#include <stdio.h>

struct verifier_case {
    const char           *title;
    const char           *expected_lesson;
    const struct bpf_insn *insns;
    uint32_t              insn_cnt;
    bool                  expect_accept;
    const char           *expect_log_substr;
    uint32_t              expect_retval;
};

/* Minimal instruction printer for the small programs in this chapter. */
static void print_mini_prog(const struct bpf_insn *insns, uint32_t cnt) {
    for (uint32_t pc = 0; pc < cnt; pc++) {
        const struct bpf_insn *in = &insns[pc];
        printf("      %u: (%02x) ", pc, in->code);
        if (in->code == (BPF_ALU64 | BPF_MOV | BPF_X)) {
            printf("r%u = r%u\n", in->dst_reg, in->src_reg);
        } else if (in->code == (BPF_ALU64 | BPF_MOV | BPF_K)) {
            printf("r%u = %d\n", in->dst_reg, in->imm);
        } else if (in->code == (BPF_ALU64 | BPF_ADD | BPF_X)) {
            printf("r%u += r%u\n", in->dst_reg, in->src_reg);
        } else if (in->code == (BPF_ALU64 | BPF_SUB | BPF_K)) {
            printf("r%u -= %d\n", in->dst_reg, in->imm);
        } else if (in->code == (BPF_ST | BPF_MEM | BPF_W)) {
            printf("*(u32 *)(r%u %+d) = %d\n", in->dst_reg, in->off, in->imm);
        } else if (in->code == (BPF_ST | BPF_MEM | BPF_DW)) {
            printf("*(u64 *)(r%u %+d) = %d\n", in->dst_reg, in->off, in->imm);
        } else if (in->code == (BPF_LDX | BPF_MEM | BPF_W)) {
            printf("r%u = *(u32 *)(r%u %+d)\n", in->dst_reg, in->src_reg, in->off);
        } else if (in->code == (BPF_LDX | BPF_MEM | BPF_DW)) {
            printf("r%u = *(u64 *)(r%u %+d)\n", in->dst_reg, in->src_reg, in->off);
        } else if (in->code == (BPF_JMP | BPF_JNE | BPF_K)) {
            printf("if r%u != %d goto pc%+d  [-> %d]\n",
                   in->dst_reg, in->imm, in->off, (int)pc + 1 + in->off);
        } else if (in->code == (BPF_JMP | BPF_EXIT)) {
            printf("exit\n");
        } else {
            printf("opcode 0x%02x\n", in->code);
        }
    }
}

int main(void) {
    const uint32_t trace_level = 2; /* BPF_LOG_LEVEL2 verbose state tracking */
    printf("=== Crafting eBPF Ch08: First Conversations with the Verifier (log_level=%u) ===\n",
           trace_level);

    //> snippet: five-verifier-cases
    /* Case 1: Read R2 before ever writing to it (`R2 !read_ok`). */
    const struct bpf_insn case1_uninit_reg[] = {
        BPF_MOV64_REG(BPF_REG_0, BPF_REG_2),
        BPF_EXIT_INSN(),
    };

    /* Case 2: Put plain number 42 in R2 and try to read memory at address 42! */
    const struct bpf_insn case2_scalar_deref[] = {
        BPF_MOV64_IMM(BPF_REG_2, 42),
        BPF_LDX_MEM(BPF_DW, BPF_REG_0, BPF_REG_2, 0),
        BPF_EXIT_INSN(),
    };

    /* Case 3: Write 8 bytes at fp-520 (past the 512-byte stack limit!). */
    const struct bpf_insn case3_stack_oob[] = {
        BPF_ST_MEM(BPF_DW, BPF_REG_10, -520, 1),
        BPF_MOV64_IMM(BPF_REG_0, 0),
        BPF_EXIT_INSN(),
    };

    /* Case 4: Buggy loop — forgot `r1 -= 1`, so R1 stays 3 forever! */
    const struct bpf_insn case4_inf_loop[] = {
        /* 0 */ BPF_MOV64_IMM(BPF_REG_1, 3),            /* counter = 3              */
        /* 1 */ BPF_MOV64_IMM(BPF_REG_0, 0),            /* sum = 0                  */
        /* 2 */ BPF_JMP_IMM(BPF_JNE, BPF_REG_1, 0, -1), /* BUG: R1 stays 3 forever! */
        /* 3 */ BPF_EXIT_INSN(),
    };

    /* Case 5: Bounded 3-step loop + 4-byte stack slot (`fp-8=mmmm????`, R2=range). */
    const struct bpf_insn case5_bounded_loop[] = {
        /* 0 */ BPF_MOV64_IMM(BPF_REG_1, 3),                   /* counter = 3           */
        /* 1 */ BPF_MOV64_IMM(BPF_REG_0, 0),                   /* sum = 0               */
        /* 2 */ BPF_ST_MEM(BPF_W, BPF_REG_10, -4, 10),         /* *(u32 *)(fp - 4) = 10 */
        /* 3 */ BPF_LDX_MEM(BPF_W, BPF_REG_2, BPF_REG_10, -4), /* r2 = 32b range        */
        /* 4 */ BPF_ALU64_REG(BPF_ADD, BPF_REG_0, BPF_REG_2),  /* sum += r2             */
        /* 5 */ BPF_ALU64_IMM(BPF_SUB, BPF_REG_1, 1),          /* counter -= 1          */
        /* 6 */ BPF_JMP_IMM(BPF_JNE, BPF_REG_1, 0, -4),        /* if r1 != 0 -> slot 3  */
        /* 7 */ BPF_EXIT_INSN(),                               /* runtime R0 = 30!      */
    };

    /* Case 6: Same loop with 8-byte aligned spill (`fp-8=10`, static R2=10 & R0=30!). */
    const struct bpf_insn case6_aligned_spill[] = {
        /* 0 */ BPF_MOV64_IMM(BPF_REG_1, 3),                    /* counter = 3           */
        /* 1 */ BPF_MOV64_IMM(BPF_REG_0, 0),                    /* sum = 0               */
        /* 2 */ BPF_ST_MEM(BPF_DW, BPF_REG_10, -8, 10),         /* *(u64 *)(fp - 8) = 10 */
        /* 3 */ BPF_LDX_MEM(BPF_DW, BPF_REG_2, BPF_REG_10, -8), /* r2 = exact 10!        */
        /* 4 */ BPF_ALU64_REG(BPF_ADD, BPF_REG_0, BPF_REG_2),   /* sum += 10             */
        /* 5 */ BPF_ALU64_IMM(BPF_SUB, BPF_REG_1, 1),           /* counter -= 1          */
        /* 6 */ BPF_JMP_IMM(BPF_JNE, BPF_REG_1, 0, -4),         /* if r1 != 0 -> slot 3  */
        /* 7 */ BPF_EXIT_INSN(),                                /* static & runtime 30!  */
    };
    //< snippet: five-verifier-cases

    const struct verifier_case cases[] = {
        { "Case 1: Uninitialized Register Read",
          "Expect rejection: R2 has never been written (`R2 !read_ok`).",
          case1_uninit_reg, 2, false, "R2 !read_ok", 0 },
        { "Case 2: Dereferencing a Plain Number (`scalar`)",
          "Expect rejection: 42 is a number, not a pointer (`R2 invalid mem access 'scalar'`).",
          case2_scalar_deref, 3, false, "invalid mem access 'scalar'", 0 },
        { "Case 3: Out-of-Bounds Stack Write (`fp-520`)",
          "Expect rejection: valid stack offsets are [-512, -1] (`invalid write to stack R10`).",
          case3_stack_oob, 3, false, "invalid write to stack R10", 0 },
        { "Case 4: Buggy Infinite Loop (Forgot `r1 -= 1`)",
          "Expect rejection: register state repeats identically (`infinite loop detected`).",
          case4_inf_loop, 4, false, "infinite loop detected", 0 },
        { "Case 5: Bounded 3-Step Loop + 4-Byte Stack Slot (`BPF_W`)",
          "Expect APPROVAL: tracks `fp-8=mmmm????` (32-bit range), runtime returns R0 = 30.",
          case5_bounded_loop, 8, true, "fp-8=mmmm????", 30 },
        { "Case 6: Bounded 3-Step Loop + 8-Byte Aligned Spill (`BPF_DW`)",
          "Expect APPROVAL: tracks exact constant `fp-8=10` (`R0=30` proved statically!).",
          case6_aligned_spill, 8, true, "fp-8=10", 30 },
    };

    char log_buf[16384];
    int saw_eperm = 0;

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        const struct verifier_case *c = &cases[i];
        printf("\n------------------------------------------------------------------\n");
        printf("[%s]\n", c->title);
        printf("  Lesson : %s\n", c->expected_lesson);
        printf("  Code   :\n");
        print_mini_prog(c->insns, c->insn_cnt);

        int fd = raw_bpf_prog_load(BPF_PROG_TYPE_SOCKET_FILTER,
                                   c->insns, c->insn_cnt, "ch08_case",
                                   trace_level, log_buf, sizeof(log_buf));
        if (fd < 0 && errno == EPERM) {
            saw_eperm = 1;
            continue;
        }

        if (!c->expect_accept) {
            if (fd >= 0) {
                fprintf(stderr, "  [FAIL] Unexpectedly APPROVED a buggy program!\n");
                close(fd);
                return 1;
            }
            if (!strstr(log_buf, c->expect_log_substr)) {
                fprintf(stderr, "  [FAIL] Missing expected log reason '%s' (errno=%d: %s)\n%s\n",
                        c->expect_log_substr, errno, strerror(errno), log_buf);
                return 1;
            }
            printf("  Result : PASS — REJECTED as expected (errno=%d: %s)\n",
                   errno, strerror(errno));
            printf("  Verifier Transcript (log_level=%u):\n%s", trace_level, log_buf);
        } else {
            if (fd < 0) {
                fprintf(stderr, "  [FAIL] Expected APPROVAL, got errno=%d (%s):\n%s\n",
                        errno, strerror(errno), log_buf);
                return 1;
            }
            if (!strstr(log_buf, c->expect_log_substr)) {
                fprintf(stderr, "  [FAIL] Missing expected log marker '%s':\n%s\n",
                        c->expect_log_substr, log_buf);
                close(fd);
                return 1;
            }
            uint8_t dummy_pkt[14] = {0};
            uint32_t retval = 0;
            if (raw_bpf_prog_test_run(fd, dummy_pkt, sizeof(dummy_pkt),
                                      NULL, NULL, 1, &retval, NULL) < 0 ||
                retval != c->expect_retval) {
                fprintf(stderr, "  [FAIL] test_run failed or R0=%u (expected %u)\n",
                        retval, c->expect_retval);
                close(fd);
                return 1;
            }
            printf("  Result : PASS — APPROVED (fd=%d), executed in Ring 0 -> R0 = %u\n",
                   fd, retval);
            printf("  Verifier Transcript (log_level=%u):\n%s", trace_level, log_buf);
            close(fd);
        }
    }

    if (saw_eperm) {
        printf("\n==================================================================\n");
        printf("Live Verifier checks: SKIP (requires CAP_BPF).\n");
        printf("Run `sudo ./code/ch08/verifier_conversations` to verify all 6 cases!\n");
    }

    return 0;
}
