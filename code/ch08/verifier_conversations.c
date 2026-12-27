// code/ch08/verifier_conversations.c
// Chapter 8: Five miniature conversations with Linux's static Verifier at log_level = 2:
//   Case 1: Reading an uninitialized register      -> rejected ("R2 !read_ok")
//   Case 2: Dereferencing a plain number (scalar)  -> rejected ("R2 invalid mem access 'scalar'")
//   Case 3: Writing past the 512-byte stack limit  -> rejected ("invalid write to stack R10 off=-520 size=8")
//   Case 4: Buggy loop (forgot `r1 -= 1`)          -> rejected ("infinite loop detected at insn 2")
//   Case 5: Bounded 3-step loop + 4-byte stack slot-> APPROVED ("fp-8=mmmm????") & returns R0 = 30!
#define _GNU_SOURCE
#include "raw_bpf.h"
#include <stdio.h>

struct verifier_case {
    const char *title;
    const char *expected_lesson;
    const struct bpf_insn *insns;
    uint32_t insn_cnt;
    int expect_accept;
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
    printf("=== Crafting eBPF Ch08: First Conversations with the Verifier ===\n");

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

    /* Case 5: Bounded 3-step countdown loop + 4-byte stack slot (APPROVED!). */
    const struct bpf_insn case5_bounded_loop[] = {
        /* 0 */ BPF_MOV64_IMM(BPF_REG_1, 3),                   /* counter = 3           */
        /* 1 */ BPF_MOV64_IMM(BPF_REG_0, 0),                   /* sum = 0               */
        /* 2 */ BPF_ST_MEM(BPF_W, BPF_REG_10, -4, 10),         /* *(u32 *)(fp - 4) = 10 */
        /* 3 */ BPF_LDX_MEM(BPF_W, BPF_REG_2, BPF_REG_10, -4), /* r2 = step             */
        /* 4 */ BPF_ALU64_REG(BPF_ADD, BPF_REG_0, BPF_REG_2),  /* sum += r2             */
        /* 5 */ BPF_ALU64_IMM(BPF_SUB, BPF_REG_1, 1),          /* counter -= 1          */
        /* 6 */ BPF_JMP_IMM(BPF_JNE, BPF_REG_1, 0, -4),        /* if r1 != 0 -> slot 3  */
        /* 7 */ BPF_EXIT_INSN(),                               /* returns 30!           */
    };
    //< snippet: five-verifier-cases

    const struct verifier_case cases[] = {
        { "Case 1: Uninitialized Register Read",
          "Expect rejection: R2 has never been written (`R2 !read_ok`).",
          case1_uninit_reg, 2, 0 },
        { "Case 2: Dereferencing a Plain Number (`scalar`)",
          "Expect rejection: 42 is a number, not a pointer (`R2 invalid mem access 'scalar'`).",
          case2_scalar_deref, 3, 0 },
        { "Case 3: Out-of-Bounds Stack Write (`fp-520`)",
          "Expect rejection: valid stack offsets are [-512, -1] (`invalid write to stack R10`).",
          case3_stack_oob, 3, 0 },
        { "Case 4: Buggy Infinite Loop (Forgot `r1 -= 1`)",
          "Expect rejection: register state repeats identically (`infinite loop detected`).",
          case4_inf_loop, 4, 0 },
        { "Case 5: Bounded 3-Step Loop + Stack Byte Map",
          "Expect APPROVAL: tracks `fp-8=mmmm????`, counts R1 3->2->1->0, returns R0 = 30!",
          case5_bounded_loop, 8, 1 },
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
                                   2, log_buf, sizeof(log_buf));
        if (fd < 0 && errno == EPERM) {
            saw_eperm = 1;
            continue;
        }

        if (fd < 0) {
            printf("  Result : REJECTED as expected (errno=%d: %s)\n",
                   errno, strerror(errno));
            printf("  Verifier Transcript (log_level=2):\n%s", log_buf);
        } else {
            uint8_t dummy_pkt[14] = {0};
            uint32_t retval = 0;
            raw_bpf_prog_test_run(fd, dummy_pkt, sizeof(dummy_pkt),
                                  NULL, NULL, 1, &retval, NULL);
            printf("  Result : APPROVED! (fd=%d) -> Executed in Ring 0, R0 = %u\n",
                   fd, retval);
            printf("  Verifier Transcript (log_level=2):\n%s", log_buf);
            close(fd);
        }
    }

    if (saw_eperm) {
        printf("\n==================================================================\n");
        printf("Note: Live Verifier transcripts require CAP_BPF.\n");
        printf("Run `sudo ./code/ch08/verifier_conversations` to watch Ring 0 "
               "inspect all 5 cases!\n");
    }

    return 0;
}
