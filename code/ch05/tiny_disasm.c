// code/ch05/tiny_disasm.c
// Chapter 5: A table-driven eBPF bytecode disassembler modeled directly on Linux's
// kernel/bpf/disasm.c, paired with kernel-style C99 instruction-builder macros.
// No sudo required.
#include "bpf_insn_macros.h"
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

//> snippet: lookup-tables
/* Indexed by `BPF_OP(code) >> 4` (values 0x0 .. 0xd) */
static const char *const alu_op_table[16] = {
    [BPF_ADD  >> 4] = "+=",
    [BPF_SUB  >> 4] = "-=",
    [BPF_MUL  >> 4] = "*=",
    [BPF_DIV  >> 4] = "/=",
    [BPF_OR   >> 4] = "|=",
    [BPF_AND  >> 4] = "&=",
    [BPF_LSH  >> 4] = "<<=",
    [BPF_RSH  >> 4] = ">>=",
    [BPF_NEG  >> 4] = "neg",
    [BPF_MOD  >> 4] = "%=",
    [BPF_XOR  >> 4] = "^=",
    [BPF_MOV  >> 4] = "=",
    [BPF_ARSH >> 4] = "s>>=",
    [BPF_END  >> 4] = "endian",
};

static const char *const jmp_op_table[16] = {
    [BPF_JA   >> 4] = "goto",
    [BPF_JEQ  >> 4] = "==",
    [BPF_JGT  >> 4] = ">",
    [BPF_JGE  >> 4] = ">=",
    [BPF_JSET >> 4] = "&",
    [BPF_JNE  >> 4] = "!=",
    [BPF_JSGT >> 4] = "s>",
    [BPF_JSGE >> 4] = "s>=",
    [BPF_CALL >> 4] = "call",
    [BPF_EXIT >> 4] = "exit",
    [BPF_JLT  >> 4] = "<",
    [BPF_JLE  >> 4] = "<=",
    [BPF_JSLT >> 4] = "s<",
    [BPF_JSLE >> 4] = "s<=",
};

/* Indexed by `BPF_SIZE(code) >> 3` (values 0..3) */
static const char *const mem_size_table[4] = {
    [BPF_W  >> 3] = "u32",
    [BPF_H  >> 3] = "u16",
    [BPF_B  >> 3] = "u8",
    [BPF_DW >> 3] = "u64",
};
//< snippet: lookup-tables

//> snippet: helper-xmacro
/* Auto-generate all 200+ helper names from <linux/bpf.h>'s __BPF_FUNC_MAPPER! */
#define BPF_HELPER_ENTRY(name) [BPF_FUNC_##name] = "bpf_" #name
static const char *const helper_name_table[] = {
    __BPF_FUNC_MAPPER(BPF_HELPER_ENTRY)
};
#undef BPF_HELPER_ENTRY

static const char *lookup_helper_name(int32_t imm) {
    int max_id = (int)(sizeof(helper_name_table) / sizeof(helper_name_table[0]));
    if (imm >= 0 && imm < max_id && helper_name_table[imm] != NULL) {
        return helper_name_table[imm];
    }
    return "unknown_helper";
}
//< snippet: helper-xmacro

static void print_slot_prefix(size_t pc, const struct bpf_insn *insn) {
    const uint8_t *b = (const uint8_t *)insn;
    printf("%3zu:  %02x %02x %02x %02x %02x %02x %02x %02x    (%02x) ",
           pc, b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], insn->code);
}

//> snippet: disasm-loop
/*
 * Disassemble `count` 8-byte instruction slots, matching Linux's Verifier syntax.
 * Notice how standard instructions step `pc += 1`, while LD_IMM64 steps `pc += 2`!
 */
static void disasm_program(const struct bpf_insn *insns, size_t count) {
    size_t pc = 0;
    while (pc < count) {
        const struct bpf_insn *in = &insns[pc];
        uint8_t cls = BPF_CLASS(in->code);

        /* Special case first: two-slot 16-byte LD_IMM64 (`code == 0x18`) */
        if (in->code == (BPF_LD | BPF_DW | BPF_IMM)) {
            print_slot_prefix(pc, in);
            if (pc + 1 >= count) {
                printf("<ERROR: truncated LD_IMM64 missing second slot!>\n");
                break;
            }
            uint64_t imm64 = ((uint64_t)(uint32_t)insns[pc + 1].imm << 32) |
                             (uint32_t)in->imm;
            printf("r%u = 0x%llx ll\n", in->dst_reg, (unsigned long long)imm64);
            const uint8_t *b2 = (const uint8_t *)&insns[pc + 1];
            printf(" +1:  %02x %02x %02x %02x %02x %02x %02x %02x         "
                   "; companion slot %zu (upper 32 bits)\n",
                   b2[0], b2[1], b2[2], b2[3], b2[4], b2[5], b2[6], b2[7], pc + 1);
            pc += 2;
            continue;
        }

        print_slot_prefix(pc, in);

        if (cls == BPF_ALU64 || cls == BPF_ALU) {
            char rch = (cls == BPF_ALU) ? 'w' : 'r';
            uint8_t op = BPF_OP(in->code);
            const char *op_str = alu_op_table[op >> 4];

            if (!op_str) {
                printf("<unknown alu op 0x%02x>\n", in->code);
            } else if (op == BPF_NEG) {
                printf("%c%u = -%c%u\n", rch, in->dst_reg, rch, in->dst_reg);
            } else if (BPF_SRC(in->code) == BPF_X) {
                printf("%c%u %s %c%u\n", rch, in->dst_reg, op_str, rch, in->src_reg);
            } else {
                printf("%c%u %s %d\n", rch, in->dst_reg, op_str, in->imm);
            }
        } else if (cls == BPF_LDX && BPF_MODE(in->code) == BPF_MEM) {
            const char *sz = mem_size_table[BPF_SIZE(in->code) >> 3];
            printf("r%u = *(%s *)(r%u %+d)\n", in->dst_reg, sz, in->src_reg, in->off);
        } else if (cls == BPF_STX && BPF_MODE(in->code) == BPF_MEM) {
            const char *sz = mem_size_table[BPF_SIZE(in->code) >> 3];
            printf("*(%s *)(r%u %+d) = r%u\n", sz, in->dst_reg, in->off, in->src_reg);
        } else if (cls == BPF_ST && BPF_MODE(in->code) == BPF_MEM) {
            const char *sz = mem_size_table[BPF_SIZE(in->code) >> 3];
            printf("*(%s *)(r%u %+d) = %d\n", sz, in->dst_reg, in->off, in->imm);
        } else if (cls == BPF_JMP || cls == BPF_JMP32) {
            char rch = (cls == BPF_JMP32) ? 'w' : 'r';
            uint8_t op = BPF_OP(in->code);
            const char *op_str = jmp_op_table[op >> 4];
            long target = (long)pc + 1 + in->off;

            if (in->code == (BPF_JMP | BPF_EXIT)) {
                printf("exit\n");
            } else if (in->code == (BPF_JMP | BPF_CALL)) {
                printf("call %s#%d\n", lookup_helper_name(in->imm), in->imm);
            } else if (in->code == (BPF_JMP | BPF_JA)) {
                printf("goto pc%+d  [-> %ld]\n", in->off, target);
            } else if (!op_str) {
                printf("<unknown jmp op 0x%02x>\n", in->code);
            } else if (BPF_SRC(in->code) == BPF_X) {
                printf("if %c%u %s %c%u goto pc%+d  [-> %ld]\n",
                       rch, in->dst_reg, op_str, rch, in->src_reg, in->off, target);
            } else {
                printf("if %c%u %s 0x%x goto pc%+d  [-> %ld]\n",
                       rch, in->dst_reg, op_str, (uint32_t)in->imm, in->off, target);
            }
        } else {
            printf("<unhandled opcode 0x%02x>\n", in->code);
        }

        pc += 1;
    }
}
//< snippet: disasm-loop

int main(void) {
    printf("=== Crafting eBPF Ch05: A Tiny Table-Driven Disassembler ===\n\n");

    //> snippet: demo-program
    /*
     * A 10-instruction (11-slot!) mini-program built with our C99 macros:
     *   Save ctx (R1 -> R6), fetch monotonic nanosecond clock via helper #5,
     *   spill timestamp to fp-8, check 32-bit length at [R6+0], and branch!
     */
    const struct bpf_insn prog[] = {
        /*  0 */ BPF_MOV64_REG(BPF_REG_6, BPF_REG_1),
        /*  1 */ BPF_EMIT_CALL(BPF_FUNC_ktime_get_ns),
        /*  2 */ BPF_STX_MEM(BPF_DW, BPF_REG_10, BPF_REG_0, -8),
        /*  3 */ BPF_LDX_MEM(BPF_W, BPF_REG_7, BPF_REG_6, 0),
        /*  4 */ BPF_JMP32_IMM(BPF_JEQ, BPF_REG_7, 0, 4),          /* -> 9 */
        /* 5,6*/ BPF_LD_IMM64(BPF_REG_2, 0x0123456789abcdefULL),
        /*  7 */ BPF_ALU64_REG(BPF_ADD, BPF_REG_0, BPF_REG_2),
        /*  8 */ BPF_JMP_A(1),                                     /* -> 10 */
        /*  9 */ BPF_MOV64_IMM(BPF_REG_0, 0),
        /* 10 */ BPF_EXIT_INSN(),
    };
    //< snippet: demo-program

    size_t slot_count = sizeof(prog) / sizeof(prog[0]);
    printf("Program occupies %zu 8-byte slots (%zu bytes total):\n\n",
           slot_count, sizeof(prog));
    printf("Slot  Raw Little-Endian Bytes    Op   Verifier-Style Assembly\n");
    printf("----  -----------------------    --   --------------------------------------\n");
    disasm_program(prog, slot_count);

    return 0;
}
