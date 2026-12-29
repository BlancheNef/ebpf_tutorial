// code/ch05/tiny_disasm.c
// Chapter 5: Testing our shared C99 instruction-builder macros
// (code/include/bpf_insn_macros.h) and shared table-driven disassembler
// (code/include/tiny_disasm.h), including unsupported & truncated guards.
#include "bpf_insn_macros.h"
#include "tiny_disasm.h"
#include <stdio.h>
#include <string.h>

static int capture_disasm(const struct bpf_insn *insns, size_t cnt,
                          char *buf, size_t cap) {
    FILE *tmp = tmpfile();
    if (!tmp) return -1;
    tiny_disasm_fprint(tmp, insns, cnt, false);
    rewind(tmp);
    size_t n = fread(buf, 1, cap - 1, tmp);
    buf[n] = '\0';
    fclose(tmp);
    return 0;
}

int main(void) {
    printf("=== Crafting eBPF Ch05: A Tiny Table-Driven Disassembler ===\n\n");

    //> snippet: demo-program
    /*
     * A 10-instruction (11-slot) program built with our C99 macros:
     *   Save ctx (R1 -> R6), read clock via helper #5, spill to fp-8,
     *   check 32-bit length at [R6+0], load 64-bit constant, and exit.
     */
    const struct bpf_insn prog[] = {
        /*  0 */ BPF_MOV64_REG(BPF_REG_6, BPF_REG_1),
        /*  1 */ BPF_EMIT_CALL(BPF_FUNC_ktime_get_ns),
        /*  2 */ BPF_STX_MEM(BPF_DW, BPF_REG_10, BPF_REG_0, -8),
        /*  3 */ BPF_LDX_MEM(BPF_W, BPF_REG_7, BPF_REG_6, 0),
        /*  4 */ BPF_JMP32_IMM(BPF_JEQ, BPF_REG_7, 0, 4), /* -> 9  */
        /* 5,6*/ BPF_LD_IMM64(BPF_REG_2, 0x0123456789abcdefULL),
        /*  7 */ BPF_ALU64_REG(BPF_ADD, BPF_REG_0, BPF_REG_2),
        /*  8 */ BPF_JMP_A(1),                            /* -> 10 */
        /*  9 */ BPF_MOV64_IMM(BPF_REG_0, 0),
        /* 10 */ BPF_EXIT_INSN(),
    };
    //< snippet: demo-program

    size_t slot_count = sizeof(prog) / sizeof(prog[0]);
    if (slot_count != 11) {
        fprintf(stderr, "[FAIL] Expected 11 slots, got %zu\n", slot_count);
        return 1;
    }

    printf("[1] Disassembling 10-Instruction (%zu-Slot) Program:\n\n",
           slot_count);
    printf("Slot  Raw Little-Endian Bytes    Op   Verifier-Style Assembly\n");
    printf("----  -----------------------    --   "
           "----------------------------------\n");
    tiny_disasm_program(prog, slot_count);

    //> snippet: disasm-guards
    /*
     * Unimplemented or truncated encodings must report raw fields +
     * `<unsupported ...>` or `<ERROR ...>`, never bogus mnemonics!
     */
    const struct bpf_insn edge_cases[] = {
        /* [0] BPF_END (0xdc, be16 r1): left for Challenge 2 */
        { .code = BPF_ALU | BPF_END | BPF_TO_BE,
          .dst_reg = BPF_REG_1, .imm = 16 },
        /* [1] CPUv4 JMP32 | JA (0x06, imm=2): not in base subset */
        { .code = BPF_JMP32 | BPF_JA, .imm = 2 },
        /* [2] Truncated 1-slot LD_IMM64 at end of array! */
        { .code = BPF_LD | BPF_DW | BPF_IMM, .dst_reg = BPF_REG_0 },
    };
    //< snippet: disasm-guards

    printf("\n[2] Defensive Guards (Unimplemented & Truncated Encodings):\n");
    tiny_disasm_listing(edge_cases,
                        sizeof(edge_cases) / sizeof(edge_cases[0]));

    char cap[1024];
    if (capture_disasm(edge_cases, 3, cap, sizeof(cap)) < 0 ||
        !strstr(cap, "<unsupported op=0xdc dst=1 src=0 off=0 imm=0x10>") ||
        !strstr(cap, "<unsupported op=0x06 dst=0 src=0 off=0 imm=0x2>") ||
        !strstr(cap, "<ERROR: truncated LD_IMM64!>")) {
        fprintf(stderr, "[FAIL] Defensive disassembler guard failed\n");
        return 1;
    }

    printf("    PASS — All disassembler formatting & guard checks verified.\n");
    return 0;
}
