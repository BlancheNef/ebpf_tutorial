// code/ch04/decode_insn.c
// Chapter 4: Cracking open 64-bit struct bpf_insn slots byte by byte—opcode classes,
// little-endian register nibbles, signed 16-bit offsets, and the 16-byte LD_IMM64 pair.
// No sudo required.
#include <linux/bpf.h>
#include <stdint.h>
#include <stdio.h>

//> snippet: class-name-helper
static const char *bpf_class_name(uint8_t code) {
    switch (BPF_CLASS(code)) {
    case BPF_LD:    return "BPF_LD    (0x00: special / wide load)";
    case BPF_LDX:   return "BPF_LDX   (0x01: load [src + off] -> dst)";
    case BPF_ST:    return "BPF_ST    (0x02: store imm -> [dst + off])";
    case BPF_STX:   return "BPF_STX   (0x03: store src -> [dst + off])";
    case BPF_ALU:   return "BPF_ALU   (0x04: 32-bit math on w0..w9)";
    case BPF_JMP:   return "BPF_JMP   (0x05: 64-bit jump / call / exit)";
    case BPF_JMP32: return "BPF_JMP32 (0x06: 32-bit jump on w0..w9)";
    case BPF_ALU64: return "BPF_ALU64 (0x07: 64-bit math on r0..r9)";
    default:        return "UNKNOWN";
    }
}
//< snippet: class-name-helper

//> snippet: dump-one-insn
static void inspect_slot(size_t idx, const struct bpf_insn *insn, const char *label) {
    const uint8_t *raw = (const uint8_t *)insn;

    printf("insn[%zu] (%s):\n", idx, label);
    printf("  raw bytes : %02x  %02x  %02x %02x  %02x %02x %02x %02x\n",
           raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7]);
    printf("  byte 0    : code = 0x%02x -> class = %s\n",
           insn->code, bpf_class_name(insn->code));
    printf("  byte 1    : 0x%02x -> src_reg (hi nibble) = R%u, dst_reg (lo nibble) = R%u\n",
           raw[1], insn->src_reg, insn->dst_reg);
    printf("  bytes 2..3: off  = %d (0x%04x)\n",
           insn->off, (uint16_t)insn->off);
    printf("  bytes 4..7: imm  = %d (0x%08x)\n\n",
           insn->imm, (uint32_t)insn->imm);
}
//< snippet: dump-one-insn

//> snippet: reconstruct-imm64
/* Reconstruct a 64-bit constant from a two-slot LD_IMM64 instruction pair. */
static uint64_t decode_ld_imm64(const struct bpf_insn *lo, const struct bpf_insn *hi) {
    /* Cast `imm` (__s32) to uint32_t first so bit 31 does NOT sign-extend! */
    uint64_t low32  = (uint32_t)lo->imm;
    uint64_t high32 = (uint32_t)hi->imm;
    return (high32 << 32) | low32;
}
//< snippet: reconstruct-imm64

int main(void) {
    printf("=== Crafting eBPF Ch04: Inside a 64-Bit Instruction ===\n");
    printf("sizeof(struct bpf_insn) = %zu bytes (%zu bits)\n\n",
           sizeof(struct bpf_insn), sizeof(struct bpf_insn) * 8);

    //> snippet: sample-insns
    struct bpf_insn sample[] = {
        /* [0] ALU64: r6 = r1  (save context pointer in callee-saved R6) */
        {
            .code    = BPF_ALU64 | BPF_MOV | BPF_X, /* 0xbf */
            .dst_reg = BPF_REG_6,
            .src_reg = BPF_REG_1,
            .off     = 0,
            .imm     = 0,
        },
        /* [1] STX: *(u64 *)(r10 - 8) = r6  (spill R6 to top stack slot) */
        {
            .code    = BPF_STX | BPF_MEM | BPF_DW,  /* 0x7b */
            .dst_reg = BPF_REG_10,
            .src_reg = BPF_REG_6,
            .off     = -8,
            .imm     = 0,
        },
        /* [2..3] Wide 16-byte LD_IMM64: r0 = 0x0123456789abcdefULL */
        {
            .code    = BPF_LD | BPF_DW | BPF_IMM,   /* 0x18 */
            .dst_reg = BPF_REG_0,
            .src_reg = 0,
            .off     = 0,
            .imm     = (int32_t)0x89abcdefU,        /* lower 32 bits */
        },
        {
            .code    = 0,                           /* companion slot */
            .dst_reg = 0,
            .src_reg = 0,
            .off     = 0,
            .imm     = (int32_t)0x01234567U,        /* upper 32 bits */
        },
        /* [4] JMP: if r6 == 0 goto +1  (skip next instruction -> land on [6]) */
        {
            .code    = BPF_JMP | BPF_JEQ | BPF_K,   /* 0x15 */
            .dst_reg = BPF_REG_6,
            .src_reg = 0,
            .off     = 1,
            .imm     = 0,
        },
    };
    //< snippet: sample-insns

    inspect_slot(0, &sample[0], "r6 = r1");
    inspect_slot(1, &sample[1], "*(u64 *)(r10 - 8) = r6");
    inspect_slot(2, &sample[2], "LD_IMM64 slot 1/2: r0 = 0x0123456789abcdef");
    inspect_slot(3, &sample[3], "LD_IMM64 slot 2/2: upper 32 bits");
    inspect_slot(4, &sample[4], "if r6 == 0 goto +1");

    uint64_t full64 = decode_ld_imm64(&sample[2], &sample[3]);
    printf("Reconstructed 64-bit constant from insn[2..3]: 0x%016llx\n",
           (unsigned long long)full64);
    printf("Jump target of insn[4] if r6 == 0: PC(4) + 1 + off(%d) = insn[%d]\n",
           sample[4].off, 4 + 1 + sample[4].off);

    return 0;
}
