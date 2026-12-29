// code/ch04/decode_insn.c
// Chapter 4: Cracking open 64-bit struct bpf_insn slots byte by byte:
// opcode classes, register nibbles (including unused 0 nibbles),
// signed 16-bit offsets, and the 16-byte LD_IMM64 pair.
#include <linux/bpf.h>
#include <stdint.h>
#include <stdio.h>

//> snippet: class-name-helper
static const char *bpf_class_name(uint8_t code) {
    switch (BPF_CLASS(code)) {
    case BPF_LD:    return "BPF_LD    (0x00: wide / special load)";
    case BPF_LDX:   return "BPF_LDX   (0x01: load [src+off] -> dst)";
    case BPF_ST:    return "BPF_ST    (0x02: store imm -> [dst+off])";
    case BPF_STX:   return "BPF_STX   (0x03: store src -> [dst+off])";
    case BPF_ALU:   return "BPF_ALU   (0x04: 32-bit math on w0..w9)";
    case BPF_JMP:   return "BPF_JMP   (0x05: 64-bit jump/call/exit)";
    case BPF_JMP32: return "BPF_JMP32 (0x06: 32-bit jump on w0..w9)";
    case BPF_ALU64: return "BPF_ALU64 (0x07: 64-bit math on r0..r9)";
    default:        return "UNKNOWN";
    }
}
//< snippet: class-name-helper

/* Format a 4-bit register nibble, distinguishing R0 from unused 0. */
static void format_nibble(char *buf, size_t sz, uint8_t reg,
                          int is_used, const char *unused_note) {
    if (is_used) {
        snprintf(buf, sz, "R%u", reg);
    } else {
        snprintf(buf, sz, "%u (%s)", reg, unused_note);
    }
}

//> snippet: dump-one-insn
static void inspect_slot(size_t idx, const struct bpf_insn *insn,
                         int is_imm64_hi, const char *label) {
    const uint8_t *raw = (const uint8_t *)insn;
    uint8_t cls = BPF_CLASS(insn->code);
    uint8_t op  = BPF_OP(insn->code);
    int uses_dst = !is_imm64_hi;
    int uses_src = !is_imm64_hi;
    const char *src_note = "unused";
    const char *dst_note = "unused";

    if (!is_imm64_hi) {
        if (cls == BPF_ALU || cls == BPF_ALU64) {
            uses_src = (BPF_SRC(insn->code) == BPF_X &&
                        op != BPF_NEG && op != BPF_END);
            src_note = "unused, BPF_K";
        } else if (cls == BPF_JMP || cls == BPF_JMP32) {
            if (op == BPF_JA || op == BPF_CALL || op == BPF_EXIT) {
                uses_dst = 0;
                uses_src = 0;
            } else {
                uses_src = (BPF_SRC(insn->code) == BPF_X);
                src_note = "unused, BPF_K";
            }
        } else if (cls == BPF_ST) {
            uses_src = 0;
        } else if (cls == BPF_LD) {
            uses_src = 0;
            src_note = "pseudo-tag=0";
        }
    }

    char src_str[32], dst_str[32];
    format_nibble(src_str, sizeof(src_str), insn->src_reg,
                  uses_src, src_note);
    format_nibble(dst_str, sizeof(dst_str), insn->dst_reg,
                  uses_dst, dst_note);

    printf("fragment[%zu] (%s):\n", idx, label);
    printf("  raw bytes : %02x %02x %02x %02x %02x %02x %02x %02x\n",
           raw[0], raw[1], raw[2], raw[3],
           raw[4], raw[5], raw[6], raw[7]);
    printf("  byte 0    : 0x%02x -> %s\n",
           insn->code, bpf_class_name(insn->code));
    printf("  byte 1    : 0x%02x -> src=%s, dst=%s\n",
           raw[1], src_str, dst_str);
    printf("  bytes 2..3: off = %d (0x%04x)\n",
           insn->off, (uint16_t)insn->off);
    printf("  bytes 4..7: imm = %d (0x%08x)\n\n",
           insn->imm, (uint32_t)insn->imm);
}
//< snippet: dump-one-insn

//> snippet: reconstruct-imm64
/* Reconstruct 64-bit value from a two-slot LD_IMM64 pair. */
static uint64_t decode_ld_imm64(const struct bpf_insn *lo,
                                const struct bpf_insn *hi) {
    /* Cast __s32 to uint32_t first (prevents sign-extension). */
    uint64_t low32  = (uint32_t)lo->imm;
    uint64_t high32 = (uint32_t)hi->imm;
    return (high32 << 32) | low32;
}
//< snippet: reconstruct-imm64

int main(void) {
    printf("=== Crafting eBPF Ch04: Inside a 64-Bit Instruction ===\n");
    if (sizeof(struct bpf_insn) != 8) {
        fprintf(stderr, "[FAIL] Expected 8-byte struct bpf_insn\n");
        return 1;
    }
    printf("sizeof(struct bpf_insn) = %zu bytes (64 bits)\n\n",
           sizeof(struct bpf_insn));

    //> snippet: sample-insns
    /* A 5-slot decoding fragment (not a complete loadable program). */
    struct bpf_insn fragment[] = {
        /* [0] ALU64: r6 = r1  (save ctx pointer in callee-saved R6) */
        {
            .code    = BPF_ALU64 | BPF_MOV | BPF_X, /* 0xbf */
            .dst_reg = BPF_REG_6,
            .src_reg = BPF_REG_1,
            .off     = 0,
            .imm     = 0,
        },
        /* [1] STX: *(u64 *)(r10 - 8) = r6  (spill R6 to stack) */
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
            .imm     = (int32_t)0x89abcdefU,        /* low 32 bits  */
        },
        {
            .code    = 0,                           /* slot 2 of 2  */
            .dst_reg = 0,
            .src_reg = 0,
            .off     = 0,
            .imm     = (int32_t)0x01234567U,        /* high 32 bits */
        },
        /* [4] JMP: if r6 == 0 goto +1  (target = 4 + 1 + 1 = 6) */
        {
            .code    = BPF_JMP | BPF_JEQ | BPF_K,   /* 0x15 */
            .dst_reg = BPF_REG_6,
            .src_reg = 0,
            .off     = 1,
            .imm     = 0,
        },
    };
    //< snippet: sample-insns

    inspect_slot(0, &fragment[0], 0, "r6 = r1");
    inspect_slot(1, &fragment[1], 0, "*(u64 *)(r10 - 8) = r6");
    inspect_slot(2, &fragment[2], 0, "LD_IMM64 slot 1/2: low 32b");
    inspect_slot(3, &fragment[3], 1, "LD_IMM64 slot 2/2: high 32b");
    inspect_slot(4, &fragment[4], 0, "if r6 == 0 goto +1");

    uint64_t full64 = decode_ld_imm64(&fragment[2], &fragment[3]);
    int target = 4 + 1 + fragment[4].off;
    printf("Reconstructed 64-bit constant : 0x%016llx\n",
           (unsigned long long)full64);
    printf("Branch target of fragment[4]  : PC(4) + 1 + off(%d) = slot %d\n"
           "                                (outside 5-slot fragment[0..4])\n",
           fragment[4].off, target);

    const uint8_t *b1 = (const uint8_t *)&fragment[1];
    if (full64 != 0x0123456789abcdefULL || target != 6 ||
        b1[0] != 0x7b || b1[1] != 0x6a) {
        fprintf(stderr, "[FAIL] Instruction decode invariant failed\n");
        return 1;
    }
    printf("PASS — All instruction decoding checks verified.\n");
    return 0;
}
