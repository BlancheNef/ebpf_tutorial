// code/include/tiny_disasm.h
// Shared table-driven eBPF bytecode disassembler modeled on Linux's
// kernel/bpf/disasm.c. Born in Chapter 5 and extended in Chapters 9 & 11.
// Unimplemented or malformed encodings print raw fields + <unsupported>.
#ifndef CRAFTING_EBPF_TINY_DISASM_H
#define CRAFTING_EBPF_TINY_DISASM_H

#include <linux/bpf.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

//> snippet: lookup-tables
/* Indexed by `BPF_OP(code) >> 4` (0x0..0xc; BPF_END left NULL). */
static inline const char *tiny_alu_op_str(uint8_t op) {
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
    };
    return alu_op_table[(op >> 4) & 0x0f];
}

/* Conditional jump operators only (JA/CALL/EXIT separate). */
static inline const char *tiny_jmp_cond_str(uint8_t op) {
    static const char *const jmp_op_table[16] = {
        [BPF_JEQ  >> 4] = "==",
        [BPF_JGT  >> 4] = ">",
        [BPF_JGE  >> 4] = ">=",
        [BPF_JSET >> 4] = "&",
        [BPF_JNE  >> 4] = "!=",
        [BPF_JSGT >> 4] = "s>",
        [BPF_JSGE >> 4] = "s>=",
        [BPF_JLT  >> 4] = "<",
        [BPF_JLE  >> 4] = "<=",
        [BPF_JSLT >> 4] = "s<",
        [BPF_JSLE >> 4] = "s<=",
    };
    return jmp_op_table[(op >> 4) & 0x0f];
}

/* Indexed by `BPF_SIZE(code) >> 3` (values 0..3). */
static inline const char *tiny_mem_size_str(uint8_t code) {
    static const char *const mem_size_table[4] = {
        [BPF_W  >> 3] = "u32",
        [BPF_H  >> 3] = "u16",
        [BPF_B  >> 3] = "u8",
        [BPF_DW >> 3] = "u64",
    };
    return mem_size_table[(BPF_SIZE(code) >> 3) & 0x03];
}
//< snippet: lookup-tables

//> snippet: helper-xmacro
/* Populate 200+ helper names from <linux/bpf.h> __BPF_FUNC_MAPPER. */
static inline const char *tiny_lookup_helper_name(int32_t imm) {
#define TINY_BPF_HELPER_ENTRY(name) [BPF_FUNC_##name] = "bpf_" #name
    static const char *const helper_name_table[] = {
        __BPF_FUNC_MAPPER(TINY_BPF_HELPER_ENTRY)
    };
#undef TINY_BPF_HELPER_ENTRY
    int max_id = (int)(sizeof(helper_name_table) /
                       sizeof(helper_name_table[0]));
    if (imm >= 0 && imm < max_id && helper_name_table[imm] != NULL) {
        return helper_name_table[imm];
    }
    return "unknown_helper";
}
//< snippet: helper-xmacro

static inline void tiny_disasm_unsupported(FILE *out,
                                           const struct bpf_insn *in) {
    fprintf(out,
            "<unsupported op=0x%02x dst=%u src=%u off=%d imm=0x%x>\n",
            in->code, in->dst_reg, in->src_reg,
            in->off, (uint32_t)in->imm);
}

static inline void tiny_print_prefix(FILE *out, size_t pc,
                                     const struct bpf_insn *in,
                                     bool show_raw_bytes) {
    if (show_raw_bytes) {
        const uint8_t *b = (const uint8_t *)in;
        fprintf(out,
                "%3zu:  %02x %02x %02x %02x %02x %02x %02x %02x"
                "    (%02x) ",
                pc, b[0], b[1], b[2], b[3],
                b[4], b[5], b[6], b[7], in->code);
    } else {
        fprintf(out, "  %2zu: (%02x) ", pc, in->code);
    }
}

//> snippet: disasm-pseudo-map
/* Chapter 9 extension: decode pseudo-LD_IMM64 Map relocations. */
static inline bool
tiny_disasm_pseudo_ldimm64(FILE *out, const struct bpf_insn *lo,
                           const struct bpf_insn *hi) {
    if (lo->src_reg == BPF_PSEUDO_MAP_FD && hi->imm == 0) {
        fprintf(out, "r%u = map_fd(%d)  [BPF_PSEUDO_MAP_FD]\n",
                lo->dst_reg, lo->imm);
        return true;
    }
    if (lo->src_reg == BPF_PSEUDO_MAP_VALUE) {
        fprintf(out,
                "r%u = map_val(fd=%d) + %d  [BPF_PSEUDO_MAP_VALUE]\n",
                lo->dst_reg, lo->imm, hi->imm);
        return true;
    }
    return false;
}
//< snippet: disasm-pseudo-map

//> snippet: disasm-atomic
/* Chapter 11 extension: decode 32/64-bit BPF_STX | BPF_ATOMIC. */
static inline bool tiny_disasm_atomic(FILE *out,
                                      const struct bpf_insn *in) {
    uint8_t sz_bits = BPF_SIZE(in->code);
    if (sz_bits != BPF_W && sz_bits != BPF_DW) return false;
    const char *sz = tiny_mem_size_str(in->code);
    const char *aw = (sz_bits == BPF_DW) ? "atomic64" : "atomic";
    char rch = (sz_bits == BPF_DW) ? 'r' : 'w';

    if (in->imm == BPF_XCHG) {
        fprintf(out, "%c%u = %s_xchg((%s *)(r%u %+d), %c%u)\n",
                rch, in->src_reg, aw, sz,
                in->dst_reg, in->off, rch, in->src_reg);
        return true;
    }
    if (in->imm == BPF_CMPXCHG) {
        fprintf(out, "%c0 = %s_cmpxchg((%s *)(r%u %+d), %c0, %c%u)\n",
                rch, aw, sz, in->dst_reg, in->off,
                rch, rch, in->src_reg);
        return true;
    }

    const char *lock_op = NULL;
    const char *fetch_op = NULL;
    switch ((uint32_t)in->imm & ~(uint32_t)BPF_FETCH) {
    case BPF_ADD: lock_op = "+="; fetch_op = "fetch_add"; break;
    case BPF_OR:  lock_op = "|="; fetch_op = "fetch_or";  break;
    case BPF_AND: lock_op = "&="; fetch_op = "fetch_and"; break;
    case BPF_XOR: lock_op = "^="; fetch_op = "fetch_xor"; break;
    default:      return false;
    }
    if ((uint32_t)in->imm & ~((uint32_t)0xf0U | (uint32_t)BPF_FETCH)) {
        return false;
    }
    if (in->imm & BPF_FETCH) {
        fprintf(out, "%c%u = %s_%s((%s *)(r%u %+d), %c%u)\n",
                rch, in->src_reg, aw, fetch_op, sz,
                in->dst_reg, in->off, rch, in->src_reg);
    } else {
        fprintf(out, "lock *(%s *)(r%u %+d) %s %c%u\n",
                sz, in->dst_reg, in->off, lock_op, rch, in->src_reg);
    }
    return true;
}
//< snippet: disasm-atomic

//> snippet: disasm-loop
/*
 * Disassemble `count` 8-byte slots (`pc += 1`, or `pc += 2` on wide).
 * Unimplemented encodings emit raw fields + `<unsupported>`.
 */
static inline void tiny_disasm_fprint(FILE *out,
                                      const struct bpf_insn *insns,
                                      size_t count,
                                      bool show_raw_bytes) {
    size_t pc = 0;
    while (pc < count) {
        const struct bpf_insn *in = &insns[pc];
        uint8_t cls = BPF_CLASS(in->code);

        /* Two-slot 16-byte LD_IMM64 (`code == 0x18`). */
        if (in->code == (BPF_LD | BPF_DW | BPF_IMM)) {
            tiny_print_prefix(out, pc, in, show_raw_bytes);
            if (pc + 1 >= count) {
                fprintf(out, "<ERROR: truncated LD_IMM64!>\n");
                break;
            }
            const struct bpf_insn *hi = &insns[pc + 1];
            bool hi_clean = (in->off == 0 && hi->code == 0 &&
                             hi->dst_reg == 0 && hi->src_reg == 0 &&
                             hi->off == 0);
            if (!hi_clean) {
                tiny_disasm_unsupported(out, in);
            } else if (in->src_reg == 0) {
                uint64_t imm64 = ((uint64_t)(uint32_t)hi->imm << 32) |
                                 (uint32_t)in->imm;
                fprintf(out, "r%u = 0x%llx ll\n",
                        in->dst_reg, (unsigned long long)imm64);
            } else if (!tiny_disasm_pseudo_ldimm64(out, in, hi)) {
                tiny_disasm_unsupported(out, in);
            }
            if (show_raw_bytes) {
                const uint8_t *b2 = (const uint8_t *)hi;
                fprintf(out,
                        " +1:  %02x %02x %02x %02x %02x %02x %02x %02x"
                        "         ; companion slot %zu\n",
                        b2[0], b2[1], b2[2], b2[3],
                        b2[4], b2[5], b2[6], b2[7], pc + 1);
            }
            pc += 2;
            continue;
        }

        tiny_print_prefix(out, pc, in, show_raw_bytes);

        if (cls == BPF_ALU64 || cls == BPF_ALU) {
            char rch = (cls == BPF_ALU) ? 'w' : 'r';
            uint8_t op = BPF_OP(in->code);
            const char *op_str = tiny_alu_op_str(op);

            if (in->off != 0 || !op_str) {
                tiny_disasm_unsupported(out, in);
            } else if (op == BPF_NEG) {
                if (BPF_SRC(in->code) == BPF_K &&
                    in->src_reg == 0 && in->imm == 0) {
                    fprintf(out, "%c%u = -%c%u\n",
                            rch, in->dst_reg, rch, in->dst_reg);
                } else {
                    tiny_disasm_unsupported(out, in);
                }
            } else if (BPF_SRC(in->code) == BPF_X && in->imm == 0) {
                fprintf(out, "%c%u %s %c%u\n",
                        rch, in->dst_reg, op_str, rch, in->src_reg);
            } else if (BPF_SRC(in->code) == BPF_K &&
                       in->src_reg == 0) {
                fprintf(out, "%c%u %s %d\n",
                        rch, in->dst_reg, op_str, in->imm);
            } else {
                tiny_disasm_unsupported(out, in);
            }
        } else if (cls == BPF_LDX && BPF_MODE(in->code) == BPF_MEM &&
                   in->imm == 0) {
            fprintf(out, "r%u = *(%s *)(r%u %+d)\n",
                    in->dst_reg, tiny_mem_size_str(in->code),
                    in->src_reg, in->off);
        } else if (cls == BPF_STX && BPF_MODE(in->code) == BPF_MEM &&
                   in->imm == 0) {
            fprintf(out, "*(%s *)(r%u %+d) = r%u\n",
                    tiny_mem_size_str(in->code),
                    in->dst_reg, in->off, in->src_reg);
        } else if (cls == BPF_ST && BPF_MODE(in->code) == BPF_MEM &&
                   in->src_reg == 0) {
            fprintf(out, "*(%s *)(r%u %+d) = %d\n",
                    tiny_mem_size_str(in->code),
                    in->dst_reg, in->off, in->imm);
        } else if (cls == BPF_STX &&
                   BPF_MODE(in->code) == BPF_ATOMIC) {
            if (!tiny_disasm_atomic(out, in)) {
                tiny_disasm_unsupported(out, in);
            }
        } else if (cls == BPF_JMP || cls == BPF_JMP32) {
            char rch = (cls == BPF_JMP32) ? 'w' : 'r';
            uint8_t op = BPF_OP(in->code);
            const char *op_str = tiny_jmp_cond_str(op);
            long target = (long)pc + 1 + in->off;

            if (in->code == (BPF_JMP | BPF_EXIT) &&
                in->dst_reg == 0 && in->src_reg == 0 &&
                in->off == 0 && in->imm == 0) {
                fprintf(out, "exit\n");
            } else if (in->code == (BPF_JMP | BPF_CALL) &&
                       in->dst_reg == 0 && in->src_reg == 0 &&
                       in->off == 0) {
                fprintf(out, "call %s#%d\n",
                        tiny_lookup_helper_name(in->imm), in->imm);
            } else if (in->code == (BPF_JMP | BPF_JA) &&
                       in->dst_reg == 0 && in->src_reg == 0 &&
                       in->imm == 0) {
                fprintf(out, "goto pc%+d  [-> %ld]\n",
                        in->off, target);
            } else if (op_str && BPF_SRC(in->code) == BPF_X &&
                       in->imm == 0) {
                fprintf(out, "if %c%u %s %c%u goto pc%+d  [-> %ld]\n",
                        rch, in->dst_reg, op_str, rch, in->src_reg,
                        in->off, target);
            } else if (op_str && BPF_SRC(in->code) == BPF_K &&
                       in->src_reg == 0) {
                fprintf(out, "if %c%u %s 0x%x goto pc%+d  [-> %ld]\n",
                        rch, in->dst_reg, op_str, (uint32_t)in->imm,
                        in->off, target);
            } else {
                tiny_disasm_unsupported(out, in);
            }
        } else {
            tiny_disasm_unsupported(out, in);
        }

        pc += 1;
    }
}

static inline void tiny_disasm_program(const struct bpf_insn *insns,
                                       size_t count) {
    tiny_disasm_fprint(stdout, insns, count, true);
}

static inline void tiny_disasm_listing(const struct bpf_insn *insns,
                                       size_t count) {
    tiny_disasm_fprint(stdout, insns, count, false);
}
//< snippet: disasm-loop

#endif /* CRAFTING_EBPF_TINY_DISASM_H */
