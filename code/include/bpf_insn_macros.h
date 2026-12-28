// code/include/bpf_insn_macros.h
// Clean, kernel-compatible C99 instruction-builder macros modeled directly on
// Linux's include/linux/filter.h. Shared across chapters via `-I../include`.
#ifndef CRAFTING_EBPF_INSN_MACROS_H
#define CRAFTING_EBPF_INSN_MACROS_H

#include <linux/bpf.h>
#include <stdint.h>

//> snippet: macro-alu-mov
/* 64-bit and 32-bit register/immediate moves (`dst = src` / `dst = imm`) */
#define BPF_MOV64_REG(DST, SRC)                                  \
    ((struct bpf_insn){                                          \
        .code = BPF_ALU64 | BPF_MOV | BPF_X,                     \
        .dst_reg = (DST), .src_reg = (SRC), .off = 0, .imm = 0 })

#define BPF_MOV64_IMM(DST, IMM)                                  \
    ((struct bpf_insn){                                          \
        .code = BPF_ALU64 | BPF_MOV | BPF_K,                     \
        .dst_reg = (DST), .src_reg = 0, .off = 0, .imm = (IMM) })

#define BPF_MOV32_IMM(DST, IMM)                                  \
    ((struct bpf_insn){                                          \
        .code = BPF_ALU | BPF_MOV | BPF_K,                       \
        .dst_reg = (DST), .src_reg = 0, .off = 0, .imm = (IMM) })

/* General 64-bit and 32-bit ALU operations (`dst OP= src` / `dst OP= imm`) */
#define BPF_ALU64_REG(OP, DST, SRC)                              \
    ((struct bpf_insn){                                          \
        .code = BPF_ALU64 | BPF_OP(OP) | BPF_X,                  \
        .dst_reg = (DST), .src_reg = (SRC), .off = 0, .imm = 0 })

#define BPF_ALU64_IMM(OP, DST, IMM)                              \
    ((struct bpf_insn){                                          \
        .code = BPF_ALU64 | BPF_OP(OP) | BPF_K,                  \
        .dst_reg = (DST), .src_reg = 0, .off = 0, .imm = (IMM) })

#define BPF_ALU32_IMM(OP, DST, IMM)                              \
    ((struct bpf_insn){                                          \
        .code = BPF_ALU | BPF_OP(OP) | BPF_K,                    \
        .dst_reg = (DST), .src_reg = 0, .off = 0, .imm = (IMM) })
//< snippet: macro-alu-mov

//> snippet: macro-mem-ldimm64
/* Standard `[reg + off]` memory loads and stores (SIZE: BPF_B, BPF_H, BPF_W, BPF_DW) */
#define BPF_LDX_MEM(SIZE, DST, SRC, OFF)                         \
    ((struct bpf_insn){                                          \
        .code = BPF_LDX | BPF_SIZE(SIZE) | BPF_MEM,              \
        .dst_reg = (DST), .src_reg = (SRC), .off = (OFF), .imm = 0 })

#define BPF_STX_MEM(SIZE, DST, SRC, OFF)                         \
    ((struct bpf_insn){                                          \
        .code = BPF_STX | BPF_SIZE(SIZE) | BPF_MEM,              \
        .dst_reg = (DST), .src_reg = (SRC), .off = (OFF), .imm = 0 })

#define BPF_ST_MEM(SIZE, DST, OFF, IMM)                          \
    ((struct bpf_insn){                                          \
        .code = BPF_ST | BPF_SIZE(SIZE) | BPF_MEM,               \
        .dst_reg = (DST), .src_reg = 0, .off = (OFF), .imm = (IMM) })

/* Wide 16-byte load (`LD_IMM64`): expands to TWO consecutive struct bpf_insn slots! */
#define BPF_LD_IMM64_RAW(DST, SRC, IMM64)                        \
    ((struct bpf_insn){                                          \
        .code = BPF_LD | BPF_DW | BPF_IMM,                       \
        .dst_reg = (DST), .src_reg = (SRC), .off = 0,            \
        .imm = (int32_t)(uint32_t)(IMM64) }),                    \
    ((struct bpf_insn){                                          \
        .code = 0, .dst_reg = 0, .src_reg = 0, .off = 0,         \
        .imm = (int32_t)(uint32_t)(((uint64_t)(IMM64)) >> 32) })

#define BPF_LD_IMM64(DST, IMM64) BPF_LD_IMM64_RAW(DST, 0, IMM64)
//< snippet: macro-mem-ldimm64

//> snippet: macro-ld-map-fd
/* Pseudo LD_IMM64 (`src_reg = 1`): kernel replaces `MAP_FD` with `struct bpf_map *`! */
#define BPF_LD_MAP_FD(DST, MAP_FD) \
    BPF_LD_IMM64_RAW(DST, BPF_PSEUDO_MAP_FD, (uint32_t)(MAP_FD))
//< snippet: macro-ld-map-fd

//> snippet: macro-atomic
/* Multi-CPU atomic memory update (`lock *(SIZE *)(dst + off) OP= src`, RFC 9669 §5.3) */
#define BPF_ATOMIC_OP(SIZE, OP, DST, SRC, OFF)                   \
    ((struct bpf_insn){                                          \
        .code = BPF_STX | BPF_SIZE(SIZE) | BPF_ATOMIC,           \
        .dst_reg = (DST), .src_reg = (SRC), .off = (OFF), .imm = (OP) })
//< snippet: macro-atomic

//> snippet: macro-jmp-call
/* Unconditional & conditional branches (`target = PC + 1 + OFF`), helper calls, exit */
#define BPF_JMP_A(OFF)                                           \
    ((struct bpf_insn){                                          \
        .code = BPF_JMP | BPF_JA,                                \
        .dst_reg = 0, .src_reg = 0, .off = (OFF), .imm = 0 })

#define BPF_JMP_REG(OP, DST, SRC, OFF)                           \
    ((struct bpf_insn){                                          \
        .code = BPF_JMP | BPF_OP(OP) | BPF_X,                    \
        .dst_reg = (DST), .src_reg = (SRC), .off = (OFF), .imm = 0 })

#define BPF_JMP_IMM(OP, DST, IMM, OFF)                           \
    ((struct bpf_insn){                                          \
        .code = BPF_JMP | BPF_OP(OP) | BPF_K,                    \
        .dst_reg = (DST), .src_reg = 0, .off = (OFF), .imm = (IMM) })

#define BPF_JMP32_IMM(OP, DST, IMM, OFF)                         \
    ((struct bpf_insn){                                          \
        .code = BPF_JMP32 | BPF_OP(OP) | BPF_K,                  \
        .dst_reg = (DST), .src_reg = 0, .off = (OFF), .imm = (IMM) })

#define BPF_EMIT_CALL(FUNC_ID)                                   \
    ((struct bpf_insn){                                          \
        .code = BPF_JMP | BPF_CALL,                              \
        .dst_reg = 0, .src_reg = 0, .off = 0, .imm = (FUNC_ID) })

#define BPF_EXIT_INSN()                                          \
    ((struct bpf_insn){                                          \
        .code = BPF_JMP | BPF_EXIT,                              \
        .dst_reg = 0, .src_reg = 0, .off = 0, .imm = 0 })
//< snippet: macro-jmp-call

#endif /* CRAFTING_EBPF_INSN_MACROS_H */
