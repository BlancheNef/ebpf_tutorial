// code/ch03/toy_cpu.c
// Chapter 3: Modeling a single-frame eBPF virtual CPU in C11:
// 11 64-bit registers (R0..R10), a 512-byte downward stack accessed
// safely via memcpy, caller/callee-saved ABI, and 32-bit zero-extension.
#include <linux/bpf.h>
#include <stdalign.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

//> snippet: cpu-struct
#define TINY_BPF_STACK_SIZE 512

struct tiny_bpf_cpu {
    uint64_t regs[MAX_BPF_REG];                    /* 11 x 8 B regs */
    alignas(8) uint8_t stack[TINY_BPF_STACK_SIZE]; /* 512 B frame   */
};
//< snippet: cpu-struct

struct fake_packet_ctx {
    uint32_t packet_len;
    uint32_t port;
};

//> snippet: cpu-reset
/* Simulator entry setup (zeroing is a simulator choice only). */
static void cpu_init_for_entry(struct tiny_bpf_cpu *cpu, void *ctx) {
    memset(cpu, 0, sizeof(*cpu));

    /* Entry ABI: R1 holds context pointer; R10 holds stack ceiling. */
    cpu->regs[BPF_REG_1]  = (uint64_t)(uintptr_t)ctx;
    cpu->regs[BPF_REG_10] =
        (uint64_t)(uintptr_t)(cpu->stack + TINY_BPF_STACK_SIZE);
}
//< snippet: cpu-reset

//> snippet: helper-call-abi
/*
 * Simulate calling `uint64_t helper(a, b)`:
 *   - Reads arguments from R1..R5 and writes return value into R0.
 *   - The ABI permits callees to clobber R1..R5 (we write a visible
 *     marker here; real hardware leaves arbitrary scratch values).
 *   - Preserves callee-saved R6..R9 and read-only frame pointer R10.
 */
static void simulate_helper_add(struct tiny_bpf_cpu *cpu) {
    uint64_t arg1 = cpu->regs[BPF_REG_1];
    uint64_t arg2 = cpu->regs[BPF_REG_2];

    cpu->regs[BPF_REG_0] = arg1 + arg2;

    for (int r = BPF_REG_1; r <= BPF_REG_5; r++) {
        cpu->regs[r] = 0xdeadbeefdeadbeefULL; /* Simulator marker */
    }
}
//< snippet: helper-call-abi

//> snippet: subreg-zero-ext
/* Writing a 32-bit subregister (w0..w9) zeroes bits 63..32. */
static void write_wreg(struct tiny_bpf_cpu *cpu, int reg_num,
                       uint32_t val32) {
    cpu->regs[reg_num] = (uint64_t)val32;
}
//< snippet: subreg-zero-ext

int main(void) {
    printf("=== Crafting eBPF Ch03: Inside the Tiny Virtual CPU ===\n\n");
    if (MAX_BPF_REG != 11 || sizeof(struct tiny_bpf_cpu) != 600) {
        fprintf(stderr, "[FAIL] Unexpected ABI or struct size\n");
        return 1;
    }
    printf("[1] PASS — MAX_BPF_REG = %d, sizeof(tiny_bpf_cpu) = %zu B\n",
           MAX_BPF_REG, sizeof(struct tiny_bpf_cpu));

    struct fake_packet_ctx pkt = { .packet_len = 128, .port = 443 };
    struct tiny_bpf_cpu cpu;
    cpu_init_for_entry(&cpu, &pkt);

    printf("\n[2] Entry State (compare with `0: R1=ctx() R10=fp0`):\n");
    printf("    R1  (ctx pointer)   = 0x%016llx (&pkt)\n",
           (unsigned long long)cpu.regs[BPF_REG_1]);
    printf("    R10 (frame pointer) = 0x%016llx (&stack[512])\n",
           (unsigned long long)cpu.regs[BPF_REG_10]);

    //> snippet: stack-and-call-demo
    /* Step A: Save R1 (ctx) into callee-saved R6 (`r6 = r1`). */
    cpu.regs[BPF_REG_6] = cpu.regs[BPF_REG_1];

    /* Step B: Spill 64-bit 1000 to fp - 8 via memcpy (no aliasing UB). */
    void *fp_minus_8 = (void *)(uintptr_t)(cpu.regs[BPF_REG_10] - 8);
    uint64_t spill_val = 1000;
    memcpy(fp_minus_8, &spill_val, sizeof(spill_val));

    /* Step C: Reload into R1, set R2 = 24, and call helper. */
    uint64_t reload_val = 0;
    memcpy(&reload_val, fp_minus_8, sizeof(reload_val));
    cpu.regs[BPF_REG_1] = reload_val;
    cpu.regs[BPF_REG_2] = 24;
    simulate_helper_add(&cpu);

    /* Step D: Recover ctx safely from R6 and add pkt.packet_len to R0. */
    const struct fake_packet_ctx *saved_ctx =
        (const struct fake_packet_ctx *)(uintptr_t)cpu.regs[BPF_REG_6];
    cpu.regs[BPF_REG_0] += saved_ctx->packet_len;
    //< snippet: stack-and-call-demo

    printf("\n[3] After Helper Call (`r6 = r1`, spill fp-8, `call`):\n");
    printf("    R0  (return value)  = %llu (1000 + 24 + 128)\n",
           (unsigned long long)cpu.regs[BPF_REG_0]);
    printf("    R1  (caller-saved)  = 0x%016llx (clobbered marker)\n",
           (unsigned long long)cpu.regs[BPF_REG_1]);
    printf("    R6  (callee-saved)  = 0x%016llx (still &pkt)\n",
           (unsigned long long)cpu.regs[BPF_REG_6]);
    printf("    Stack [504..511]    = ");
    for (int i = 504; i < 512; i++) {
        printf("%02x ", cpu.stack[i]);
    }
    printf("(0x03e8 LE)\n");

    if (cpu.regs[BPF_REG_0] != 1152ULL ||
        cpu.regs[BPF_REG_6] != (uint64_t)(uintptr_t)&pkt ||
        cpu.stack[504] != 0xe8 || cpu.stack[505] != 0x03) {
        fprintf(stderr, "[3] [FAIL] Stack or call ABI check failed\n");
        return 1;
    }

    /* Demonstrate 32-bit subregister write clearing upper 32 bits. */
    cpu.regs[BPF_REG_3] = 0xffffffff11223344ULL;
    write_wreg(&cpu, BPF_REG_3, 0x55667788U);
    printf("\n[4] 32-Bit Subregister Write (`w3 = 0x55667788`):\n");
    printf("    R3  (upper zeroed)  = 0x%016llx\n",
           (unsigned long long)cpu.regs[BPF_REG_3]);
    if (cpu.regs[BPF_REG_3] != 0x0000000055667788ULL) {
        fprintf(stderr, "[4] [FAIL] Subregister zero-extension failed\n");
        return 1;
    }
    printf("    PASS — All virtual CPU invariants verified.\n");
    return 0;
}
