// code/ch03/toy_cpu.c
// Chapter 3: Seeing the eBPF virtual CPU as a plain C struct—11 registers (R0..R10),
// a fixed 512-byte downward-growing stack, caller- vs. callee-saved helper calls,
// and 32-bit subregister zero-extension. No sudo required.
#include <linux/bpf.h>
#include <stdalign.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

//> snippet: cpu-struct
#define TINY_BPF_STACK_SIZE 512

struct tiny_bpf_cpu {
    uint64_t regs[MAX_BPF_REG];                    /* R0..R10 (11 x 64-bit registers) */
    alignas(8) uint8_t stack[TINY_BPF_STACK_SIZE]; /* Fixed 512-byte private stack    */
};
//< snippet: cpu-struct

struct fake_packet_ctx {
    uint32_t packet_len;
    uint32_t port;
};

//> snippet: cpu-reset
/* Set up initial register state right before instruction 0 executes. */
static void cpu_init_for_entry(struct tiny_bpf_cpu *cpu, void *ctx) {
    memset(cpu, 0, sizeof(*cpu));

    /* Entry contract: R1 points to the event context; R10 points to stack top (fp0). */
    cpu->regs[BPF_REG_1]  = (uint64_t)(uintptr_t)ctx;
    cpu->regs[BPF_REG_10] = (uint64_t)(uintptr_t)(cpu->stack + TINY_BPF_STACK_SIZE);
}
//< snippet: cpu-reset

//> snippet: helper-call-abi
/*
 * Simulate calling a kernel helper function `uint64_t helper(a, b)`:
 *   - Reads arguments from R1..R5
 *   - Writes return value into R0
 *   - Clobbers caller-saved scratch registers R1..R5!
 *   - Preserves callee-saved registers R6..R9 and frame pointer R10.
 */
static void simulate_helper_add(struct tiny_bpf_cpu *cpu) {
    uint64_t arg1 = cpu->regs[BPF_REG_1];
    uint64_t arg2 = cpu->regs[BPF_REG_2];

    cpu->regs[BPF_REG_0] = arg1 + arg2;

    for (int r = BPF_REG_1; r <= BPF_REG_5; r++) {
        cpu->regs[r] = 0xdeadbeefdeadbeefULL; /* Clobbered by callee! */
    }
}
//< snippet: helper-call-abi

//> snippet: subreg-zero-ext
/* Writing to a 32-bit subregister (W0..W9) zeroes the upper 32 bits of R0..R9. */
static void write_wreg(struct tiny_bpf_cpu *cpu, int reg_num, uint32_t val32) {
    cpu->regs[reg_num] = (uint64_t)val32; /* Upper 32 bits become 0x00000000 */
}
//< snippet: subreg-zero-ext

int main(void) {
    printf("=== Crafting eBPF Ch03: Inside the Tiny Virtual CPU ===\n\n");
    printf("[1] UAPI Register Count: MAX_BPF_REG = %d (R0 through R10)\n", MAX_BPF_REG);

    struct fake_packet_ctx pkt = { .packet_len = 128, .port = 443 };
    struct tiny_bpf_cpu cpu;
    cpu_init_for_entry(&cpu, &pkt);

    printf("\n[2] Entry State (compare with Ch01 Verifier log `0: R1=ctx() R10=fp0`):\n");
    printf("    R1  (ctx pointer)   = 0x%016llx (&pkt)\n",
           (unsigned long long)cpu.regs[BPF_REG_1]);
    printf("    R10 (frame pointer) = 0x%016llx (&stack[512], top of 512B stack)\n",
           (unsigned long long)cpu.regs[BPF_REG_10]);

    //> snippet: stack-and-call-demo
    /* Step A: Save R1 (ctx) into callee-saved R6 before calling any helper! (`r6 = r1`) */
    cpu.regs[BPF_REG_6] = cpu.regs[BPF_REG_1];

    /* Step B: Spill a 64-bit local value onto the stack at fp - 8 (`*(u64 *)(r10 - 8) = 1000`) */
    uint64_t *slot_fp_minus_8 = (uint64_t *)(uintptr_t)(cpu.regs[BPF_REG_10] - 8);
    *slot_fp_minus_8 = 1000;

    /* Step C: Place two arguments in R1 and R2, then call our helper (`call helper`) */
    cpu.regs[BPF_REG_1] = *slot_fp_minus_8;
    cpu.regs[BPF_REG_2] = 24;
    simulate_helper_add(&cpu);

    /* Step D: Recover `ctx` safely from callee-saved R6 and add `pkt->packet_len` to R0! */
    const struct fake_packet_ctx *saved_ctx =
        (const struct fake_packet_ctx *)(uintptr_t)cpu.regs[BPF_REG_6];
    cpu.regs[BPF_REG_0] += saved_ctx->packet_len;
    //< snippet: stack-and-call-demo

    printf("\n[3] After Helper Call (`r6 = r1`, stack write at `r10 - 8`, `call`):\n");
    printf("    R0  (return value)       = %llu (1000 + 24 + 128)\n",
           (unsigned long long)cpu.regs[BPF_REG_0]);
    printf("    R1  (caller-saved, dead) = 0x%016llx (clobbered by helper!)\n",
           (unsigned long long)cpu.regs[BPF_REG_1]);
    printf("    R6  (callee-saved, safe) = 0x%016llx (still points to &pkt!)\n",
           (unsigned long long)cpu.regs[BPF_REG_6]);
    printf("    Stack bytes [504..511]   = ");
    for (int i = 504; i < 512; i++) {
        printf("%02x ", cpu.stack[i]);
    }
    printf("(1000 = 0x03e8 in little-endian)\n");

    /* Demonstrate 32-bit subregister write clearing upper 32 bits. */
    cpu.regs[BPF_REG_3] = 0xffffffff11223344ULL;
    write_wreg(&cpu, BPF_REG_3, 0x55667788U);
    printf("\n[4] 32-Bit Subregister Write (`w3 = 0x55667788` on `0xffffffff11223344`):\n");
    printf("    R3  (upper 32b zeroed)   = 0x%016llx\n",
           (unsigned long long)cpu.regs[BPF_REG_3]);

    return 0;
}
