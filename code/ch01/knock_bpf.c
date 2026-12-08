// code/ch01/knock_bpf.c
// Chapter 1: Knocking on Linux's sys_bpf() door with 16 bytes of hand-crafted bytecode.
#define _GNU_SOURCE
#include <errno.h>
#include <linux/bpf.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

//> snippet: sys-bpf-wrapper
/* Direct wrapper around raw __NR_bpf: no libbpf, no glibc helper. */
static int sys_bpf(enum bpf_cmd cmd, union bpf_attr *attr, unsigned int size) {
    return (int)syscall(__NR_bpf, cmd, attr, size);
}
//< snippet: sys-bpf-wrapper

int main(void) {
    printf("=== Crafting eBPF Ch01: Knocking on sys_bpf() ===\n");
    printf("[1] ABI Sanity Check:\n");
    printf("    sizeof(struct bpf_insn) = %zu bytes (64-bit fixed slot)\n",
           sizeof(struct bpf_insn));
    printf("    sizeof(union bpf_attr)  = %zu bytes\n",
           sizeof(union bpf_attr));

    //> snippet: raw-bytecode
    /*
     * The smallest valid eBPF program (2 instructions = 16 bytes):
     *   insn[0]: r0 = 42   (BPF_ALU64 | BPF_MOV | BPF_K, dst=R0, imm=42)
     *   insn[1]: exit      (BPF_JMP   | BPF_EXIT)
     */
    struct bpf_insn prog[] = {
        {
            .code = BPF_ALU64 | BPF_MOV | BPF_K, /* 0xb7 */
            .dst_reg = BPF_REG_0,
            .src_reg = 0,
            .off = 0,
            .imm = 42,
        },
        {
            .code = BPF_JMP | BPF_EXIT,          /* 0x95 */
            .dst_reg = 0,
            .src_reg = 0,
            .off = 0,
            .imm = 0,
        },
    };
    //< snippet: raw-bytecode

    printf("\n[2] Raw Bytecode (%zu instructions, %zu bytes):\n",
           sizeof(prog) / sizeof(prog[0]), sizeof(prog));
    const uint8_t *bytes = (const uint8_t *)prog;
    for (size_t i = 0; i < sizeof(prog); i++) {
        if (i % 8 == 0) printf("    insn[%zu]: ", i / 8);
        printf("%02x ", bytes[i]);
        if (i % 8 == 7) printf("\n");
    }

    //> snippet: prog-load-and-run
    /* Capture the verifier's verbose reasoning trace at log_level = 2. */
    char log_buf[4096];
    memset(log_buf, 0, sizeof(log_buf));

    union bpf_attr load_attr;
    memset(&load_attr, 0, sizeof(load_attr));
    load_attr.prog_type = BPF_PROG_TYPE_SOCKET_FILTER;
    load_attr.insn_cnt  = (uint32_t)(sizeof(prog) / sizeof(prog[0]));
    load_attr.insns     = (uint64_t)(uintptr_t)prog;
    load_attr.license   = (uint64_t)(uintptr_t)"GPL";
    load_attr.log_level = 2;
    load_attr.log_size  = sizeof(log_buf);
    load_attr.log_buf   = (uint64_t)(uintptr_t)log_buf;

    printf("\n[3] Calling syscall(__NR_bpf, BPF_PROG_LOAD, ...)...\n");
    int prog_fd = sys_bpf(BPF_PROG_LOAD, &load_attr, sizeof(load_attr));
    if (prog_fd < 0) {
        int err = errno;
        printf("    Result: rejected with errno = %d (%s)\n", err, strerror(err));
        if (err == EPERM) {
            printf("    -> Stopped at the gate! Unprivileged eBPF is disabled (needs CAP_BPF).\n");
            printf("    -> Hint: run `sudo ./code/ch01/knock_bpf` to open the gate.\n");
        }
        if (log_buf[0] != '\0') {
            printf("\n--- Verifier Log ---\n%s--------------------\n", log_buf);
        }
        return 0;
    }

    printf("    Success! Kernel verified our bytecode and returned prog_fd = %d\n", prog_fd);
    printf("\n--- Kernel Verifier Log (log_level=2) ---\n%s-----------------------------------------\n",
           log_buf);

    /* Execute our verified bytecode inside Ring 0 via BPF_PROG_TEST_RUN. */
    uint8_t dummy_pkt[14] = {0}; /* Minimum Ethernet frame placeholder */
    union bpf_attr run_attr;
    memset(&run_attr, 0, sizeof(run_attr));
    run_attr.test.prog_fd = (uint32_t)prog_fd;
    run_attr.test.data_in = (uint64_t)(uintptr_t)dummy_pkt;
    run_attr.test.data_size_in = sizeof(dummy_pkt);

    if (sys_bpf(BPF_PROG_TEST_RUN, &run_attr, sizeof(run_attr)) == 0) {
        printf("\n[4] Executed inside Linux Kernel! Return value (R0) = %u\n",
               run_attr.test.retval);
    } else {
        printf("\n[4] BPF_PROG_TEST_RUN failed: %s\n", strerror(errno));
    }

    close(prog_fd);
    //< snippet: prog-load-and-run
    return 0;
}
