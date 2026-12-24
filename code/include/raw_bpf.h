// code/include/raw_bpf.h
// Shared zero-dependency raw eBPF toolkit built step-by-step across Part II (Ch 8-13),
// culminating in our bare-metal live kernel monitor `rawmon` in Chapter 13.
#ifndef CRAFTING_EBPF_RAW_BPF_H
#define CRAFTING_EBPF_RAW_BPF_H

#include "../ch05/bpf_insn_macros.h"
#include <errno.h>
#include <linux/bpf.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

//> snippet: raw-bpf-core-helpers
static inline int raw_sys_bpf(enum bpf_cmd cmd, union bpf_attr *attr,
                              unsigned int size) {
    return (int)syscall(__NR_bpf, cmd, attr, size);
}

/* Load a raw struct bpf_insn[] array and optionally capture the Verifier log. */
static inline int raw_bpf_prog_load(enum bpf_prog_type prog_type,
                                    const struct bpf_insn *insns,
                                    uint32_t insn_cnt,
                                    const char *prog_name,
                                    uint32_t log_level,
                                    char *log_buf,
                                    uint32_t log_size) {
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));

    attr.prog_type = prog_type;
    attr.insn_cnt  = insn_cnt;
    attr.insns     = (uint64_t)(uintptr_t)insns;
    attr.license   = (uint64_t)(uintptr_t)"GPL";

    if (prog_name) {
        strncpy(attr.prog_name, prog_name, sizeof(attr.prog_name) - 1);
    }
    if (log_buf && log_size > 0) {
        log_buf[0]     = '\0';
        attr.log_level = log_level;
        attr.log_buf   = (uint64_t)(uintptr_t)log_buf;
        attr.log_size  = log_size;
    }

    return raw_sys_bpf(BPF_PROG_LOAD, &attr, sizeof(attr));
}

/* Execute a loaded socket/XDP program once in Ring 0 and read its R0 return value. */
static inline int raw_bpf_prog_test_run(int prog_fd,
                                        const void *data_in,
                                        uint32_t data_size_in,
                                        uint32_t *out_retval) {
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));

    attr.test.prog_fd      = (uint32_t)prog_fd;
    attr.test.data_in      = (uint64_t)(uintptr_t)data_in;
    attr.test.data_size_in = data_size_in;

    if (raw_sys_bpf(BPF_PROG_TEST_RUN, &attr, sizeof(attr)) < 0) {
        return -1;
    }
    if (out_retval) *out_retval = attr.test.retval;
    return 0;
}
//< snippet: raw-bpf-core-helpers

#endif /* CRAFTING_EBPF_RAW_BPF_H */
