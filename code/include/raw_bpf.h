// code/include/raw_bpf.h
// Shared zero-dependency raw sys_bpf() helpers grown step-by-step across Part II:
//   - Chapter 6: raw_sys_bpf() and raw_bpf_prog_load()
//   - Chapter 7: raw_bpf_prog_test_run()
//   - Chapter 9: raw_bpf_map_create() and element lookup/update/delete/iteration
//   - Chapter 11: raw_bpf_num_possible_cpus() for Per-CPU Map buffers
//   - Chapters 12-13: Ring Buffers, live event hooks, and `rawmon`
#ifndef CRAFTING_EBPF_RAW_BPF_H
#define CRAFTING_EBPF_RAW_BPF_H

#include "bpf_insn_macros.h"
#include <errno.h>
#include <limits.h>
#include <linux/bpf.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

//> snippet: raw-bpf-load
static inline int raw_sys_bpf(enum bpf_cmd cmd, void *attr,
                              unsigned int size) {
    return (int)syscall(__NR_bpf, cmd, attr, size);
}

/* Load a struct bpf_insn[] array and optionally capture logs. */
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
        strncpy(attr.prog_name, prog_name,
                sizeof(attr.prog_name) - 1);
    }
    if (log_buf && log_size > 0) {
        log_buf[0]     = '\0';
        attr.log_level = log_level;
        attr.log_buf   = (uint64_t)(uintptr_t)log_buf;
        attr.log_size  = log_size;
    }

    return raw_sys_bpf(BPF_PROG_LOAD, &attr, sizeof(attr));
}
//< snippet: raw-bpf-load

//> snippet: raw-bpf-test-run
/* Run a loaded program `repeat` times in Ring 0 on a test buffer. */
static inline int raw_bpf_prog_test_run(int prog_fd,
                                        const void *pkt_in,
                                        uint32_t pkt_in_len,
                                        void *pkt_out,
                                        uint32_t *pkt_out_len,
                                        uint32_t repeat,
                                        uint32_t *out_retval,
                                        uint32_t *out_duration_ns) {
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));

    attr.test.prog_fd       = (uint32_t)prog_fd;
    attr.test.data_in       = (uint64_t)(uintptr_t)pkt_in;
    attr.test.data_size_in  = pkt_in_len;
    attr.test.data_out      = (uint64_t)(uintptr_t)pkt_out;
    attr.test.data_size_out = pkt_out_len ? *pkt_out_len : 0;
    attr.test.repeat        = repeat;

    if (raw_sys_bpf(BPF_PROG_TEST_RUN, &attr, sizeof(attr)) < 0) {
        return -1;
    }

    if (pkt_out_len)     *pkt_out_len     = attr.test.data_size_out;
    if (out_retval)      *out_retval      = attr.test.retval;
    if (out_duration_ns) *out_duration_ns = attr.test.duration;
    return 0;
}
//< snippet: raw-bpf-test-run

//> snippet: raw-bpf-maps
/* Create a kernel eBPF Map (with optional map_flags). */
static inline int raw_bpf_map_create_flags(enum bpf_map_type map_type,
                                           uint32_t key_size,
                                           uint32_t value_size,
                                           uint32_t max_entries,
                                           uint32_t map_flags,
                                           const char *map_name) {
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));

    attr.map_type    = map_type;
    attr.key_size    = key_size;
    attr.value_size  = value_size;
    attr.max_entries = max_entries;
    attr.map_flags   = map_flags;
    if (map_name) {
        strncpy(attr.map_name, map_name, sizeof(attr.map_name) - 1);
    }

    return raw_sys_bpf(BPF_MAP_CREATE, &attr, sizeof(attr));
}

/* Create a kernel eBPF Map with default flags (0). */
static inline int raw_bpf_map_create(enum bpf_map_type map_type,
                                     uint32_t key_size,
                                     uint32_t value_size,
                                     uint32_t max_entries,
                                     const char *map_name) {
    return raw_bpf_map_create_flags(map_type, key_size, value_size,
                                    max_entries, 0, map_name);
}

static inline int raw_bpf_map_lookup_elem(int map_fd,
                                          const void *key,
                                          void *value) {
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.map_fd = (uint32_t)map_fd;
    attr.key    = (uint64_t)(uintptr_t)key;
    attr.value  = (uint64_t)(uintptr_t)value;
    return raw_sys_bpf(BPF_MAP_LOOKUP_ELEM, &attr, sizeof(attr));
}

static inline int raw_bpf_map_update_elem(int map_fd,
                                          const void *key,
                                          const void *value,
                                          uint64_t flags) {
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.map_fd = (uint32_t)map_fd;
    attr.key    = (uint64_t)(uintptr_t)key;
    attr.value  = (uint64_t)(uintptr_t)value;
    attr.flags  = flags;
    return raw_sys_bpf(BPF_MAP_UPDATE_ELEM, &attr, sizeof(attr));
}

static inline int raw_bpf_map_delete_elem(int map_fd,
                                          const void *key) {
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.map_fd = (uint32_t)map_fd;
    attr.key    = (uint64_t)(uintptr_t)key;
    return raw_sys_bpf(BPF_MAP_DELETE_ELEM, &attr, sizeof(attr));
}

/* Pass key = NULL for the first key; returns -1 (ENOENT) at end. */
static inline int raw_bpf_map_get_next_key(int map_fd,
                                           const void *key,
                                           void *next_key) {
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.map_fd   = (uint32_t)map_fd;
    attr.key      = (uint64_t)(uintptr_t)key;
    attr.next_key = (uint64_t)(uintptr_t)next_key;
    return raw_sys_bpf(BPF_MAP_GET_NEXT_KEY, &attr, sizeof(attr));
}
//< snippet: raw-bpf-maps

//> snippet: raw-bpf-num-cpus
/* Count possible CPU slots from /sys/devices/system/cpu/possible (e.g. "0-11" -> 12).
 * Uses getline() so long sparse masks on high-core-count hosts never truncate,
 * and returns -1 on any syntax or range error to prevent undersized Per-CPU buffers. */
static inline int raw_bpf_num_possible_cpus(void) {
    FILE *fp = fopen("/sys/devices/system/cpu/possible", "r");
    if (!fp) {
        return -1;
    }

    char *line = NULL;
    size_t cap = 0;
    ssize_t nread = getline(&line, &cap, fp);
    fclose(fp);
    if (nread <= 0 || !line) {
        free(line);
        return -1;
    }

    long total = 0;
    const char *p = line;
    while (*p && *p != '\n' && *p != '\r') {
        if (*p < '0' || *p > '9') {
            free(line);
            return -1;
        }
        errno = 0;
        char *endp = NULL;
        unsigned long start = strtoul(p, &endp, 10);
        if (errno != 0 || endp == p || start > (unsigned long)INT_MAX) {
            free(line);
            return -1;
        }
        p = endp;

        unsigned long end = start;
        if (*p == '-') {
            p++;
            if (*p < '0' || *p > '9') {
                free(line);
                return -1;
            }
            errno = 0;
            end = strtoul(p, &endp, 10);
            if (errno != 0 || endp == p || end < start ||
                end > (unsigned long)INT_MAX) {
                free(line);
                return -1;
            }
            p = endp;
        }

        unsigned long span = end - start + 1UL;
        if (span > (unsigned long)INT_MAX - (unsigned long)total) {
            free(line);
            return -1;
        }
        total += (long)span;

        if (*p == ',') {
            p++;
            if (*p == '\0' || *p == '\n' || *p == '\r') {
                free(line);
                return -1;
            }
        } else if (*p != '\0' && *p != '\n' && *p != '\r') {
            free(line);
            return -1;
        }
    }

    free(line);
    return total > 0 ? (int)total : -1;
}
//< snippet: raw-bpf-num-cpus

#endif /* CRAFTING_EBPF_RAW_BPF_H */
