// code/ch06/explore_sys_bpf.c
// Chapter 6: Exploring how sys_bpf() works inside the Linux kernel:
//   1. Reading our process capability bits (CAP_BPF, CAP_PERFMON, CAP_NET_ADMIN)
//   2. Testing union bpf_attr tail-zeroing compatibility (bpf_check_uarg_tail_zero)
//   3. Inspecting anon_inode:bpf-prog, bpf_prog_info, and safe bpffs pinning (under sudo)
#define _GNU_SOURCE
#include "raw_bpf.h"
#include <linux/capability.h>
#include <linux/magic.h>
#include <stdio.h>
#include <sys/vfs.h>

//> snippet: check-caps
/* Read the 64-bit effective capability mask (CapEff) from /proc/self/status. */
static int read_effective_caps(uint64_t *out_mask) {
    FILE *fp = fopen("/proc/self/status", "r");
    if (!fp) return -1;

    char line[256];
    int found = 0;
    while (fgets(line, sizeof(line), fp)) {
        unsigned long long val = 0;
        if (sscanf(line, "CapEff:\t%llx", &val) == 1) {
            *out_mask = (uint64_t)val;
            found = 1;
            break;
        }
    }
    fclose(fp);
    return found ? 0 : -1;
}

static int has_cap(uint64_t mask, int cap_bit) {
    return (int)((mask >> cap_bit) & 1ULL);
}
//< snippet: check-caps

static int query_prog_info(int prog_fd, struct bpf_prog_info *out_info) {
    memset(out_info, 0, sizeof(*out_info));
    union bpf_attr info_attr;
    memset(&info_attr, 0, sizeof(info_attr));
    info_attr.info.bpf_fd   = (uint32_t)prog_fd;
    info_attr.info.info_len = sizeof(*out_info);
    info_attr.info.info     = (uint64_t)(uintptr_t)out_info;
    return raw_sys_bpf(BPF_OBJ_GET_INFO_BY_FD, &info_attr, sizeof(info_attr));
}

//> snippet: test-tail-zero
/*
 * Simulate a program compiled against newer kernel headers by passing 32 extra
 * bytes past sizeof(union bpf_attr). Works even without sudo because __sys_bpf()
 * runs bpf_check_uarg_tail_zero() BEFORE checking capabilities!
 */
static int demo_uarg_tail_zero(const struct bpf_insn *insns, uint32_t insn_cnt) {
    struct {
        union bpf_attr attr;
        uint8_t extra_future_fields[32];
    } padded;

    memset(&padded, 0, sizeof(padded));
    padded.attr.prog_type = BPF_PROG_TYPE_SOCKET_FILTER;
    padded.attr.insn_cnt  = insn_cnt;
    padded.attr.insns     = (uint64_t)(uintptr_t)insns;
    padded.attr.license   = (uint64_t)(uintptr_t)"GPL";

    printf("[2] Testing union bpf_attr Version Compatibility (extra +32 bytes):\n");

    /* Case A: Extra 32 tail bytes are all 0 -> passes bpf_check_uarg_tail_zero()! */
    int fd = raw_sys_bpf(BPF_PROG_LOAD, &padded, sizeof(padded));
    if (fd >= 0) {
        printf("    Case A (zeroed tail)   : PASS — accepted (fd = %d)\n", fd);
        close(fd);
    } else if (errno == EPERM) {
        printf("    Case A (zeroed tail)   : PASS — passed tail check, stopped later at EPERM\n");
    } else {
        fprintf(stderr, "    Case A [FAIL] unexpected error: %s (errno=%d)\n",
                strerror(errno), errno);
        return -1;
    }

    /* Case B: Set 1 non-zero byte in the unknown tail -> kernel MUST return E2BIG! */
    padded.extra_future_fields[7] = 0x01;
    fd = raw_sys_bpf(BPF_PROG_LOAD, &padded, sizeof(padded));
    if (fd < 0 && errno == E2BIG) {
        printf("    Case B (non-zero tail) : PASS — rejected immediately with E2BIG (errno=%d)\n",
               errno);
    } else {
        if (fd >= 0) close(fd);
        fprintf(stderr, "    Case B [FAIL] expected E2BIG, got fd=%d errno=%d (%s)\n",
                fd, errno, strerror(errno));
        return -1;
    }
    return 0;
}
//< snippet: test-tail-zero

//> snippet: inspect-fd-and-pin
static int demo_fd_info_and_pinning(const struct bpf_insn *insns, uint32_t insn_cnt) {
    int prog_fd = raw_bpf_prog_load(BPF_PROG_TYPE_SOCKET_FILTER,
                                    insns, insn_cnt, "ch06_probe",
                                    0, NULL, 0);
    if (prog_fd < 0) {
        if (errno == EPERM) {
            printf("\n[3] Live FD & Pinning Demo: SKIP (needs CAP_BPF; run with `sudo`).\n");
            return 0;
        }
        fprintf(stderr, "\n[3] [FAIL] BPF_PROG_LOAD failed: %s (errno=%d)\n",
                strerror(errno), errno);
        return -1;
    }

    /* 1. Reveal what kind of kernel object sits behind our integer file descriptor. */
    char proc_path[64], target[128];
    snprintf(proc_path, sizeof(proc_path), "/proc/self/fd/%d", prog_fd);
    ssize_t len = readlink(proc_path, target, sizeof(target) - 1);
    if (len >= 0) target[len] = '\0';

    /* 2. Query kernel-assigned ID and translated/JITed byte sizes. */
    struct bpf_prog_info orig_info;
    if (query_prog_info(prog_fd, &orig_info) < 0 || orig_info.id == 0) {
        fprintf(stderr, "[3] [FAIL] BPF_OBJ_GET_INFO_BY_FD failed: %s\n", strerror(errno));
        close(prog_fd);
        return -1;
    }

    printf("\n[3] Loaded Program Inside Ring 0:\n");
    printf("    file descriptor : fd = %d -> %s\n", prog_fd, len >= 0 ? target : "?");
    printf("    kernel prog ID  : %u (name = '%s')\n", orig_info.id, orig_info.name);
    printf("    xlated bytecode : %u bytes | native x86-64 JIT code : %u bytes\n",
           orig_info.xlated_prog_len, orig_info.jited_prog_len);

    /* 3. Pin safely using a PID-unique path (never pre-unlink existing pins!). */
    struct statfs sfs;
    if (statfs("/sys/fs/bpf", &sfs) == 0 && (unsigned long)sfs.f_type == BPF_FS_MAGIC) {
        char pin_path[128];
        snprintf(pin_path, sizeof(pin_path), "/sys/fs/bpf/ch06_probe_%ld", (long)getpid());

        union bpf_attr pin_attr;
        memset(&pin_attr, 0, sizeof(pin_attr));
        pin_attr.pathname = (uint64_t)(uintptr_t)pin_path;
        pin_attr.bpf_fd   = (uint32_t)prog_fd;

        if (raw_sys_bpf(BPF_OBJ_PIN, &pin_attr, sizeof(pin_attr)) < 0) {
            fprintf(stderr, "\n[4] [FAIL] BPF_OBJ_PIN(%s) failed: %s (existing objects untouched)\n",
                    pin_path, strerror(errno));
            close(prog_fd);
            return -1;
        }

        /* We created pin_path ourselves; close original FD and reopen from bpffs! */
        close(prog_fd);
        prog_fd = -1;

        union bpf_attr get_attr;
        memset(&get_attr, 0, sizeof(get_attr));
        get_attr.pathname = (uint64_t)(uintptr_t)pin_path;
        int reopened_fd = raw_sys_bpf(BPF_OBJ_GET, &get_attr, sizeof(get_attr));
        if (reopened_fd < 0) {
            fprintf(stderr, "\n[4] [FAIL] BPF_OBJ_GET(%s) failed: %s\n",
                    pin_path, strerror(errno));
            unlink(pin_path);
            return -1;
        }

        /* Prove object identity by comparing kernel prog IDs (not FD numbers!). */
        struct bpf_prog_info reopened_info;
        int info_rc = query_prog_info(reopened_fd, &reopened_info);
        close(reopened_fd);
        int unlink_rc = unlink(pin_path);

        if (info_rc < 0 || reopened_info.id != orig_info.id || unlink_rc < 0) {
            fprintf(stderr, "\n[4] [FAIL] Reopened prog ID mismatch (%u vs %u) or unlink failed\n",
                    reopened_info.id, orig_info.id);
            return -1;
        }

        printf("\n[4] Pinning in bpffs (magic 0x%lx at /sys/fs/bpf):\n",
               (unsigned long)sfs.f_type);
        printf("    PASS — pinned to %s, closed original FD, reopened fd=%d -> "
               "same kernel prog ID %u, and cleaned up pin.\n",
               pin_path, reopened_fd, reopened_info.id);
    } else {
        printf("\n[4] bpffs Pinning Check: SKIP (/sys/fs/bpf is not mounted as bpffs 0x%x).\n",
               (unsigned int)BPF_FS_MAGIC);
        printf("    Tip: `sudo mount -t bpf bpf /sys/fs/bpf` mounts bpffs so pins work.\n");
    }

    if (prog_fd >= 0) close(prog_fd);
    return 0;
}
//< snippet: inspect-fd-and-pin

int main(void) {
    printf("=== Crafting eBPF Ch06: How sys_bpf() Actually Works ===\n\n");

    uint64_t caps = 0;
    if (read_effective_caps(&caps) != 0) {
        fprintf(stderr, "[1] [FAIL] Could not read CapEff from /proc/self/status\n");
        return 1;
    }
    printf("[1] Current Process Effective Capabilities (CapEff = 0x%016llx):\n",
           (unsigned long long)caps);
    printf("    CAP_BPF       (bit %2d) = %d\n", CAP_BPF,       has_cap(caps, CAP_BPF));
    printf("    CAP_PERFMON   (bit %2d) = %d\n", CAP_PERFMON,   has_cap(caps, CAP_PERFMON));
    printf("    CAP_NET_ADMIN (bit %2d) = %d\n", CAP_NET_ADMIN, has_cap(caps, CAP_NET_ADMIN));
    printf("    CAP_SYS_ADMIN (bit %2d) = %d\n\n", CAP_SYS_ADMIN, has_cap(caps, CAP_SYS_ADMIN));

    /* Reuse our clean Chapter 5 macros to build a minimal 2-instruction program. */
    const struct bpf_insn prog[] = {
        BPF_MOV64_IMM(BPF_REG_0, 7),
        BPF_EXIT_INSN(),
    };
    uint32_t cnt = (uint32_t)(sizeof(prog) / sizeof(prog[0]));

    if (demo_uarg_tail_zero(prog, cnt) < 0) {
        return 1;
    }
    if (demo_fd_info_and_pinning(prog, cnt) < 0) {
        return 1;
    }
    return 0;
}
