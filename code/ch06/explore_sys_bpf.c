// code/ch06/explore_sys_bpf.c
// Chapter 6: Exploring how sys_bpf() works inside the Linux kernel:
//   1. Reading our process capability bits (CAP_BPF, CAP_PERFMON, CAP_NET_ADMIN)
//   2. Testing union bpf_attr tail-zeroing compatibility (bpf_check_uarg_tail_zero)
//   3. Inspecting anon_inode:bpf-prog, bpf_prog_info, and bpffs pinning (under sudo)
#define _GNU_SOURCE
#include "../ch05/bpf_insn_macros.h"
#include <errno.h>
#include <linux/bpf.h>
#include <linux/capability.h>
#include <linux/magic.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/vfs.h>
#include <unistd.h>

static int sys_bpf(enum bpf_cmd cmd, void *attr, unsigned int size) {
    return (int)syscall(__NR_bpf, cmd, attr, size);
}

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

//> snippet: test-tail-zero
/*
 * Simulate a program compiled against newer kernel headers by passing 32 extra
 * bytes past sizeof(union bpf_attr). Works even without sudo because __sys_bpf()
 * runs bpf_check_uarg_tail_zero() BEFORE checking capabilities!
 */
static void demo_uarg_tail_zero(const struct bpf_insn *insns, uint32_t insn_cnt) {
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
    int fd = sys_bpf(BPF_PROG_LOAD, &padded, sizeof(padded));
    if (fd >= 0) {
        printf("    Case A (zeroed tail)   : accepted! (fd = %d)\n", fd);
        close(fd);
    } else {
        printf("    Case A (zeroed tail)   : passed tail check -> stopped later at %s (errno=%d)\n",
               errno == EPERM ? "EPERM (capability gate)" : strerror(errno), errno);
    }

    /* Case B: Set 1 non-zero byte in the unknown tail -> kernel MUST return E2BIG! */
    padded.extra_future_fields[7] = 0x01;
    fd = sys_bpf(BPF_PROG_LOAD, &padded, sizeof(padded));
    if (fd < 0) {
        printf("    Case B (non-zero tail) : rejected immediately with %s (errno=%d: %s)\n",
               errno == E2BIG ? "E2BIG" : "error", errno, strerror(errno));
    } else {
        close(fd);
    }
}
//< snippet: test-tail-zero

//> snippet: inspect-fd-and-pin
static void demo_fd_info_and_pinning(const struct bpf_insn *insns, uint32_t insn_cnt) {
    union bpf_attr load_attr;
    memset(&load_attr, 0, sizeof(load_attr));
    load_attr.prog_type = BPF_PROG_TYPE_SOCKET_FILTER;
    load_attr.insn_cnt  = insn_cnt;
    load_attr.insns     = (uint64_t)(uintptr_t)insns;
    load_attr.license   = (uint64_t)(uintptr_t)"GPL";
    strncpy(load_attr.prog_name, "ch06_probe", sizeof(load_attr.prog_name) - 1);

    int prog_fd = sys_bpf(BPF_PROG_LOAD, &load_attr, sizeof(load_attr));
    if (prog_fd < 0) {
        printf("\n[3] Live FD & Pinning Demo skipped (needs CAP_BPF; run with `sudo`).\n");
        return;
    }

    /* 1. Reveal what kind of kernel object sits behind our integer file descriptor. */
    char proc_path[64], target[128];
    snprintf(proc_path, sizeof(proc_path), "/proc/self/fd/%d", prog_fd);
    ssize_t len = readlink(proc_path, target, sizeof(target) - 1);
    if (len >= 0) target[len] = '\0';

    /* 2. Query kernel-assigned ID and translated/JITed byte sizes via BPF_OBJ_GET_INFO_BY_FD. */
    struct bpf_prog_info info;
    memset(&info, 0, sizeof(info));
    union bpf_attr info_attr;
    memset(&info_attr, 0, sizeof(info_attr));
    info_attr.info.bpf_fd   = (uint32_t)prog_fd;
    info_attr.info.info_len = sizeof(info);
    info_attr.info.info     = (uint64_t)(uintptr_t)&info;
    sys_bpf(BPF_OBJ_GET_INFO_BY_FD, &info_attr, sizeof(info_attr));

    printf("\n[3] Loaded Program Inside Ring 0:\n");
    printf("    file descriptor : fd = %d -> %s\n", prog_fd, len >= 0 ? target : "?");
    printf("    kernel prog ID  : %u (name = '%s')\n", info.id, info.name);
    printf("    xlated bytecode : %u bytes | native x86-64 JIT code : %u bytes\n",
           info.xlated_prog_len, info.jited_prog_len);

    /* 3. Check if /sys/fs/bpf is mounted as bpffs (magic 0xcafe4a11) for pinning. */
    struct statfs sfs;
    if (statfs("/sys/fs/bpf", &sfs) == 0 && (unsigned long)sfs.f_type == BPF_FS_MAGIC) {
        const char *pin_path = "/sys/fs/bpf/ch06_probe_pin";
        unlink(pin_path); /* Clean any leftover pin from an earlier interrupted run */

        union bpf_attr pin_attr;
        memset(&pin_attr, 0, sizeof(pin_attr));
        pin_attr.pathname = (uint64_t)(uintptr_t)pin_path;
        pin_attr.bpf_fd   = (uint32_t)prog_fd;

        if (sys_bpf(BPF_OBJ_PIN, &pin_attr, sizeof(pin_attr)) == 0) {
            close(prog_fd); /* Original FD is now closed, yet refcnt stays 1 via pin! */
            prog_fd = -1;

            union bpf_attr get_attr;
            memset(&get_attr, 0, sizeof(get_attr));
            get_attr.pathname = (uint64_t)(uintptr_t)pin_path;
            int reopened_fd = sys_bpf(BPF_OBJ_GET, &get_attr, sizeof(get_attr));
            printf("\n[4] Pinning in bpffs (magic 0x%lx at /sys/fs/bpf):\n",
                   (unsigned long)sfs.f_type);
            printf("    Pinned to %s, closed original FD, reopened as fd = %d!\n",
                   pin_path, reopened_fd);
            if (reopened_fd >= 0) close(reopened_fd);
            unlink(pin_path);
        }
    } else {
        printf("\n[4] bpffs Pinning Check:\n");
        printf("    /sys/fs/bpf is not mounted as bpffs yet (expected magic 0x%x).\n",
               (unsigned int)BPF_FS_MAGIC);
        printf("    Tip: `sudo mount -t bpf bpf /sys/fs/bpf` mounts bpffs so pins work.\n");
    }

    if (prog_fd >= 0) close(prog_fd);
}
//< snippet: inspect-fd-and-pin

int main(void) {
    printf("=== Crafting eBPF Ch06: How sys_bpf() Actually Works ===\n\n");

    uint64_t caps = 0;
    if (read_effective_caps(&caps) == 0) {
        printf("[1] Current Process Effective Capabilities (CapEff = 0x%016llx):\n",
               (unsigned long long)caps);
        printf("    CAP_BPF       (bit %2d) = %d\n", CAP_BPF,       has_cap(caps, CAP_BPF));
        printf("    CAP_PERFMON   (bit %2d) = %d\n", CAP_PERFMON,   has_cap(caps, CAP_PERFMON));
        printf("    CAP_NET_ADMIN (bit %2d) = %d\n", CAP_NET_ADMIN, has_cap(caps, CAP_NET_ADMIN));
        printf("    CAP_SYS_ADMIN (bit %2d) = %d\n\n", CAP_SYS_ADMIN, has_cap(caps, CAP_SYS_ADMIN));
    }

    /* Reuse our clean Chapter 5 macros to build a minimal 2-instruction program. */
    const struct bpf_insn prog[] = {
        BPF_MOV64_IMM(BPF_REG_0, 7),
        BPF_EXIT_INSN(),
    };
    uint32_t cnt = (uint32_t)(sizeof(prog) / sizeof(prog[0]));

    demo_uarg_tail_zero(prog, cnt);
    demo_fd_info_and_pinning(prog, cnt);

    return 0;
}
