// code/ch02/survey_territory.c
// Chapter 2: A gentle, zero-dependency tour of the live eBPF environment on your machine.
// Runs as an ordinary user (no sudo required), and reveals extra live counts under sudo.
#define _GNU_SOURCE
#include <errno.h>
#include <linux/bpf.h>
#include <linux/btf.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

static int sys_bpf(enum bpf_cmd cmd, union bpf_attr *attr, unsigned int size) {
    return (int)syscall(__NR_bpf, cmd, attr, size);
}

//> snippet: read-sysctl-int
/* Read a single integer toggle exposed by the Linux kernel under /proc/sys/. */
static int read_sysctl_int(const char *path, int *out_val) {
    FILE *fp = fopen(path, "r");
    if (!fp) return -1;
    int ok = (fscanf(fp, "%d", out_val) == 1);
    fclose(fp);
    return ok ? 0 : -1;
}
//< snippet: read-sysctl-int

/* Search a flat table of null-terminated strings for an exact symbol name. */
static int string_table_contains(const char *buf, uint32_t len, const char *target) {
    uint32_t pos = 0;
    while (pos < len) {
        const char *s = buf + pos;
        size_t slen = strnlen(s, len - pos);
        if (strcmp(s, target) == 0) return 1;
        pos += (uint32_t)(slen + 1);
    }
    return 0;
}

int main(void) {
    printf("=== Crafting eBPF Ch02: Surveying Your Kernel's Live Territory ===\n\n");

    //> snippet: check-btf-header
    /* Stop 2 Landmark: The running kernel's self-describing type dictionary (BTF). */
    const char *btf_path = "/sys/kernel/btf/vmlinux";
    FILE *btf_fp = fopen(btf_path, "rb");
    if (!btf_fp) {
        printf("[Stop 2] %s not available: %s\n", btf_path, strerror(errno));
    } else {
        struct btf_header hdr;
        if (fread(&hdr, sizeof(hdr), 1, btf_fp) == 1 && hdr.magic == BTF_MAGIC) {
            printf("[Stop 2] Self-Describing Kernel Dictionary (%s):\n", btf_path);
            printf("         magic      = 0x%04x (spells 'eBPF' in hex!)\n", hdr.magic);
            printf("         type bytes = %u bytes | string table = %u bytes\n",
                   hdr.type_len, hdr.str_len);

            /* Scan the plain string table for three core kernel struct names. */
            char *str_tab = malloc(hdr.str_len);
            if (str_tab &&
                fseek(btf_fp, (long)(hdr.hdr_len + hdr.str_off), SEEK_SET) == 0 &&
                fread(str_tab, 1, hdr.str_len, btf_fp) == hdr.str_len) {
                printf("         contains 'bpf_prog'? %s | 'bpf_map'? %s | 'bpf_verifier_env'? %s\n",
                       string_table_contains(str_tab, hdr.str_len, "bpf_prog") ? "yes" : "no",
                       string_table_contains(str_tab, hdr.str_len, "bpf_map") ? "yes" : "no",
                       string_table_contains(str_tab, hdr.str_len, "bpf_verifier_env") ? "yes" : "no");
            }
            free(str_tab);
        }
        fclose(btf_fp);
    }
    //< snippet: check-btf-header

    //> snippet: check-gate-and-jit
    /* Stop 3 & Stop 5 Landmarks: Syscall permission gate and Native JIT switch. */
    int unpriv_disabled = -1;
    if (read_sysctl_int("/proc/sys/kernel/unprivileged_bpf_disabled", &unpriv_disabled) == 0) {
        printf("\n[Stop 3] Syscall Gate (unprivileged_bpf_disabled = %d):\n", unpriv_disabled);
        printf("         %s\n",
               unpriv_disabled == 0
                   ? "Open to ordinary users for limited program types."
                   : "Guarded: loading eBPF programs requires privilege (CAP_BPF / sudo).");
    }

    int jit_enable = -1;
    if (read_sysctl_int("/proc/sys/net/core/bpf_jit_enable", &jit_enable) == 0) {
        printf("\n[Stop 5] Execution Engine (bpf_jit_enable = %d):\n", jit_enable);
        printf("         %s\n",
               jit_enable >= 1
                   ? "Path 5B active: verified bytecode compiles directly to native CPU machine code!"
                   : "Path 5A active: verified bytecode runs inside the software interpreter.");
    }
    //< snippet: check-gate-and-jit

    /* Stop 6 & 7 Landmarks: Count live programs & maps already running (if privileged). */
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    if (sys_bpf(BPF_PROG_GET_NEXT_ID, &attr, sizeof(attr)) < 0 && errno == EPERM) {
        printf("\n[Stop 6] Live Kernel Census: run `sudo ./code/ch02/survey_territory` "
               "to count active eBPF programs and maps on this machine.\n");
        return 0;
    }

    int prog_count = 0;
    uint32_t id = 0;
    while (1) {
        memset(&attr, 0, sizeof(attr));
        attr.start_id = id;
        if (sys_bpf(BPF_PROG_GET_NEXT_ID, &attr, sizeof(attr)) < 0) break;
        id = attr.next_id;
        prog_count++;
    }

    int map_count = 0;
    id = 0;
    while (1) {
        memset(&attr, 0, sizeof(attr));
        attr.start_id = id;
        if (sys_bpf(BPF_MAP_GET_NEXT_ID, &attr, sizeof(attr)) < 0) break;
        id = attr.next_id;
        map_count++;
    }

    printf("\n[Stop 6] Live Kernel Census: %d eBPF program(s) and %d map(s) currently active!\n",
           prog_count, map_count);
    return 0;
}
