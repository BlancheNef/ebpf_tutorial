// code/ch02/survey_territory.c
// Chapter 2: A zero-dependency tour of your live eBPF kernel setup.
// Runs unprivileged (SKIPping CAP_SYS_ADMIN census) and completes under sudo.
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
/* Read a single integer toggle exposed under /proc/sys/. */
static int read_sysctl_int(const char *path, int *out_val) {
    FILE *fp = fopen(path, "r");
    if (!fp) return -errno;
    int ok = (fscanf(fp, "%d", out_val) == 1);
    fclose(fp);
    return ok ? 0 : -EINVAL;
}
//< snippet: read-sysctl-int

/* Search a flat table of null-terminated strings for target. */
static int string_table_contains(const char *buf, uint32_t len,
                                 const char *target) {
    uint32_t pos = 0;
    while (pos < len) {
        const char *s = buf + pos;
        size_t slen = strnlen(s, len - pos);
        if (strcmp(s, target) == 0) return 1;
        pos += (uint32_t)(slen + 1);
    }
    return 0;
}

/* Enumerate allocated kernel BPF IDs until the kernel returns ENOENT. */
static int count_bpf_ids(enum bpf_cmd next_id_cmd, int *out_count) {
    int count = 0;
    uint32_t id = 0;
    union bpf_attr attr;

    while (1) {
        memset(&attr, 0, sizeof(attr));
        attr.start_id = id;
        if (sys_bpf(next_id_cmd, &attr, sizeof(attr)) < 0) {
            if (errno == ENOENT) {
                *out_count = count;
                return 0;
            }
            return -errno;
        }
        id = attr.next_id;
        count++;
    }
}

int main(void) {
    printf("=== Crafting eBPF Ch02: Surveying Live Kernel Territory ===\n\n");

    //> snippet: check-btf-header
    /* Stop 2 Landmark: The running kernel's built-in BTF dictionary. */
    const char *btf_path = "/sys/kernel/btf/vmlinux";
    FILE *btf_fp = fopen(btf_path, "rb");
    if (!btf_fp) {
        if (errno == ENOENT) {
            printf("[Stop 2] SKIP — %s not present.\n", btf_path);
        } else {
            fprintf(stderr, "[Stop 2] [FAIL] Cannot open %s: %s\n",
                    btf_path, strerror(errno));
            return 1;
        }
    } else {
        struct btf_header hdr;
        if (fread(&hdr, sizeof(hdr), 1, btf_fp) != 1 ||
            hdr.magic != BTF_MAGIC ||
            hdr.hdr_len < sizeof(hdr) || hdr.str_len == 0) {
            fprintf(stderr, "[Stop 2] [FAIL] Invalid BTF header\n");
            fclose(btf_fp);
            return 1;
        }

        char *str_tab = malloc(hdr.str_len);
        long str_pos = (long)(hdr.hdr_len + hdr.str_off);
        if (!str_tab || fseek(btf_fp, str_pos, SEEK_SET) != 0 ||
            fread(str_tab, 1, hdr.str_len, btf_fp) != hdr.str_len ||
            str_tab[0] != '\0') {
            fprintf(stderr, "[Stop 2] [FAIL] Corrupt string table\n");
            free(str_tab);
            fclose(btf_fp);
            return 1;
        }
        fclose(btf_fp);

        int has_prog =
            string_table_contains(str_tab, hdr.str_len, "bpf_prog");
        int has_map =
            string_table_contains(str_tab, hdr.str_len, "bpf_map");
        int has_env = string_table_contains(
            str_tab, hdr.str_len, "bpf_verifier_env");
        free(str_tab);

        if (!has_prog || !has_map) {
            fprintf(stderr, "[Stop 2] [FAIL] Core BTF names missing\n");
            return 1;
        }
        printf("[Stop 2] PASS — Kernel BTF (%s):\n", btf_path);
        printf("         magic        = 0x%04x ('eBPF' in hex!)\n",
               hdr.magic);
        printf("         type section = %u B | strings = %u B\n",
               hdr.type_len, hdr.str_len);
        printf("         strings: bpf_prog=%s, bpf_map=%s, "
               "bpf_verifier_env=%s\n",
               has_prog ? "yes" : "no", has_map ? "yes" : "no",
               has_env ? "yes" : "no");
        printf("         (String match != BTF_KIND_STRUCT proof.)\n");
    }
    //< snippet: check-btf-header

    //> snippet: check-gate-and-jit
    /* Stop 3 & Stop 5 Landmarks: Syscall gate and Native JIT switch. */
    const char *unpriv_path =
        "/proc/sys/kernel/unprivileged_bpf_disabled";
    int unpriv_disabled = -1;
    int rc = read_sysctl_int(unpriv_path, &unpriv_disabled);
    if (rc == 0) {
        printf("\n[Stop 3] PASS — Syscall Gate "
               "(unprivileged_bpf_disabled = %d):\n", unpriv_disabled);
        printf("         %s\n",
               unpriv_disabled == 0
                   ? "Open to unprivileged callers for limited types."
                   : "Guarded: loading requires CAP_BPF + type caps.");
    } else if (rc == -ENOENT) {
        printf("\n[Stop 3] SKIP — sysctl not exposed.\n");
    } else {
        fprintf(stderr, "\n[Stop 3] [FAIL] sysctl read: %s\n",
                strerror(-rc));
        return 1;
    }

    const char *jit_path = "/proc/sys/net/core/bpf_jit_enable";
    int jit_enable = -1;
    rc = read_sysctl_int(jit_path, &jit_enable);
    if (rc == 0) {
        printf("\n[Stop 5] PASS — Execution Engine "
               "(bpf_jit_enable = %d):\n", jit_enable);
        printf("         %s\n",
               jit_enable >= 1
                   ? "Path 5B active: bytecode JITs to native code."
                   : "Path 5A active: software interpreter.");
    } else if (rc == -ENOENT) {
        printf("\n[Stop 5] SKIP — bpf_jit_enable not exposed.\n");
    } else {
        fprintf(stderr, "\n[Stop 5] [FAIL] sysctl read: %s\n",
                strerror(-rc));
        return 1;
    }
    //< snippet: check-gate-and-jit

    /* Stop 6 & 7 Landmarks: Enumerate resident IDs in kernel RAM. */
    int prog_count = 0, map_count = 0, link_count = 0;
    rc = count_bpf_ids(BPF_PROG_GET_NEXT_ID, &prog_count);
    if (rc == -EPERM || rc == -EACCES) {
        printf("\n[Stop 6] SKIP — Object Census needs CAP_SYS_ADMIN:\n"
               "         Run `sudo ./code/ch02/survey_territory`.\n");
        return 0;
    }
    if (rc < 0) {
        fprintf(stderr, "\n[Stop 6] [FAIL] PROG_GET_NEXT_ID: %s\n",
                strerror(-rc));
        return 1;
    }
    if ((rc = count_bpf_ids(BPF_MAP_GET_NEXT_ID, &map_count)) < 0 ||
        ((rc = count_bpf_ids(BPF_LINK_GET_NEXT_ID, &link_count)) < 0 &&
         rc != -EINVAL)) {
        fprintf(stderr, "\n[Stop 6] [FAIL] ID census failed: %s\n",
                strerror(-rc));
        return 1;
    }

    printf("\n[Stop 6] PASS — Resident Kernel IDs (loaded in RAM):\n");
    printf("         programs = %d | maps = %d | bpf_links = %d\n",
           prog_count, map_count, link_count);
    printf("         (Resident ID != attached or actively firing.)\n");
    return 0;
}
