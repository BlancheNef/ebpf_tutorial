// code/ch02/peek_vmlinux_btf.c
// Chapter 2: Read the running kernel's /sys/kernel/btf/vmlinux without root or libbpf,
// and locate bpf_prog, bpf_map, bpf_verifier_env, bpf_reg_state, and tnum.
#define _GNU_SOURCE
#include <fcntl.h>
#include <linux/btf.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

//> snippet: btf-payload-size
/* Compute the variable-length payload immediately following struct btf_type. */
static size_t btf_type_payload_size(const struct btf_type *t) {
    uint32_t kind = BTF_INFO_KIND(t->info);
    uint32_t vlen = BTF_INFO_VLEN(t->info);
    switch (kind) {
    case BTF_KIND_INT:        return sizeof(uint32_t);
    case BTF_KIND_ARRAY:      return sizeof(struct btf_array);
    case BTF_KIND_STRUCT:
    case BTF_KIND_UNION:      return (size_t)vlen * sizeof(struct btf_member);
    case BTF_KIND_ENUM:       return (size_t)vlen * sizeof(struct btf_enum);
    case BTF_KIND_FUNC_PROTO: return (size_t)vlen * sizeof(struct btf_param);
    case BTF_KIND_VAR:        return sizeof(struct btf_var);
    case BTF_KIND_DATASEC:    return (size_t)vlen * sizeof(struct btf_var_secinfo);
    case BTF_KIND_DECL_TAG:   return sizeof(struct btf_decl_tag);
    case BTF_KIND_ENUM64:     return (size_t)vlen * sizeof(struct btf_enum64);
    default:                  return 0;
    }
}
//< snippet: btf-payload-size

static int is_protagonist(const char *name) {
    static const char *targets[] = {
        "bpf_prog", "bpf_map", "bpf_verifier_env", "bpf_reg_state", "tnum"
    };
    for (size_t i = 0; i < sizeof(targets) / sizeof(targets[0]); i++) {
        if (strcmp(name, targets[i]) == 0) return 1;
    }
    return 0;
}

int main(void) {
    const char *path = "/sys/kernel/btf/vmlinux";
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        perror("open /sys/kernel/btf/vmlinux");
        return 1;
    }

    struct stat st;
    if (fstat(fd, &st) < 0) {
        perror("fstat");
        close(fd);
        return 1;
    }

    const uint8_t *base = mmap(NULL, (size_t)st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
    if (base == MAP_FAILED) {
        perror("mmap");
        close(fd);
        return 1;
    }

    const struct btf_header *hdr = (const struct btf_header *)base;
    printf("=== Crafting eBPF Ch02: Exploring Live Kernel BTF (%s) ===\n", path);
    printf("[1] BTF Header:\n");
    printf("    file size = %.2f MB (%lld bytes)\n",
           (double)st.st_size / (1024.0 * 1024.0), (long long)st.st_size);
    printf("    magic     = 0x%04x (expected 0x%04x -> spells 'eBPF'!)\n",
           hdr->magic, BTF_MAGIC);
    printf("    version   = %u, hdr_len = %u, type_len = %u, str_len = %u\n",
           hdr->version, hdr->hdr_len, hdr->type_len, hdr->str_len);

    if (hdr->magic != BTF_MAGIC) {
        fprintf(stderr, "Unexpected BTF magic (endianness mismatch or corrupt BTF)\n");
        munmap((void *)base, (size_t)st.st_size);
        close(fd);
        return 1;
    }

    //> snippet: btf-walk-loop
    const uint8_t *type_sec = base + hdr->hdr_len + hdr->type_off;
    const char    *str_sec  = (const char *)(base + hdr->hdr_len + hdr->str_off);

    uint32_t type_id = 1; /* BTF type IDs start at 1; 0 is reserved for void */
    uint32_t struct_cnt = 0, func_cnt = 0;
    size_t offset = 0;

    printf("\n[2] Locating eBPF Subsystem Protagonists Inside Your Running Kernel:\n");
    while (offset + sizeof(struct btf_type) <= hdr->type_len) {
        const struct btf_type *t = (const struct btf_type *)(type_sec + offset);
        uint32_t kind = BTF_INFO_KIND(t->info);
        uint32_t vlen = BTF_INFO_VLEN(t->info);
        uint32_t kflag = BTF_INFO_KFLAG(t->info);
        const char *name = (t->name_off < hdr->str_len) ? (str_sec + t->name_off) : "";

        if (kind == BTF_KIND_STRUCT) struct_cnt++;
        if (kind == BTF_KIND_FUNC)   func_cnt++;

        if (kind == BTF_KIND_STRUCT && is_protagonist(name)) {
            printf("    -> [type_id=%6u] struct %-18s | size = %5u bytes | members = %3u\n",
                   type_id, name, t->size, vlen);

            /* Peek inside struct tnum right away for a preview of Chapter 17! */
            if (strcmp(name, "tnum") == 0) {
                const struct btf_member *m = (const struct btf_member *)(t + 1);
                for (uint32_t i = 0; i < vlen; i++) {
                    const char *mname = str_sec + m[i].name_off;
                    uint32_t bit_off = kflag ? BTF_MEMBER_BIT_OFFSET(m[i].offset) : m[i].offset;
                    printf("         .%-8s (bit_offset = %2u, byte_offset = %2u, member_type_id = %u)\n",
                           mname, bit_off, bit_off / 8, m[i].type);
                }
            }
        }

        size_t step = sizeof(struct btf_type) + btf_type_payload_size(t);
        offset += step;
        type_id++;
    }
    //< snippet: btf-walk-loop

    printf("\n[3] Territory Summary of Your Running Kernel:\n");
    printf("    Total BTF Type Nodes : %u\n", type_id - 1);
    printf("    Total C Structs      : %u\n", struct_cnt);
    printf("    Total Kernel Funcs   : %u\n", func_cnt);

    munmap((void *)base, (size_t)st.st_size);
    close(fd);
    return 0;
}
