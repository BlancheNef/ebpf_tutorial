// code/ch09/maps_and_relocs.c
// Chapter 9: Persistent State with Array & Hash Maps and the BPF_PSEUDO_MAP_FD
// relocation handshake inside two-slot LD_IMM64 instructions.
#define _GNU_SOURCE
#include "raw_bpf.h"
#include <stdio.h>

static void dump_ldimm64_bytes(const char *label, const struct bpf_insn pair[2]) {
    const uint8_t *b0 = (const uint8_t *)&pair[0];
    const uint8_t *b1 = (const uint8_t *)&pair[1];
    printf("    %-28s : ", label);
    for (int i = 0; i < 8; i++) printf("%02x ", b0[i]);
    printf("| ");
    for (int i = 0; i < 8; i++) printf("%02x ", b1[i]);
    printf(" (src_reg=%u, dst_reg=%u, imm=%d)\n",
           pair[0].src_reg, pair[0].dst_reg, pair[0].imm);
}

//> snippet: demo-array-vs-hash
static int demo_array_and_hash_maps(int *out_array_fd) {
    /* 1. Array Map: 4 preallocated 8-byte counters indexed by uint32_t [0..3]. */
    int array_fd = raw_bpf_map_create(BPF_MAP_TYPE_ARRAY,
                                      sizeof(uint32_t), sizeof(uint64_t),
                                      4, "pkt_stats");
    if (array_fd < 0) return -1;

    uint32_t idx = 2;
    uint64_t count = 9999;
    /* Array slots exist from birth and start at 0! */
    raw_bpf_map_lookup_elem(array_fd, &idx, &count);
    printf("\n[2] Array Map ('pkt_stats', fd=%d, max_entries=4):\n", array_fd);
    printf("    Initial slot [2] before any write : %llu\n",
           (unsigned long long)count);

    count = 9001;
    raw_bpf_map_update_elem(array_fd, &idx, &count, BPF_ANY);
    count = 0;
    raw_bpf_map_lookup_elem(array_fd, &idx, &count);
    printf("    Updated slot [2] and read it back : %llu\n",
           (unsigned long long)count);

    if (raw_bpf_map_delete_elem(array_fd, &idx) < 0) {
        printf("    Deleting fixed Array slot [2]     : rejected as expected "
               "(errno=%d: %s)\n", errno, strerror(errno));
    }

    /* 2. Hash Map: dynamic key->value table (up to 4 IPv4 keys -> uint64_t). */
    int hash_fd = raw_bpf_map_create(BPF_MAP_TYPE_HASH,
                                     sizeof(uint32_t), sizeof(uint64_t),
                                     4, "ip_counts");
    if (hash_fd < 0) {
        close(array_fd);
        return -1;
    }

    printf("\n[3] Hash Map ('ip_counts', fd=%d, max_entries=4):\n", hash_fd);
    uint32_t ip1 = 0x0a000001U; /* 10.0.0.1 */
    uint32_t ip2 = 0x0a000002U; /* 10.0.0.2 */
    uint64_t hits = 0;

    if (raw_bpf_map_lookup_elem(hash_fd, &ip1, &hits) < 0) {
        printf("    Lookup 0x%08x before insert   : missing as expected "
               "(errno=%d: %s)\n", ip1, errno, strerror(errno));
    }

    hits = 5;
    raw_bpf_map_update_elem(hash_fd, &ip1, &hits, BPF_NOEXIST);
    if (raw_bpf_map_update_elem(hash_fd, &ip1, &hits, BPF_NOEXIST) < 0) {
        printf("    Duplicate BPF_NOEXIST on same key : rejected as expected "
               "(errno=%d: %s)\n", errno, strerror(errno));
    }

    hits = 6;
    raw_bpf_map_update_elem(hash_fd, &ip1, &hits, BPF_EXIST);
    hits = 12;
    raw_bpf_map_update_elem(hash_fd, &ip2, &hits, BPF_ANY);

    /* Walk every key currently inside the Hash Map using BPF_MAP_GET_NEXT_KEY. */
    printf("    Iterating live Hash Map entries   :");
    uint32_t cur_key = 0, next_key = 0;
    const void *prev_ptr = NULL;
    while (raw_bpf_map_get_next_key(hash_fd, prev_ptr, &next_key) == 0) {
        uint64_t val = 0;
        raw_bpf_map_lookup_elem(hash_fd, &next_key, &val);
        printf(" [0x%08x => %llu]", next_key, (unsigned long long)val);
        cur_key  = next_key;
        prev_ptr = &cur_key;
    }
    printf("\n");

    raw_bpf_map_delete_elem(hash_fd, &ip1);
    printf("    Deleted key 0x%08x            : lookup now returns errno=%d (%s)\n",
           ip1,
           raw_bpf_map_lookup_elem(hash_fd, &ip1, &hits) < 0 ? errno : 0,
           strerror(ENOENT));

    close(hash_fd);
    *out_array_fd = array_fd;
    return 0;
}
//< snippet: demo-array-vs-hash

//> snippet: demo-pseudo-map-fd
static void demo_map_fd_relocation(int array_fd) {
    char log_buf[8192];

    /* Experiment A: Bogus FD 999 -> caught by resolve_pseudo_ldimm64()! */
    const struct bpf_insn bad_fd_prog[] = {
        /* 0,1 */ BPF_LD_MAP_FD(BPF_REG_1, 999),
        /*  2  */ BPF_MOV64_IMM(BPF_REG_0, 0),
        /*  3  */ BPF_EXIT_INSN(),
    };
    int bad_prog = raw_bpf_prog_load(BPF_PROG_TYPE_SOCKET_FILTER,
                                     bad_fd_prog, 4, "ch09_bad_fd",
                                     2, log_buf, sizeof(log_buf));
    printf("\n[4] BPF_PSEUDO_MAP_FD Relocation Handshake:\n");
    if (bad_prog < 0) {
        printf("    A. Bogus map_fd=999 rejected (errno=%d: %s)\n",
               errno, strerror(errno));
        printf("       Verifier says: %s", log_buf);
    }

    /* Experiment B: Real array_fd -> kernel rewrites FD into struct bpf_map *! */
    const struct bpf_insn good_map_prog[] = {
        /* 0,1 */ BPF_LD_MAP_FD(BPF_REG_1, array_fd),
        /*  2  */ BPF_MOV64_IMM(BPF_REG_0, 0),
        /*  3  */ BPF_EXIT_INSN(),
    };
    int prog_fd = raw_bpf_prog_load(BPF_PROG_TYPE_SOCKET_FILTER,
                                    good_map_prog, 4, "ch09_map_ref",
                                    2, log_buf, sizeof(log_buf));
    if (prog_fd < 0) {
        printf("    Unexpected load failure: %s\n%s\n", strerror(errno), log_buf);
        close(array_fd);
        return;
    }

    printf("    B. Valid map_fd=%d APPROVED (prog_fd=%d)! Verifier transcript:\n%s",
           array_fd, prog_fd, log_buf);

    /* Experiment C: Prove prog_fd holds a kernel refcnt on our Map! */
    struct bpf_map_info info;
    memset(&info, 0, sizeof(info));
    union bpf_attr info_attr;
    memset(&info_attr, 0, sizeof(info_attr));
    info_attr.info.bpf_fd   = (uint32_t)array_fd;
    info_attr.info.info_len = sizeof(info);
    info_attr.info.info     = (uint64_t)(uintptr_t)&info;
    raw_sys_bpf(BPF_OBJ_GET_INFO_BY_FD, &info_attr, sizeof(info_attr));

    close(array_fd); /* Close our ONLY user-space Map FD! */

    union bpf_attr by_id;
    memset(&by_id, 0, sizeof(by_id));
    by_id.map_id = info.id;
    int reopened_fd = raw_sys_bpf(BPF_MAP_GET_FD_BY_ID, &by_id, sizeof(by_id));
    if (reopened_fd >= 0) {
        uint32_t idx = 2;
        uint64_t val = 0;
        raw_bpf_map_lookup_elem(reopened_fd, &idx, &val);
        printf("    C. Closed user array_fd, yet Map ID %u SURVIVED via prog_fd "
               "(slot [2] = %llu)!\n", info.id, (unsigned long long)val);
        close(reopened_fd);
    }

    close(prog_fd); /* Drop the last reference -> Map is freed now! */
}
//< snippet: demo-pseudo-map-fd

int main(void) {
    printf("=== Crafting eBPF Ch09: Persistent State (Array & Hash Maps) ===\n\n");

    //> snippet: compare-ldimm64-nibble
    /* Compare Byte 1 (`regs`) of a plain 64-bit constant vs. a Map FD relocation: */
    const struct bpf_insn plain_num[2] = { BPF_LD_IMM64(BPF_REG_1, 3) };
    const struct bpf_insn map_reloc[2] = { BPF_LD_MAP_FD(BPF_REG_1, 3) };
    //< snippet: compare-ldimm64-nibble

    printf("[1] 16-Byte LD_IMM64 Encoding — Plain Number 3 vs. Map FD 3:\n");
    dump_ldimm64_bytes("BPF_LD_IMM64(R1, 3)", plain_num);
    dump_ldimm64_bytes("BPF_LD_MAP_FD(R1, 3)", map_reloc);
    printf("    -> Notice Byte 1 flips from 0x01 (src_reg=0) to 0x11 (src_reg=1 = BPF_PSEUDO_MAP_FD)!\n");

    int array_fd = -1;
    if (demo_array_and_hash_maps(&array_fd) < 0) {
        printf("\n[2] Live kernel Map experiments skipped (%s).\n", strerror(errno));
        if (errno == EPERM) {
            printf("    -> Run `sudo ./code/ch09/maps_and_relocs` to create Array/Hash "
                   "Maps and watch resolve_pseudo_ldimm64() live!\n");
        }
        return 0;
    }

    demo_map_fd_relocation(array_fd);
    return 0;
}
