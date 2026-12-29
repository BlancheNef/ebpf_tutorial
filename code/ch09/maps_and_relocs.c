// code/ch09/maps_and_relocs.c
// Chapter 9: Persistent State with Array & Hash Maps and the BPF_PSEUDO_MAP_FD
// relocation handshake inside two-slot LD_IMM64 instructions, with strict
// errno and return-code assertions.
#define _GNU_SOURCE
#include "raw_bpf.h"
#include "tiny_disasm.h"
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
    if (raw_bpf_map_lookup_elem(array_fd, &idx, &count) < 0 || count != 0) {
        fprintf(stderr, "[2] [FAIL] expected zeroed Array slot [2]\n");
        close(array_fd);
        return -2;
    }
    printf("\n[2] Array Map ('pkt_stats', fd=%d, max_entries=4):\n", array_fd);
    printf("    Initial slot [2] before any write : %llu\n",
           (unsigned long long)count);

    count = 9001;
    if (raw_bpf_map_update_elem(array_fd, &idx, &count, BPF_ANY) < 0) {
        close(array_fd);
        return -2;
    }
    count = 0;
    if (raw_bpf_map_lookup_elem(array_fd, &idx, &count) < 0 || count != 9001) {
        fprintf(stderr, "[2] [FAIL] Array readback mismatch (%llu != 9001)\n",
                (unsigned long long)count);
        close(array_fd);
        return -2;
    }
    printf("    Updated slot [2] and read it back : %llu\n",
           (unsigned long long)count);

    if (raw_bpf_map_delete_elem(array_fd, &idx) == 0 || errno != EINVAL) {
        fprintf(stderr, "[2] [FAIL] expected EINVAL deleting Array slot\n");
        close(array_fd);
        return -2;
    }
    printf("    Deleting fixed Array slot [2]     : PASS — rejected (errno=%d: %s)\n",
           errno, strerror(errno));

    /* 2. Hash Map: key->value table starting logically empty (up to 4 IPv4 keys). */
    int hash_fd = raw_bpf_map_create(BPF_MAP_TYPE_HASH,
                                     sizeof(uint32_t), sizeof(uint64_t),
                                     4, "ip_counts");
    if (hash_fd < 0) {
        close(array_fd);
        return -2;
    }

    printf("\n[3] Hash Map ('ip_counts', fd=%d, max_entries=4):\n", hash_fd);
    uint32_t ip1 = 0x0a000001U; /* 10.0.0.1 */
    uint32_t ip2 = 0x0a000002U; /* 10.0.0.2 */
    uint64_t hits = 0;

    if (raw_bpf_map_lookup_elem(hash_fd, &ip1, &hits) == 0 || errno != ENOENT) {
        fprintf(stderr, "[3] [FAIL] expected ENOENT on empty Hash Map\n");
        close(hash_fd);
        close(array_fd);
        return -2;
    }
    printf("    Lookup 0x%08x before insert   : PASS — missing (errno=%d: %s)\n",
           ip1, errno, strerror(errno));

    hits = 5;
    if (raw_bpf_map_update_elem(hash_fd, &ip1, &hits, BPF_NOEXIST) < 0) {
        close(hash_fd);
        close(array_fd);
        return -2;
    }
    if (raw_bpf_map_update_elem(hash_fd, &ip1, &hits, BPF_NOEXIST) == 0 ||
        errno != EEXIST) {
        fprintf(stderr, "[3] [FAIL] expected EEXIST on duplicate BPF_NOEXIST\n");
        close(hash_fd);
        close(array_fd);
        return -2;
    }
    printf("    Duplicate BPF_NOEXIST on same key : PASS — rejected (errno=%d: %s)\n",
           errno, strerror(errno));

    hits = 6;
    if (raw_bpf_map_update_elem(hash_fd, &ip1, &hits, BPF_EXIST) < 0) {
        close(hash_fd);
        close(array_fd);
        return -2;
    }
    hits = 12;
    if (raw_bpf_map_update_elem(hash_fd, &ip2, &hits, BPF_ANY) < 0) {
        close(hash_fd);
        close(array_fd);
        return -2;
    }

    /* Walk every key currently inside the Hash Map using BPF_MAP_GET_NEXT_KEY. */
    printf("    Iterating live Hash Map entries   :");
    uint32_t cur_key = 0, next_key = 0;
    const void *prev_ptr = NULL;
    int seen = 0;
    while (raw_bpf_map_get_next_key(hash_fd, prev_ptr, &next_key) == 0) {
        uint64_t val = 0;
        if (raw_bpf_map_lookup_elem(hash_fd, &next_key, &val) < 0) {
            close(hash_fd);
            close(array_fd);
            return -2;
        }
        printf(" [0x%08x => %llu]", next_key, (unsigned long long)val);
        cur_key  = next_key;
        prev_ptr = &cur_key;
        seen++;
    }
    printf("\n");
    if (seen != 2 || errno != ENOENT) {
        fprintf(stderr, "[3] [FAIL] expected 2 iterated keys ending with ENOENT\n");
        close(hash_fd);
        close(array_fd);
        return -2;
    }

    if (raw_bpf_map_delete_elem(hash_fd, &ip1) < 0) {
        close(hash_fd);
        close(array_fd);
        return -2;
    }
    int post_del_rc = raw_bpf_map_lookup_elem(hash_fd, &ip1, &hits);
    int post_del_err = (post_del_rc < 0) ? errno : 0;
    if (post_del_rc == 0 || post_del_err != ENOENT) {
        fprintf(stderr, "[3] [FAIL] expected ENOENT after delete, got rc=%d errno=%d\n",
                post_del_rc, post_del_err);
        close(hash_fd);
        close(array_fd);
        return -2;
    }
    printf("    Deleted key 0x%08x            : PASS — lookup returns errno=%d (%s)\n",
           ip1, post_del_err, strerror(post_del_err));

    close(hash_fd);
    *out_array_fd = array_fd;
    return 0;
}
//< snippet: demo-array-vs-hash

//> snippet: demo-pseudo-map-fd
static int demo_map_fd_relocation(int array_fd) {
    char log_buf[8192];
    printf("\n[4] BPF_PSEUDO_MAP_FD Relocation Handshake:\n");

    /* Experiment A1: Unopened FD 999 -> EBADF! */
    const int closed_fd = 999;
    const struct bpf_insn closed_fd_prog[] = {
        /* 0,1 */ BPF_LD_MAP_FD(BPF_REG_1, closed_fd),
        /*  2  */ BPF_MOV64_IMM(BPF_REG_0, 0),
        /*  3  */ BPF_EXIT_INSN(),
    };
    int fd_a1 = raw_bpf_prog_load(BPF_PROG_TYPE_SOCKET_FILTER,
                                  closed_fd_prog, 4, "ch09_closed_fd",
                                  2, log_buf, sizeof(log_buf));
    if (fd_a1 >= 0 || errno != EBADF) {
        fprintf(stderr, "    [FAIL] expected EBADF for unopened fd=%d\n", closed_fd);
        if (fd_a1 >= 0) close(fd_a1);
        close(array_fd);
        return -1;
    }
    printf("    A1. Unopened map_fd=%d -> PASS: rejected with EBADF (errno=%d: %s)\n",
           closed_fd, errno, strerror(errno));
    printf("        Verifier says: %s", log_buf);

    /* Experiment A2: Open non-Map FD (STDOUT_FILENO = 1) -> EINVAL! */
    const int non_map_fd = STDOUT_FILENO;
    const struct bpf_insn wrong_type_prog[] = {
        /* 0,1 */ BPF_LD_MAP_FD(BPF_REG_1, non_map_fd),
        /*  2  */ BPF_MOV64_IMM(BPF_REG_0, 0),
        /*  3  */ BPF_EXIT_INSN(),
    };
    int fd_a2 = raw_bpf_prog_load(BPF_PROG_TYPE_SOCKET_FILTER,
                                  wrong_type_prog, 4, "ch09_wrong_fd",
                                  2, log_buf, sizeof(log_buf));
    if (fd_a2 >= 0 || errno != EINVAL) {
        fprintf(stderr, "    [FAIL] expected EINVAL for open non-map fd=%d\n", non_map_fd);
        if (fd_a2 >= 0) close(fd_a2);
        close(array_fd);
        return -1;
    }
    printf("    A2. Non-map fd=%d (stdout) -> PASS: rejected with EINVAL (errno=%d: %s)\n",
           non_map_fd, errno, strerror(errno));
    printf("        Verifier says: %s", log_buf);

    /* Experiment B: Real array_fd -> kernel rewrites FD into struct bpf_map *! */
    const struct bpf_insn good_map_prog[] = {
        /* 0,1 */ BPF_LD_MAP_FD(BPF_REG_1, array_fd),
        /*  2  */ BPF_MOV64_IMM(BPF_REG_0, 0),
        /*  3  */ BPF_EXIT_INSN(),
    };
    int prog_fd = raw_bpf_prog_load(BPF_PROG_TYPE_SOCKET_FILTER,
                                    good_map_prog, 4, "ch09_map_ref",
                                    2, log_buf, sizeof(log_buf));
    if (prog_fd < 0 || !strstr(log_buf, "map_ptr(map=pkt_stats")) {
        fprintf(stderr, "    [FAIL] unexpected load failure for valid map_fd=%d: %s\n%s\n",
                array_fd, strerror(errno), log_buf);
        if (prog_fd >= 0) close(prog_fd);
        close(array_fd);
        return -1;
    }

    printf("    B.  Valid map_fd=%d -> PASS: APPROVED (prog_fd=%d)! Verifier transcript:\n%s",
           array_fd, prog_fd, log_buf);

    /* Experiment C: Prove prog_fd holds a kernel refcnt on our Map! */
    struct bpf_map_info info;
    memset(&info, 0, sizeof(info));
    union bpf_attr info_attr;
    memset(&info_attr, 0, sizeof(info_attr));
    info_attr.info.bpf_fd   = (uint32_t)array_fd;
    info_attr.info.info_len = sizeof(info);
    info_attr.info.info     = (uint64_t)(uintptr_t)&info;
    if (raw_sys_bpf(BPF_OBJ_GET_INFO_BY_FD, &info_attr, sizeof(info_attr)) < 0 ||
        info.id == 0) {
        fprintf(stderr, "    [FAIL] BPF_OBJ_GET_INFO_BY_FD failed\n");
        close(prog_fd);
        close(array_fd);
        return -1;
    }

    close(array_fd); /* Close our ONLY user-space Map FD! */

    union bpf_attr by_id;
    memset(&by_id, 0, sizeof(by_id));
    by_id.map_id = info.id;
    int reopened_fd = raw_sys_bpf(BPF_MAP_GET_FD_BY_ID, &by_id, sizeof(by_id));
    if (reopened_fd < 0) {
        fprintf(stderr, "    [FAIL] Map ID %u disappeared prematurely: %s\n",
                info.id, strerror(errno));
        close(prog_fd);
        return -1;
    }

    uint32_t idx = 2;
    uint64_t val = 0;
    int look_rc = raw_bpf_map_lookup_elem(reopened_fd, &idx, &val);
    close(reopened_fd);
    close(prog_fd); /* Drop the last reference -> Map is scheduled for cleanup! */

    if (look_rc < 0 || val != 9001) {
        fprintf(stderr, "    [FAIL] Reopened Map slot [2] = %llu (expected 9001)\n",
                (unsigned long long)val);
        return -1;
    }
    printf("    C.  Closed user array_fd -> PASS: Map ID %u SURVIVED via prog_fd "
           "(slot [2] = %llu)!\n", info.id, (unsigned long long)val);
    return 0;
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
    printf("    Disassembled via shared tiny_disasm.h:\n");
    tiny_disasm_listing(plain_num, 2);
    tiny_disasm_listing(map_reloc, 2);

    int array_fd = -1;
    int rc = demo_array_and_hash_maps(&array_fd);
    if (rc == -1 && errno == EPERM) {
        printf("\n[2] Live kernel Map experiments: SKIP (%s).\n", strerror(errno));
        printf("    -> Run `sudo ./code/ch09/maps_and_relocs` to create Array/Hash "
               "Maps and watch resolve_pseudo_ldimm64() live!\n");
        return 0;
    }
    if (rc < 0) {
        fprintf(stderr, "\n[FAIL] Map setup/operations failed (errno=%d: %s)\n",
                errno, strerror(errno));
        return 1;
    }

    if (demo_map_fd_relocation(array_fd) < 0) {
        return 1;
    }
    return 0;
}
