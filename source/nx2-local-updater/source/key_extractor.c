#include "key_extractor.h"
#include "log.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NS_PROGRAM_ID      0x010000000000001FULL
#define QLAUNCH_PROGRAM_ID 0x0100000000001000ULL
#define MAX_KEYGEN         0x20
#define NCA_HEADER_SIZE    0xC00
#define NSO_HEADER_SIZE    0x100
#define READ_CHUNK_SIZE    0x10000

typedef struct {
    bool has_header_key;
    u8 header_key[32];

    bool has_kaek[3][MAX_KEYGEN];
    u8 kaek[3][MAX_KEYGEN][16];

    bool has_master[MAX_KEYGEN];
    u8 master[MAX_KEYGEN][16];

    bool has_aes_kek_src;
    u8 aes_kek_src[16];
    bool has_aes_key_src;
    u8 aes_key_src[16];
    bool has_kaek_src[3];
    u8 kaek_src[3][16];
} ProdKeySet;

typedef struct {
    NcmContentStorage cs;
    NcmContentId cid;
    u64 nca_size;
    bool cs_open;
    bool encrypted;
    Aes128CtrContext ctr_ctx;
    u64 upper_iv;
    u64 section_start;
    u64 pfs0_abs_offset;
    u64 pfs0_size;
} NcaPfs0Reader;

static u32 ReadLe32(const u8 *p) {
    return (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24);
}

static u64 ReadLe64(const u8 *p) {
    return (u64)ReadLe32(p) | ((u64)ReadLe32(p + 4) << 32);
}

static void WriteBe64(u8 *dst, u64 v) {
    for (int i = 0; i < 8; i++) {
        dst[i] = (u8)((v >> ((7 - i) * 8)) & 0xffu);
    }
}

static char *TrimStr(char *s) {
    while (*s && isspace((unsigned char)*s)) s++;
    size_t len = strlen(s);
    while (len > 0 && isspace((unsigned char)s[len - 1])) {
        s[--len] = '\0';
    }
    return s;
}

static bool ParseHexExact(const char *s, u8 *out, size_t expected_bytes) {
    size_t len = strlen(s);
    if (len != expected_bytes * 2) return false;
    for (size_t i = 0; i < expected_bytes; i++) {
        if (!isxdigit((unsigned char)s[i * 2]) || !isxdigit((unsigned char)s[i * 2 + 1])) {
            return false;
        }
        unsigned int b = 0;
        sscanf(&s[i * 2], "%2x", &b);
        out[i] = (u8)b;
    }
    return true;
}

static bool LoadProdKeys(ProdKeySet *keys, const char *app_dir) {
    memset(keys, 0, sizeof(*keys));

    if (!app_dir || app_dir[0] == '\0' || strlen(app_dir) >= 280) {
        LogMsg(ANSI_RED "keys: invalid app_dir\n" ANSI_RESET);
        return false;
    }

    char path[320];
    snprintf(path, sizeof(path), "%s/prod.keys", app_dir);
    const char *used_path = path;

    FILE *f = fopen(used_path, "r");
    if (!f) {
        LogMsg(ANSI_RED "keys: prod.keys not found at %s\n" ANSI_RESET, used_path);
        return false;
    }

    char line[256];
    while (fgets(line, sizeof(line), f)) {
        char *p = TrimStr(line);
        if (*p == '\0' || *p == '#' || *p == ';') continue;
        char *eq = strchr(p, '=');
        if (!eq) continue;
        *eq = '\0';
        char *k = TrimStr(p);
        char *v = TrimStr(eq + 1);
        for (char *c = k; *c; c++) *c = (char)tolower((unsigned char)*c);

        if (strcmp(k, "header_key") == 0) {
            keys->has_header_key = ParseHexExact(v, keys->header_key, 32);
        } else if (strcmp(k, "aes_kek_generation_source") == 0) {
            keys->has_aes_kek_src = ParseHexExact(v, keys->aes_kek_src, 16);
        } else if (strcmp(k, "aes_key_generation_source") == 0) {
            keys->has_aes_key_src = ParseHexExact(v, keys->aes_key_src, 16);
        } else if (strcmp(k, "key_area_key_application_source") == 0) {
            keys->has_kaek_src[0] = ParseHexExact(v, keys->kaek_src[0], 16);
        } else if (strcmp(k, "key_area_key_ocean_source") == 0) {
            keys->has_kaek_src[1] = ParseHexExact(v, keys->kaek_src[1], 16);
        } else if (strcmp(k, "key_area_key_system_source") == 0) {
            keys->has_kaek_src[2] = ParseHexExact(v, keys->kaek_src[2], 16);
        } else if (strncmp(k, "master_key_", 11) == 0 && strlen(k) == 13) {
            unsigned int idx = 0;
            if (isxdigit((unsigned char)k[11]) && isxdigit((unsigned char)k[12]) &&
                sscanf(k + 11, "%2x", &idx) == 1 && idx < MAX_KEYGEN) {
                keys->has_master[idx] = ParseHexExact(v, keys->master[idx], 16);
            }
        } else {
            static const char *kKaekPrefixes[3] = {
                "key_area_key_application_",
                "key_area_key_ocean_",
                "key_area_key_system_",
            };
            for (int t = 0; t < 3; t++) {
                size_t plen = strlen(kKaekPrefixes[t]);
                if (strncmp(k, kKaekPrefixes[t], plen) == 0 && strlen(k) == plen + 2) {
                    unsigned int idx = 0;
                    if (isxdigit((unsigned char)k[plen]) && isxdigit((unsigned char)k[plen + 1]) &&
                        sscanf(k + plen, "%2x", &idx) == 1 && idx < MAX_KEYGEN) {
                        keys->has_kaek[t][idx] = ParseHexExact(v, keys->kaek[t][idx], 16);
                    }
                    break;
                }
            }
        }
    }
    fclose(f);

    if (!keys->has_header_key) {
        LogMsg(ANSI_RED "keys: missing header_key in %s\n" ANSI_RESET, used_path);
        return false;
    }
    LogMsg("keys: loaded %s\n", used_path);
    return true;
}

static bool DeriveKeyAreaKey(const ProdKeySet *keys, u8 kaek_type, u8 key_idx, u8 out[16]) {
    if (kaek_type >= 3 || key_idx >= MAX_KEYGEN) return false;
    if (keys->has_kaek[kaek_type][key_idx]) {
        memcpy(out, keys->kaek[kaek_type][key_idx], 16);
        return true;
    }
    if (!keys->has_master[key_idx] || !keys->has_kaek_src[kaek_type] ||
        !keys->has_aes_kek_src || !keys->has_aes_key_src) {
        return false;
    }

    u8 kek1[16], kek2[16];
    Aes128Context ctx;
    aes128ContextCreate(&ctx, keys->master[key_idx], false);
    aes128DecryptBlock(&ctx, kek1, keys->kaek_src[kaek_type]);
    aes128ContextCreate(&ctx, kek1, false);
    aes128DecryptBlock(&ctx, kek2, keys->aes_kek_src);
    aes128ContextCreate(&ctx, kek2, false);
    aes128DecryptBlock(&ctx, out, keys->aes_key_src);

    memset(kek1, 0, sizeof(kek1));
    memset(kek2, 0, sizeof(kek2));
    memset(&ctx, 0, sizeof(ctx));
    return true;
}

static void CloseNcaPfs0(NcaPfs0Reader *r) {
    if (r->cs_open) {
        ncmContentStorageClose(&r->cs);
    }
    memset(r, 0, sizeof(*r));
}

static bool OpenSystemProgramNcaPfs0(NcaPfs0Reader *r, const ProdKeySet *keys, u64 tid) {
    memset(r, 0, sizeof(*r));

    Result rc = ncmInitialize();
    if (R_FAILED(rc)) {
        LogMsg(ANSI_RED "keys: ncmInitialize failed 0x%x\n" ANSI_RESET, rc);
        return false;
    }

    NcmContentMetaDatabase db = {0};
    rc = ncmOpenContentMetaDatabase(&db, NcmStorageId_BuiltInSystem);
    if (R_FAILED(rc)) {
        LogMsg(ANSI_RED "keys: ncmOpenContentMetaDatabase failed 0x%x\n" ANSI_RESET, rc);
        ncmExit();
        return false;
    }

    NcmContentMetaKey meta_key = {0};
    rc = ncmContentMetaDatabaseGetLatestContentMetaKey(&db, &meta_key, tid);
    if (R_SUCCEEDED(rc)) {
        rc = ncmContentMetaDatabaseGetContentIdByType(&db, &r->cid, &meta_key, NcmContentType_Program);
    }
    ncmContentMetaDatabaseClose(&db);
    if (R_FAILED(rc)) {
        LogMsg(ANSI_RED "keys: cannot resolve Program NCA for 0x%016llx (0x%x)\n" ANSI_RESET,
               (unsigned long long)tid, rc);
        ncmExit();
        return false;
    }

    rc = ncmOpenContentStorage(&r->cs, NcmStorageId_BuiltInSystem);
    if (R_FAILED(rc)) {
        LogMsg(ANSI_RED "keys: ncmOpenContentStorage failed 0x%x\n" ANSI_RESET, rc);
        ncmExit();
        return false;
    }
    r->cs_open = true;

    s64 nca_sz = 0;
    rc = ncmContentStorageGetSizeFromContentId(&r->cs, &nca_sz, &r->cid);
    if (R_FAILED(rc) || nca_sz < NCA_HEADER_SIZE) {
        LogMsg(ANSI_RED "keys: invalid NCA size for 0x%016llx (rc=0x%x)\n" ANSI_RESET,
               (unsigned long long)tid, rc);
        CloseNcaPfs0(r);
        ncmExit();
        return false;
    }
    r->nca_size = (u64)nca_sz;

    u8 enc_hdr[NCA_HEADER_SIZE];
    u8 hdr[NCA_HEADER_SIZE];
    rc = ncmContentStorageReadContentIdFile(&r->cs, enc_hdr, sizeof(enc_hdr), &r->cid, 0);
    if (R_FAILED(rc)) {
        LogMsg(ANSI_RED "keys: failed reading NCA header 0x%x\n" ANSI_RESET, rc);
        CloseNcaPfs0(r);
        ncmExit();
        return false;
    }

    Aes128XtsContext xts;
    aes128XtsContextCreate(&xts, keys->header_key, keys->header_key + 16, false);
    for (u64 sec = 0; sec < 6; sec++) {
        aes128XtsContextResetSector(&xts, sec, true);
        aes128XtsDecrypt(&xts, hdr + sec * 0x200, enc_hdr + sec * 0x200, 0x200);
    }
    memset(&xts, 0, sizeof(xts));

    if (memcmp(hdr + 0x200, "NCA3", 4) != 0) {
        LogMsg(ANSI_RED "keys: unexpected NCA magic (prod.keys header_key mismatch?)\n" ANSI_RESET);
        CloseNcaPfs0(r);
        ncmExit();
        return false;
    }

    u8 key_gen = hdr[0x206];
    if (hdr[0x220] > key_gen) key_gen = hdr[0x220];
    u8 key_idx = (key_gen > 0) ? (u8)(key_gen - 1) : 0;
    u8 kaek_type = hdr[0x207];

    const u8 *sec0_entry = hdr + 0x240;
    u32 sec0_start_blk = ReadLe32(sec0_entry + 0);
    u32 sec0_end_blk = ReadLe32(sec0_entry + 4);
    if (sec0_end_blk <= sec0_start_blk) {
        LogMsg(ANSI_RED "keys: empty NCA section 0\n" ANSI_RESET);
        CloseNcaPfs0(r);
        ncmExit();
        return false;
    }
    r->section_start = (u64)sec0_start_blk * 0x200ULL;
    u64 sec0_end = (u64)sec0_end_blk * 0x200ULL;
    if (sec0_end > r->nca_size) {
        CloseNcaPfs0(r);
        ncmExit();
        return false;
    }

    const u8 *fs_hdr = hdr + 0x400;
    u8 fs_type = fs_hdr[0x02];
    u8 hash_type = fs_hdr[0x03];
    u8 crypt_type = fs_hdr[0x04];
    if (fs_type != 1 || (crypt_type != 1 && crypt_type != 3)) {
        LogMsg(ANSI_RED "keys: unsupported NCA section 0 format (fs=%u crypt=%u)\n" ANSI_RESET,
               fs_type, crypt_type);
        CloseNcaPfs0(r);
        ncmExit();
        return false;
    }

    u64 pfs0_rel = 0;
    u64 pfs0_sz = sec0_end - r->section_start;
    if (hash_type == 2) {
        u32 layer_cnt = ReadLe32(fs_hdr + 0x2C);
        if (layer_cnt == 0 || layer_cnt > 5) {
            CloseNcaPfs0(r);
            ncmExit();
            return false;
        }
        const u8 *reg = fs_hdr + 0x30 + (size_t)(layer_cnt - 1) * 16u;
        pfs0_rel = ReadLe64(reg + 0);
        pfs0_sz = ReadLe64(reg + 8);
    }

    if (pfs0_rel + pfs0_sz > sec0_end - r->section_start || pfs0_sz < 0x10) {
        CloseNcaPfs0(r);
        ncmExit();
        return false;
    }
    r->pfs0_abs_offset = r->section_start + pfs0_rel;
    r->pfs0_size = pfs0_sz;

    if (crypt_type == 3) {
        u8 kaek[16], dec_ctr_key[16], iv[16] = {0};
        if (!DeriveKeyAreaKey(keys, kaek_type, key_idx, kaek)) {
            LogMsg(ANSI_RED "keys: missing key_area_key (type=%u idx=0x%02x) in prod.keys\n" ANSI_RESET,
                   kaek_type, key_idx);
            CloseNcaPfs0(r);
            ncmExit();
            return false;
        }
        Aes128Context ecb;
        aes128ContextCreate(&ecb, kaek, false);
        aes128DecryptBlock(&ecb, dec_ctr_key, hdr + 0x320);
        memset(kaek, 0, sizeof(kaek));
        memset(&ecb, 0, sizeof(ecb));

        r->encrypted = true;
        r->upper_iv = ReadLe64(fs_hdr + 0x140);
        aes128CtrContextCreate(&r->ctr_ctx, dec_ctr_key, iv);
        memset(dec_ctr_key, 0, sizeof(dec_ctr_key));
    }

    ncmExit();
    return true;
}

static bool ReadPfs0Range(NcaPfs0Reader *r, u64 pfs0_rel, void *dst, size_t len) {
    if (pfs0_rel > r->pfs0_size || len > r->pfs0_size - pfs0_rel) return false;
    if (len == 0) return true;

    u64 abs_off = r->pfs0_abs_offset + pfs0_rel;
    if (!r->encrypted) {
        return R_SUCCEEDED(ncmContentStorageReadContentIdFile(&r->cs, dst, len, &r->cid, (s64)abs_off));
    }

    u8 *chunk = malloc(READ_CHUNK_SIZE);
    if (!chunk) return false;

    u64 aligned_off = abs_off & ~0xFULL;
    size_t lead = (size_t)(abs_off - aligned_off);
    size_t done = 0;
    u8 *out = (u8 *)dst;

    while (done < len) {
        size_t need = len - done;
        size_t chunk_plain = (done == 0) ? (need + lead) : need;
        size_t aligned_sz = (chunk_plain + 0xFULL) & ~0xFULL;
        if (aligned_sz > READ_CHUNK_SIZE) aligned_sz = READ_CHUNK_SIZE;

        u64 cur_abs = aligned_off + ((done == 0) ? 0 : (done + lead));
        if (R_FAILED(ncmContentStorageReadContentIdFile(&r->cs, chunk, aligned_sz, &r->cid, (s64)cur_abs))) {
            free(chunk);
            return false;
        }

        u8 iv[16];
        WriteBe64(iv + 0, r->upper_iv);
        WriteBe64(iv + 8, cur_abs >> 4);
        aes128CtrContextResetCtr(&r->ctr_ctx, iv);
        aes128CtrCrypt(&r->ctr_ctx, chunk, chunk, aligned_sz);

        size_t skip = (done == 0) ? lead : 0;
        size_t take = aligned_sz - skip;
        if (take > len - done) take = len - done;
        memcpy(out + done, chunk + skip, take);
        done += take;
    }

    free(chunk);
    return true;
}

static bool FindPfs0File(NcaPfs0Reader *r, const char *target_name, u64 *out_rel, u64 *out_size) {
    u8 pfs_hdr[16];
    if (!ReadPfs0Range(r, 0, pfs_hdr, sizeof(pfs_hdr))) return false;
    if (memcmp(pfs_hdr, "PFS0", 4) != 0) {
        LogMsg(ANSI_RED "keys: invalid PFS0 header (bad prod.keys key?)\n" ANSI_RESET);
        return false;
    }

    u32 num_files = ReadLe32(pfs_hdr + 4);
    u32 str_size = ReadLe32(pfs_hdr + 8);
    if (num_files == 0 || num_files > 256 || str_size > 0x10000) return false;

    size_t meta_sz = (size_t)num_files * 24u + (size_t)str_size;
    u8 *meta = malloc(meta_sz);
    if (!meta) return false;

    if (!ReadPfs0Range(r, 16, meta, meta_sz)) {
        free(meta);
        return false;
    }

    const u8 *entries = meta;
    const char *strtab = (const char *)(meta + (size_t)num_files * 24u);
    u64 data_base = 16ULL + (u64)meta_sz;
    bool found = false;

    for (u32 i = 0; i < num_files; i++) {
        const u8 *e = entries + i * 24u;
        u64 foff = ReadLe64(e + 0);
        u64 fsz = ReadLe64(e + 8);
        u32 noff = ReadLe32(e + 16);
        if (noff < str_size && strncmp(strtab + noff, target_name, str_size - noff) == 0) {
            *out_rel = data_base + foff;
            *out_size = fsz;
            found = true;
            break;
        }
    }

    free(meta);
    return found;
}

static bool Lz4DecompressBlock(const u8 *src, size_t src_len, u8 *dst, size_t dst_len) {
    size_t si = 0, di = 0;
    while (si < src_len) {
        u8 tok = src[si++];
        size_t lit = tok >> 4;
        if (lit == 15) {
            while (si < src_len) {
                u8 b = src[si++];
                lit += b;
                if (b != 255) break;
            }
        }
        if (si + lit > src_len || di + lit > dst_len) return false;
        if (lit > 0) {
            memcpy(dst + di, src + si, lit);
            si += lit;
            di += lit;
        }
        if (si >= src_len) break;
        if (si + 2 > src_len) return false;
        size_t off = (size_t)src[si] | ((size_t)src[si + 1] << 8);
        si += 2;
        if (off == 0 || off > di) return false;

        size_t mlen = (tok & 0xfu) + 4u;
        if ((tok & 0xfu) == 15) {
            while (si < src_len) {
                u8 b = src[si++];
                mlen += b;
                if (b != 255) break;
            }
        }
        if (di + mlen > dst_len) return false;
        for (size_t k = 0; k < mlen; k++) {
            dst[di] = dst[di - off];
            di++;
        }
    }
    return di == dst_len;
}

typedef struct {
    u64 text_va;
    u32 text_off;
    u32 text_mem;
    u32 text_comp;
    u32 ro_off;
    u32 ro_mem;
    u32 ro_sz;
    u32 ro_comp;
    u32 flags;
    u64 main_rel;
    u64 main_size;
} NsoLayout;

static bool ParseMainNsoHeader(NcaPfs0Reader *r, NsoLayout *nso) {
    memset(nso, 0, sizeof(*nso));
    if (!FindPfs0File(r, "main", &nso->main_rel, &nso->main_size) || nso->main_size < NSO_HEADER_SIZE) {
        LogMsg(ANSI_RED "keys: 'main' NSO not found in ExeFS\n" ANSI_RESET);
        return false;
    }

    u8 hdr[NSO_HEADER_SIZE];
    if (!ReadPfs0Range(r, nso->main_rel, hdr, sizeof(hdr))) return false;
    if (memcmp(hdr, "NSO0", 4) != 0) {
        LogMsg(ANSI_RED "keys: invalid NSO0 magic\n" ANSI_RESET);
        return false;
    }

    nso->flags     = ReadLe32(hdr + 0x0C);
    nso->text_off  = ReadLe32(hdr + 0x10);
    nso->text_va   = ReadLe32(hdr + 0x14);
    nso->text_mem  = ReadLe32(hdr + 0x18);
    nso->ro_off    = ReadLe32(hdr + 0x20);
    nso->ro_mem    = ReadLe32(hdr + 0x24);
    nso->ro_sz     = ReadLe32(hdr + 0x28);
    nso->text_comp = ReadLe32(hdr + 0x60);
    nso->ro_comp   = ReadLe32(hdr + 0x64);

    return nso->text_mem >= 0x1000 && nso->ro_sz >= 0x100 &&
           nso->text_mem <= (32u * 1024u * 1024u) && nso->ro_sz <= (16u * 1024u * 1024u);
}

static u8 *LoadNsoSegment(NcaPfs0Reader *r, const NsoLayout *nso, bool is_rodata) {
    u32 foff = is_rodata ? nso->ro_off : nso->text_off;
    u32 dsz  = is_rodata ? nso->ro_sz  : nso->text_mem;
    u32 csz  = is_rodata ? nso->ro_comp : nso->text_comp;
    bool compressed = (nso->flags & (is_rodata ? 2u : 1u)) != 0;

    u8 *out = malloc(dsz);
    if (!out) return NULL;

    if (!compressed) {
        if (!ReadPfs0Range(r, nso->main_rel + foff, out, dsz)) {
            free(out);
            return NULL;
        }
        return out;
    }

    u8 *comp = malloc(csz);
    if (!comp) {
        free(out);
        return NULL;
    }
    if (!ReadPfs0Range(r, nso->main_rel + foff, comp, csz) ||
        !Lz4DecompressBlock(comp, csz, out, dsz)) {
        free(comp);
        free(out);
        return NULL;
    }
    free(comp);
    return out;
}

static bool DecodePcRelAddr(const u8 *text, u64 text_va, size_t text_sz, size_t pos, u64 *out_va) {
    if (pos + 4 > text_sz) return false;
    u32 i0 = ReadLe32(text + pos);
    u32 op = i0 & 0x9f000000u;

    u32 immlo = (i0 >> 29) & 0x3u;
    u32 immhi = (i0 >> 5) & 0x7ffffu;
    s64 imm = (s64)((immhi << 2) | immlo);
    if (imm & (1LL << 20)) imm -= (1LL << 21);

    u64 va = text_va + (u64)pos;
    if (op == 0x10000000u) {
        /* ADR: direct PC-relative address (+/- 1 MB), emitted when .rodata is close to .text. */
        *out_va = (u64)((s64)va + imm);
        return true;
    }
    if (op != 0x90000000u) return false;

    /* ADRP + ADD or ADRP + 128-bit SIMD LDR qN, [xR, #imm12*16]. */
    u32 rd = i0 & 0x1fu;
    u64 page = (u64)((s64)(va & ~0xfffULL) + (imm << 12));

    for (size_t k = 1; k <= 6 && pos + k * 4u + 4u <= text_sz; k++) {
        u32 i1 = ReadLe32(text + pos + k * 4u);
        if ((i1 & 0xffc00000u) == 0x91000000u && ((i1 >> 5) & 0x1fu) == rd) {
            *out_va = page + ((i1 >> 10) & 0xfffu);
            return true;
        }
        if ((i1 & 0xffc00000u) == 0x3dc00000u && ((i1 >> 5) & 0x1fu) == rd) {
            *out_va = page + (((u64)((i1 >> 10) & 0xfffu)) << 4);
            return true;
        }
    }
    return false;
}

static bool IsShortAsciiCString(const u8 *p, size_t max_len) {
    size_t len = 0;
    while (len < max_len && p[len] != '\0') {
        if (p[len] < 0x20 || p[len] > 0x7e) return false;
        len++;
    }
    return len >= 3 && len < max_len && p[len] == '\0';
}

bool KeyExtractorGetHmacKey(u8 out_key[32], const char *app_dir) {
    memset(out_key, 0, 32);
    ProdKeySet keys;
    if (!LoadProdKeys(&keys, app_dir)) return false;

    NcaPfs0Reader reader;
    if (!OpenSystemProgramNcaPfs0(&reader, &keys, NS_PROGRAM_ID)) {
        memset(&keys, 0, sizeof(keys));
        return false;
    }
    memset(&keys, 0, sizeof(keys));

    NsoLayout nso;
    if (!ParseMainNsoHeader(&reader, &nso)) {
        CloseNcaPfs0(&reader);
        return false;
    }

    u8 *text = LoadNsoSegment(&reader, &nso, false);
    if (!text) {
        CloseNcaPfs0(&reader);
        return false;
    }

    /* Locate PC-relative targets preceding `mov wR, #0x4610; movk wR, #0x7, lsl #16` (Result 0x74610). */
    u64 cands[32];
    size_t cand_count = 0;
    for (size_t pos = 0; pos + 8 <= nso.text_mem; pos += 4) {
        u32 i0 = ReadLe32(text + pos);
        u32 i1 = ReadLe32(text + pos + 4);
        if ((i0 & 0xffffffe0u) == 0x5288c200u && (i1 & 0xffffffe0u) == 0x72a000e0u &&
            (i0 & 0x1fu) == (i1 & 0x1fu)) {
            for (size_t back = 1; back <= 48 && pos >= back * 4u; back++) {
                u64 target = 0;
                if (DecodePcRelAddr(text, nso.text_va, nso.text_mem, pos - back * 4u, &target) &&
                    target >= nso.ro_mem && target + 32ULL <= (u64)nso.ro_mem + nso.ro_sz) {
                    bool dup = false;
                    for (size_t c = 0; c < cand_count; c++) {
                        if (cands[c] == target) { dup = true; break; }
                    }
                    if (!dup && cand_count < 32) {
                        cands[cand_count++] = target;
                    }
                }
            }
        }
    }
    free(text);

    if (cand_count == 0) {
        LogMsg(ANSI_RED "keys: no hmac_key candidate found in ns .text\n" ANSI_RESET);
        CloseNcaPfs0(&reader);
        return false;
    }

    u8 *ro = LoadNsoSegment(&reader, &nso, true);
    CloseNcaPfs0(&reader);
    if (!ro) return false;

    NsSystemDeliveryInfo local_info = {0};
    bool can_verify = false;
    if (R_SUCCEEDED(nsInitialize())) {
        if (R_SUCCEEDED(nsGetSystemDeliveryInfo(&local_info))) {
            can_verify = true;
        }
        nsExit();
    }

    bool ok = false;
    for (size_t c = 0; c < cand_count; c++) {
        const u8 *kptr = ro + (cands[c] - nso.ro_mem);
        if (can_verify) {
            u8 mac[32];
            hmacSha256CalculateMac(mac, kptr, 32, &local_info.data, sizeof(local_info.data));
            if (memcmp(mac, local_info.hmac, 32) == 0) {
                memcpy(out_key, kptr, 32);
                memset(mac, 0, sizeof(mac));
                ok = true;
                break;
            }
            memset(mac, 0, sizeof(mac));
        } else if (cand_count == 1) {
            memcpy(out_key, kptr, 32);
            ok = true;
            break;
        }
    }

    memset(ro, 0, nso.ro_sz);
    free(ro);

    if (!ok) {
        memset(out_key, 0, 32);
        LogMsg(ANSI_RED "keys: failed to verify extracted hmac_key against nsGetSystemDeliveryInfo\n" ANSI_RESET);
        return false;
    }

    LogMsg(ANSI_GREEN "keys: extracted & verified hmac_key from Switch 1 ns NCA\n" ANSI_RESET);
    return true;
}

bool KeyExtractorGetLcsPassphrase(u8 out_passphrase[16], const char *app_dir) {
    memset(out_passphrase, 0, 16);
    ProdKeySet keys;
    if (!LoadProdKeys(&keys, app_dir)) return false;

    NcaPfs0Reader reader;
    if (!OpenSystemProgramNcaPfs0(&reader, &keys, QLAUNCH_PROGRAM_ID)) {
        memset(&keys, 0, sizeof(keys));
        return false;
    }
    memset(&keys, 0, sizeof(keys));

    NsoLayout nso;
    if (!ParseMainNsoHeader(&reader, &nso)) {
        CloseNcaPfs0(&reader);
        return false;
    }

    u8 *text = LoadNsoSegment(&reader, &nso, false);
    if (!text) {
        CloseNcaPfs0(&reader);
        return false;
    }

    /* Locate PC-relative targets following `mov wR, #1; movk wR, #0x10, lsl #16` (LdnSecurityConfig). */
    struct {
        u64 targets[8];
        size_t count;
    } sites[32];
    memset(sites, 0, sizeof(sites));
    size_t site_count = 0;

    for (size_t pos = 0; pos + 8 <= nso.text_mem && site_count < 32; pos += 4) {
        u32 i0 = ReadLe32(text + pos);
        u32 i1 = ReadLe32(text + pos + 4);
        if ((i0 & 0xffffffe0u) == 0x52800020u && (i1 & 0xffffffe0u) == 0x72a00200u &&
            (i0 & 0x1fu) == (i1 & 0x1fu)) {
            size_t tcnt = 0;
            for (size_t k = 2; k < 20 && pos + k * 4u + 4u <= nso.text_mem; k++) {
                u64 target = 0;
                if (DecodePcRelAddr(text, nso.text_va, nso.text_mem, pos + k * 4u, &target) &&
                    target >= nso.ro_mem && target + 16ULL <= (u64)nso.ro_mem + nso.ro_sz) {
                    bool dup = false;
                    for (size_t j = 0; j < tcnt; j++) {
                        if (sites[site_count].targets[j] == target) { dup = true; break; }
                    }
                    if (!dup && tcnt < 8) {
                        sites[site_count].targets[tcnt++] = target;
                    }
                }
            }
            if (tcnt > 0) {
                sites[site_count++].count = tcnt;
            }
        }
    }
    free(text);

    if (site_count == 0) {
        LogMsg(ANSI_RED "keys: could not locate LdnSecurityConfig in qlaunch .text\n" ANSI_RESET);
        CloseNcaPfs0(&reader);
        return false;
    }

    u8 *ro = LoadNsoSegment(&reader, &nso, true);
    CloseNcaPfs0(&reader);
    if (!ro) return false;

    u64 found_va = 0;
    bool unique_ok = true;
    for (size_t s = 0; s < site_count; s++) {
        for (size_t j = 0; j < sites[s].count; j++) {
            u64 target = sites[s].targets[j];
            const u8 *ptr = ro + (target - nso.ro_mem);
            /* Filter out short printable ASCII C-strings such as "LcsHost" / "LcsClient". */
            if (IsShortAsciiCString(ptr, 16)) continue;
            if (found_va == 0) {
                found_va = target;
            } else if (found_va != target) {
                unique_ok = false;
            }
            break;
        }
    }

    if (found_va == 0 || !unique_ok) {
        memset(ro, 0, nso.ro_sz);
        free(ro);
        LogMsg(ANSI_RED "keys: could not uniquely locate lcs_passphrase in qlaunch .text\n" ANSI_RESET);
        return false;
    }

    memcpy(out_passphrase, ro + (found_va - nso.ro_mem), 16);
    memset(ro, 0, nso.ro_sz);
    free(ro);

    LogMsg(ANSI_GREEN "keys: extracted lcs_passphrase from Switch 1 qlaunch NCA\n" ANSI_RESET);
    return true;
}
