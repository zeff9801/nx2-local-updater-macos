#pragma once

#include <stdbool.h>
#include <switch.h>

#define CATALOG_MAX_PATH 512

typedef struct {
    u8 content_id[16];
    u64 size;
    char path[CATALOG_MAX_PATH];
} CatalogFile;

typedef struct {
    u64 title_id;
    u32 version;
    u8 meta_type;
    u8 attributes;
    u8 packaged_info[56]; /* NcmPackagedContentInfo: sha256[32] + cid[16] + le48_size[6] + type(0) + off(0) */
} CatalogMeta;

typedef struct {
    CatalogFile *files;
    size_t file_count;
    size_t file_cap;

    CatalogMeta *metas;
    size_t meta_count;
    size_t meta_cap;

    bool has_sysupdate;
    u64 sysupdate_id;
    u32 sysupdate_version;
    bool has_exfat;
} FirmwareCatalog;

/** Initialize empty catalog. */
void CatalogInit(FirmwareCatalog *cat);

/** Free catalog allocations. */
void CatalogFree(FirmwareCatalog *cat);

/** Scan fw_dir for .nca/.cnmt.nca + .cnmt, hashing meta NCAs for NcmPackagedContentInfo. */
bool CatalogLoad(FirmwareCatalog *cat, const char *fw_dir);

/** Find a file entry by 16-byte ContentId. */
const CatalogFile *CatalogFindFile(const FirmwareCatalog *cat, const u8 content_id[16]);

/** Find a meta entry by (title_id, version, meta_type), falling back to unique (title_id, meta_type). */
const CatalogMeta *CatalogFindMeta(const FirmwareCatalog *cat, u64 title_id, u32 version, u8 meta_type);
