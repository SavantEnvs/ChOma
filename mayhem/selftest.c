// Known-answer functional test for ChOma: builds a small Mach-O (thin and fat) plus a code signature
// in memory, parses it through the public API, and asserts the parsed values. Prints one
// "TEST PASS <name>" / "TEST FAIL <name>" line per check; mayhem/test.sh counts them.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <endian.h>
#include <openssl/sha.h>
#include <choma/BufferedStream.h>
#include <choma/Fat.h>
#include <choma/MachO.h>
#include <choma/CSBlob.h>
#include <choma/CodeDirectory.h>

static int failures = 0;
#define CHECK(name, cond) do { if (cond) printf("TEST PASS %s\n", name); else { printf("TEST FAIL %s\n", name); failures++; } } while (0)

static void put32be(uint8_t *p, uint32_t v) { v = htobe32(v); memcpy(p, &v, 4); }

#define IDENT "com.example.choma"
#define TEAM "ABCDE12345"

// Layout: header | LC_SEGMENT_64(__TEXT, __text) | LC_LOAD_DYLIB | LC_RPATH | LC_CODE_SIGNATURE | pad | signature
static size_t build_macho(uint8_t *out, uint32_t cdVersion)
{
    memset(out, 0, 0x2000);
    struct mach_header_64 *h = (void *)out;
    h->magic = MH_MAGIC_64; h->cputype = CPU_TYPE_ARM64; h->cpusubtype = CPU_SUBTYPE_ARM64_ALL;
    h->filetype = MH_EXECUTE; h->ncmds = 4;
    uint8_t *p = out + sizeof(*h);

    struct segment_command_64 *seg = (void *)p;
    seg->cmd = LC_SEGMENT_64; seg->cmdsize = sizeof(*seg) + sizeof(struct section_64);
    strcpy(seg->segname, "__TEXT"); seg->vmaddr = 0x100000000ULL; seg->vmsize = 0x1000;
    seg->fileoff = 0; seg->filesize = 0x1000; seg->nsects = 1; seg->maxprot = 5; seg->initprot = 5;
    struct section_64 *sect = (void *)(seg + 1);
    strcpy(sect->sectname, "__text"); strcpy(sect->segname, "__TEXT");
    sect->addr = 0x100000800ULL; sect->size = 0x100; sect->offset = 0x800;
    p += seg->cmdsize;

    struct dylib_command *dl = (void *)p;
    const char *dep = "/usr/lib/libSystem.B.dylib";
    dl->cmd = LC_LOAD_DYLIB; dl->cmdsize = (sizeof(*dl) + strlen(dep) + 1 + 7) & ~7u;
    dl->dylib.name.offset = sizeof(*dl);
    strcpy((char *)p + sizeof(*dl), dep);
    p += dl->cmdsize;

    struct rpath_command *rp = (void *)p;
    const char *rpath = "@loader_path/Frameworks";
    rp->cmd = LC_RPATH; rp->cmdsize = (sizeof(*rp) + strlen(rpath) + 1 + 7) & ~7u;
    rp->path.offset = sizeof(*rp);
    strcpy((char *)p + sizeof(*rp), rpath);
    p += rp->cmdsize;

    uint32_t sigOff = 0x1000;
    struct linkedit_data_command *cs = (void *)p;
    cs->cmd = LC_CODE_SIGNATURE; cs->cmdsize = sizeof(*cs); cs->dataoff = sigOff;
    p += cs->cmdsize;
    h->sizeofcmds = (uint32_t)(p - out - sizeof(*h));

    // code signature: SuperBlob{count=1} -> CodeDirectory
    uint8_t *sb = out + sigOff;
    uint32_t cdOff = 20, hdr = 52;
    uint32_t identOff = hdr, teamOff = hdr + sizeof(IDENT), hashOff = teamOff + sizeof(TEAM);
    if (cdVersion < 0x20200) { teamOff = 0; hashOff = identOff + sizeof(IDENT); }
    uint32_t cdLen = hashOff + 32;
    uint8_t *cd = sb + cdOff;
    put32be(cd + 0, CSMAGIC_CODEDIRECTORY); put32be(cd + 4, cdLen); put32be(cd + 8, cdVersion);
    put32be(cd + 12, 0); put32be(cd + 16, hashOff); put32be(cd + 20, identOff);
    put32be(cd + 24, 0); put32be(cd + 28, 1); put32be(cd + 32, 0x1000);
    cd[36] = 32; cd[37] = CS_HASHTYPE_SHA256_256; cd[38] = 0; cd[39] = 12;
    put32be(cd + 44, 0); put32be(cd + 48, teamOff);
    strcpy((char *)cd + identOff, IDENT);
    if (teamOff) strcpy((char *)cd + teamOff, TEAM);
    SHA256(out, 0x1000, cd + hashOff);
    put32be(sb + 0, CSMAGIC_EMBEDDED_SIGNATURE); put32be(sb + 4, cdOff + cdLen); put32be(sb + 8, 1);
    put32be(sb + 12, CSSLOT_CODEDIRECTORY); put32be(sb + 16, cdOff);
    cs->datasize = cdOff + cdLen;
    return sigOff + cdOff + cdLen;
}

static MachO *first_slice(Fat *fat) { return fat && fat->slicesCount ? fat->slices[0] : NULL; }

static void check_macho(const char *tag, Fat *fat, uint32_t expectSlices)
{
    char n[128];
    snprintf(n, sizeof n, "%s: slice count", tag);
    CHECK(n, fat && fat->slicesCount == expectSlices);
    MachO *m = first_slice(fat);
    if (!m) { CHECK("slice present", 0); return; }
    snprintf(n, sizeof n, "%s: cputype arm64", tag);
    CHECK(n, m->machHeader.cputype == CPU_TYPE_ARM64);
    snprintf(n, sizeof n, "%s: filetype", tag);
    CHECK(n, macho_get_filetype(m) == MH_EXECUTE);
    __block int segs = 0, sects = 0, deps = 0, rpaths = 0;
    static char segName[17], sectName[17], depName[64], rpName[64];
    segName[0] = sectName[0] = depName[0] = rpName[0] = 0;
    __block uint64_t sectAddr = 0;
    macho_enumerate_segments(m, ^(struct segment_command_64 *s, bool *stop) { segs++; strncpy(segName, s->segname, 16); });
    macho_enumerate_sections(m, ^(struct section_64 *s, struct segment_command_64 *sg, bool *stop) { sects++; strncpy(sectName, s->sectname, 16); sectAddr = s->addr; });
    macho_enumerate_dependencies(m, ^(const char *p, uint32_t cmd, struct dylib *d, bool *stop) { deps++; snprintf(depName, sizeof depName, "%s", p); });
    macho_enumerate_rpaths(m, ^(const char *p, bool *stop) { rpaths++; snprintf(rpName, sizeof rpName, "%s", p); });
    snprintf(n, sizeof n, "%s: one segment __TEXT", tag);
    CHECK(n, segs == 1 && !strcmp(segName, "__TEXT"));
    snprintf(n, sizeof n, "%s: one section __text @0x100000800", tag);
    CHECK(n, sects == 1 && !strcmp(sectName, "__text") && sectAddr == 0x100000800ULL);
    snprintf(n, sizeof n, "%s: dependency path", tag);
    CHECK(n, deps == 1 && !strcmp(depName, "/usr/lib/libSystem.B.dylib"));
    snprintf(n, sizeof n, "%s: rpath", tag);
    CHECK(n, rpaths == 1 && !strcmp(rpName, "@loader_path/Frameworks"));
    uint64_t fileoff = 0;
    snprintf(n, sizeof n, "%s: vmaddr->fileoff", tag);
    CHECK(n, macho_translate_vmaddr_to_fileoff(m, 0x100000800ULL, &fileoff, NULL) == 0 && fileoff == 0x800);
    snprintf(n, sizeof n, "%s: not encrypted", tag);
    CHECK(n, !macho_is_encrypted(m));
}

static void check_signature(const char *tag, Fat *fat, bool expectTeam)
{
    char n[128];
    MachO *m = first_slice(fat);
    CS_SuperBlob *sb = m ? macho_read_code_signature(m) : NULL;
    snprintf(n, sizeof n, "%s: signature read", tag);
    CHECK(n, sb != NULL);
    if (!sb) return;
    CS_DecodedSuperBlob *dsb = csd_superblob_decode(sb);
    snprintf(n, sizeof n, "%s: superblob decoded", tag);
    CHECK(n, dsb && dsb->firstBlob && csd_blob_get_type(dsb->firstBlob) == CSSLOT_CODEDIRECTORY);
    CS_DecodedBlob *cd = dsb ? csd_superblob_find_best_code_directory(dsb) : NULL;
    snprintf(n, sizeof n, "%s: code directory found", tag);
    CHECK(n, cd != NULL);
    if (cd) {
        char *id = csd_code_directory_copy_identifier(cd, NULL);
        snprintf(n, sizeof n, "%s: identifier", tag);
        CHECK(n, id && !strcmp(id, IDENT));
        free(id);
        char *team = csd_code_directory_copy_team_id(cd, NULL);
        snprintf(n, sizeof n, "%s: team id", tag);
        CHECK(n, expectTeam ? (team && !strcmp(team, TEAM)) : team == NULL);
        free(team);
        snprintf(n, sizeof n, "%s: hash type sha256", tag);
        CHECK(n, csd_code_directory_get_hash_type(cd) == CS_HASHTYPE_SHA256_256);
        uint8_t cdhash[CS_CDHASH_LEN], want[32];
        memset(cdhash, 0, sizeof cdhash);
        uint32_t len = csd_blob_get_size(cd);
        uint8_t *raw = memory_stream_get_raw_pointer(cd->stream);
        SHA256(raw, len, want);
        snprintf(n, sizeof n, "%s: cdhash = truncated sha256(CodeDirectory)", tag);
        CHECK(n, csd_code_directory_calculate_hash(cd, cdhash) == 0 && !memcmp(cdhash, want, CS_CDHASH_LEN));
    }
    CS_SuperBlob *enc = dsb ? csd_superblob_encode(dsb) : NULL;
    snprintf(n, sizeof n, "%s: re-encode round trip", tag);
    CHECK(n, enc && enc->magic == sb->magic && enc->length == sb->length && !memcmp(enc, sb, be32toh(sb->length)));
    free(enc);
    if (dsb) csd_superblob_free(dsb);
    free(sb);
}

static void dump(const char *dir, const char *name, const void *p, size_t n)
{
    char path[1024];
    snprintf(path, sizeof path, "%s/%s", dir, name);
    FILE *f = fopen(path, "wb");
    if (f) { fwrite(p, 1, n, f); fclose(f); }
}

int main(int argc, char **argv)
{
    static uint8_t buf[0x2000];
    static uint8_t fatbuf[0x4000];
    for (int pass = 0; pass < 2; pass++) {
        uint32_t ver = pass ? 0x20100 : 0x20400; // pass 1: CodeDirectory older than team ids
        size_t len = build_macho(buf, ver);
        if (argc > 1) { // seed generation: ./choma_selftest <dir>
            dump(argv[1], pass ? "thin_old_cd.macho" : "thin.macho", buf, len);
            if (!pass) dump(argv[1], "superblob.bin", buf + 0x1000, len - 0x1000);
        }
        MemoryStream *s = buffered_stream_init_from_buffer(buf, len, 0);
        Fat *fat = fat_init_from_memory_stream(s);
        check_macho(pass ? "thin-old-cd" : "thin", fat, 1);
        check_signature(pass ? "thin-old-cd" : "thin", fat, !pass);
        if (fat) fat_free(fat);
        else memory_stream_free(s);
        if (pass) break;

        // same Mach-O wrapped in a fat file at offset 0x4000-len alignment 2^14
        memset(fatbuf, 0, sizeof fatbuf);
        put32be(fatbuf, FAT_MAGIC); put32be(fatbuf + 4, 1);
        put32be(fatbuf + 8, CPU_TYPE_ARM64); put32be(fatbuf + 12, CPU_SUBTYPE_ARM64_ALL);
        put32be(fatbuf + 16, 0x1000); put32be(fatbuf + 20, (uint32_t)len); put32be(fatbuf + 24, 12);
        memcpy(fatbuf + 0x1000, buf, len);
        s = buffered_stream_init_from_buffer(fatbuf, 0x1000 + len, 0);
        fat = fat_init_from_memory_stream(s);
        if (argc > 1) dump(argv[1], "fat.macho", fatbuf, 0x1000 + len);
        check_macho("fat", fat, 1);
        check_signature("fat", fat, true);
        if (fat) fat_free(fat); else memory_stream_free(s);
    }
    // not a Mach-O: must be rejected
    uint8_t junk[64] = {1, 2, 3};
    MemoryStream *s = buffered_stream_init_from_buffer(junk, sizeof junk, 0);
    Fat *fat = fat_init_from_memory_stream(s);
    CHECK("garbage rejected", fat == NULL);
    if (fat) fat_free(fat); else memory_stream_free(s);
    printf("SELFTEST_DONE failures=%d\n", failures);
    return failures ? 1 : 0;
}
