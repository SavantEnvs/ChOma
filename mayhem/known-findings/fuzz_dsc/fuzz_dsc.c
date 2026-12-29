// Fuzzes the dyld shared cache parser: the input is written to a temp file and opened with
// dsc_init_from_path (as the CLI does), then mappings, images, segments and chained fixups are enumerated.
// Symbol enumeration is not called: _dsc_load_symbols (DyldSharedCache.c:449) reads sharedCache->symbolFile.loaded,
// which dsc_init_from_path_premapped never initialises (malloc), so it is UB on every input; see mayhem/known-findings.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <choma/DyldSharedCache.h>
#include <choma/MachO.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < sizeof(struct dyld_cache_header)) return -1; // dsc_init_from_path reads a full header
    const char *tmp = getenv("TMPDIR");
    char path[4096];
    snprintf(path, sizeof(path), "%s/dscXXXXXX", tmp && *tmp ? tmp : "/tmp");
    int fd = mkstemp(path);
    if (fd < 0) return 0;
    size_t done = 0;
    while (done < size) {
        ssize_t n = write(fd, data + done, size - done);
        if (n <= 0) break;
        done += n;
    }
    close(fd);
    DyldSharedCache *dsc = dsc_init_from_path(path);
    if (dsc) {
        __block uint64_t sink = 0;
        dsc_enumerate_mappings(dsc, ^(DyldSharedCacheMapping *m, DyldSharedCacheFile *f, bool *stop) { sink += m->vmaddr; });
        dsc_enumerate_images(dsc, ^(const char *p, DyldSharedCacheImage *img, MachO *macho, bool *stop) {
            sink += p ? p[0] : 0;
            if (macho) {
                macho_enumerate_segments(macho, ^(struct segment_command_64 *seg, bool *s) { sink += seg->vmaddr; });
            }
        });
        dsc_enumerate_chained_fixups(dsc, ^(DyldSharedCachePointer *ptr, bool *stop) { sink++; });
        dsc_free(dsc);
    }
    unlink(path);
    return 0;
}
