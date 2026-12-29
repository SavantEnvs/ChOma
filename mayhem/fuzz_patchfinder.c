// Fuzzes PatchFinder + the arm64 instruction finder on the __TEXT,__text bytes of an untrusted Mach-O/fat
// file: Mach-O front end (shared with fuzz_fat), then section load, function-start search, instruction
// search, xref enumeration/metrics, pattern and string metrics, stub and ADRP+ADD/LDR resolution.
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <choma/BufferedStream.h>
#include <choma/Fat.h>
#include <choma/MachO.h>
#include <choma/PatchFinder.h>
#include <choma/PatchFinder_arm64.h>

static void exercise(PFSection *sec)
{
    __block uint64_t sink = 0;
    uint64_t base = sec->info.vmaddr, size = sec->info.size;
    pfsec_set_cached(sec, true);
    uint64_t mid = base + (size / 2 & ~3ULL);
    sink += pfsec_find_function_start(sec, mid);
    sink += pfsec_find_function_start(sec, base + size - 4);
    sink += pfsec_find_prev_inst(sec, mid, 0, 0x910003fd, 0xff8003ff);
    sink += pfsec_find_next_inst(sec, base, 0, 0xd65f03c0, 0xffffffff); // ret
    sink += pfsec_read32(sec, base) + pfsec_read64(sec, base) + pfsec_read_pointer(sec, base);
    sink += pfsec_arm64_resolve_stub(sec, base);
    sink += pfsec_arm64_resolve_adrp_ldr_str_add_reference_auto(sec, base + 4);
    arm64_register x0 = ARM64_REG(ARM64_REG_TYPE_X, 0);
    sink += pfsec_arm64_scan_register_write(sec, x0, base + size, base);
    char *str = NULL;
    if (pfsec_read_string(sec, base, &str) == 0) free(str);

    pfsec_arm64_enumerate_xrefs(sec, ARM64_XREF_TYPE_ALL, ^(Arm64XrefType type, uint64_t source, uint64_t target, bool *stop) {
        sink += type + source + target;
    });
    PFXrefMetric *xm = pfmetric_xref_init(base, XREF_TYPE_MASK_ALL);
    if (xm) { pfmetric_run(sec, xm, ^(uint64_t va, bool *stop) { sink += va; }); pfmetric_free(xm); }
    uint8_t pat[4] = {0xc0, 0x03, 0x5f, 0xd6}; // ret
    PFPatternMetric *pm = pfmetric_pattern_init(pat, NULL, sizeof pat, 4);
    if (pm) { pfmetric_run(sec, pm, ^(uint64_t va, bool *stop) { sink += va; }); pfmetric_free(pm); }
    PFStringMetric *sm = pfmetric_string_init("ChOma");
    if (sm) { pfmetric_run(sec, sm, ^(uint64_t va, bool *stop) { sink += va; }); pfmetric_free(sm); }
    if (sink == 0x123456789abcdefULL) abort();
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8) return -1;
    MemoryStream *stream = buffered_stream_init_from_buffer((void *)data, size, 0);
    if (!stream) return 0;
    Fat *fat = fat_init_from_memory_stream(stream);
    if (!fat) { memory_stream_free(stream); return 0; } // the Fat owns the stream only on success
    fat_enumerate_slices(fat, ^(MachO *macho, bool *stop) {
        if (!macho) return;
        PFSection *text = pfsec_init_from_macho(macho, NULL, "__TEXT", "__text");
        if (text) { exercise(text); pfsec_free(text); }
        PFSection *seg = pfsec_init_from_macho(macho, NULL, "__TEXT", NULL);
        if (seg) { exercise(seg); pfsec_free(seg); }
    });
    fat_free(fat);
    return 0;
}
