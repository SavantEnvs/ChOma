// Fuzzes the Fat/Mach-O parser: fat header, slices, load commands, segments, sections, symbols,
// dependencies, rpaths, function starts. Input = bytes of a Mach-O or fat file.
#include <stdint.h>
#include <stdlib.h>
#include <choma/BufferedStream.h>
#include <choma/Fat.h>
#include <choma/MachO.h>
#include <mach-o/nlist.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8) return -1;
    MemoryStream *stream = buffered_stream_init_from_buffer((void *)data, size, 0);
    if (!stream) return 0;
    Fat *fat = fat_init_from_memory_stream(stream);
    if (!fat) { memory_stream_free(stream); return 0; } // the Fat owns the stream only on success
    __block uint64_t sink = 0;
    fat_enumerate_slices(fat, ^(MachO *macho, bool *stop) {
        if (!macho) return;
        macho_enumerate_load_commands(macho, ^(struct load_command lc, uint64_t off, void *cmd, bool *s) { sink += lc.cmd + off; });
        macho_enumerate_segments(macho, ^(struct segment_command_64 *seg, bool *s) { sink += seg->vmaddr; });
        macho_enumerate_sections(macho, ^(struct section_64 *sect, struct segment_command_64 *seg, bool *s) {
            sink += sect->addr;
            struct section_64 out;
            macho_lookup_section_by_addr(macho, sect->addr, &out);
        });
        macho_enumerate_symbols(macho, ^(const char *name, uint8_t type, uint64_t vmaddr, bool *s) { sink += type + vmaddr + (name ? name[0] : 0); });
        macho_enumerate_dependencies(macho, ^(const char *path, uint32_t cmd, struct dylib *dylib, bool *s) { sink += cmd + (path ? path[0] : 0); });
        macho_enumerate_rpaths(macho, ^(const char *rpath, bool *s) { sink += rpath ? rpath[0] : 0; });
        macho_enumerate_function_starts(macho, ^(uint64_t addr, bool *s) { sink += addr; });
        sink += macho_is_encrypted(macho);
        struct segment_command_64 segOut;
        macho_lookup_segment_by_addr(macho, macho_get_base_address(macho), &segOut);
    });
    fat_free(fat);
    return sink == 0x123456789abcdefULL ? 1 : 0;
}
