// Fuzzes the code-signature path through the Mach-O: reads the LC_CODE_SIGNATURE blob of each slice,
// decodes the superblob, and walks the CodeDirectory (ids, hashes, slot verification), then re-encodes.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <choma/BufferedStream.h>
#include <choma/Fat.h>
#include <choma/MachO.h>
#include <choma/CSBlob.h>
#include <choma/CodeDirectory.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8) return -1;
    MemoryStream *stream = buffered_stream_init_from_buffer((void *)data, size, 0);
    if (!stream) return 0;
    Fat *fat = fat_init_from_memory_stream(stream);
    if (!fat) { memory_stream_free(stream); return 0; }
    fat_enumerate_slices(fat, ^(MachO *macho, bool *stop) {
        if (!macho) return;
        CS_SuperBlob *sb = macho_read_code_signature(macho);
        if (!sb) return;
        CS_DecodedSuperBlob *dsb = csd_superblob_decode(sb);
        if (dsb) {
            CS_DecodedBlob *cd = csd_superblob_find_best_code_directory(dsb);
            if (cd) {
                uint32_t off = 0;
                free(csd_code_directory_copy_identifier(cd, &off));
                free(csd_code_directory_copy_team_id(cd, &off));
                csd_code_directory_get_flags(cd);
                csd_code_directory_get_hash_type(cd);
                csd_code_directory_print_content(cd, macho, true, true);
            }
            uint8_t cdhash[64]; int type = 0;
            csd_superblob_calculate_best_cdhash(dsb, cdhash, &type);
            csd_superblob_print_content(dsb, macho, true, true);
            CS_SuperBlob *enc = csd_superblob_encode(dsb);
            free(enc);
            csd_superblob_free(dsb);
        }
        free(sb);
    });
    fat_free(fat);
    return 0;
}
