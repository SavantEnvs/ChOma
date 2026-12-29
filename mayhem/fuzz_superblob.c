// Fuzzes the CS_SuperBlob decoder on raw bytes (no Mach-O wrapper): decode, walk every blob,
// CodeDirectory accessors, hash calculation, re-encode.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <choma/CSBlob.h>
#include <choma/CodeDirectory.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < sizeof(CS_SuperBlob)) return -1; // header is 12 bytes: magic, length, count
    CS_SuperBlob *sb = malloc(size); // exact size so ASan sees reads past the signature
    if (!sb) return 0;
    memcpy(sb, data, size);
    CS_DecodedSuperBlob *dsb = csd_superblob_decode(sb);
    if (dsb) {
        for (CS_DecodedBlob *b = dsb->firstBlob; b; b = b->next) {
            csd_blob_get_type(b);
            if (csd_blob_get_size(b) >= 8) {
                uint32_t off = 0;
                free(csd_code_directory_copy_identifier(b, &off));
                free(csd_code_directory_copy_team_id(b, &off));
                csd_code_directory_get_flags(b);
                csd_code_directory_get_hash_type(b);
                csd_code_directory_calculate_rank(b);
                uint8_t cdhash[64];
                csd_code_directory_calculate_hash(b, cdhash);
            }
        }
        uint8_t cdhash[64]; int type = 0;
        csd_superblob_calculate_best_cdhash(dsb, cdhash, &type);
        free(csd_superblob_encode(dsb));
        csd_superblob_free(dsb);
    }
    free(sb);
    return 0;
}
