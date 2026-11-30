/* libFuzzer harness: feeds random byte strings to parse_record(). */
#include <stddef.h>
#include <stdint.h>
#include "note_record.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    struct note_record rec;
    parse_record(data, size, &rec);
    return 0;
}
