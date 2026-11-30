/*
 * note_record_vuln.c -- VULNERABLE parser.
 *
 * It trusts the length fields inside the file:
 *   - title_len can be up to 255 but title[] holds 32 -> stack/struct overflow
 *   - body_len  can be up to 65535 but body[] holds 256 -> overflow
 *   - it never checks that `len` actually contains that many bytes -> over-read
 * libFuzzer + AddressSanitizer find this in well under a second.
 */
#include <string.h>
#include "note_record.h"

int parse_record(const uint8_t *data, size_t len, struct note_record *out) {
    if (len < 1)
        return -1;

    size_t title_len = data[0];
    memcpy(out->title, data + 1, title_len);                 /* BUG */
    out->title[title_len] = '\0';                            /* BUG */

    const uint8_t *p = data + 1 + title_len;
    size_t body_len = ((size_t)p[0] << 8) | p[1];             /* BUG: over-read */
    memcpy(out->body, p + 2, body_len);                      /* BUG */
    out->body[body_len] = '\0';
    return 0;
}
