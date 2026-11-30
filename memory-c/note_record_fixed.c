/*
 * note_record_fixed.c -- FIXED parser.
 *
 * Every length read from the file is checked twice before it is used:
 *   1. against the destination buffer size (no overflow), and
 *   2. against the bytes actually remaining in the input (no over-read).
 * Malformed input is rejected; nothing is silently truncated.
 */
#include <string.h>
#include "note_record.h"

int parse_record(const uint8_t *data, size_t len, struct note_record *out) {
    if (data == NULL || out == NULL)
        return -1;
    memset(out, 0, sizeof *out);

    size_t pos = 0;
    if (len - pos < 1)
        return -2;                                   /* missing title_len */
    size_t title_len = data[pos++];
    if (title_len > TITLE_MAX)
        return -3;                                   /* too big for title[] */
    if (len - pos < title_len)
        return -4;                                   /* truncated title */
    memcpy(out->title, data + pos, title_len);
    out->title[title_len] = '\0';
    pos += title_len;

    if (len - pos < 2)
        return -5;                                   /* missing body_len */
    size_t body_len = ((size_t)data[pos] << 8) | data[pos + 1];
    pos += 2;
    if (body_len > BODY_MAX)
        return -6;                                   /* too big for body[] */
    if (len - pos < body_len)
        return -7;                                   /* truncated body */
    memcpy(out->body, data + pos, body_len);
    out->body[body_len] = '\0';
    pos += body_len;

    if (pos != len)
        return -8;                                   /* trailing garbage */
    return 0;
}
