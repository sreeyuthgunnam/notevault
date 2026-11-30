/*
 * note_record.h -- parser for NoteVault's binary note-export format.
 *
 * Record layout (all lengths in bytes):
 *   [1]  title_len
 *   [title_len] title (not NUL-terminated)
 *   [2]  body_len (big-endian)
 *   [body_len] body
 */
#ifndef NOTE_RECORD_H
#define NOTE_RECORD_H

#include <stddef.h>
#include <stdint.h>

#define TITLE_MAX 31
#define BODY_MAX  255

struct note_record {
    char title[TITLE_MAX + 1];
    char body[BODY_MAX + 1];
};

/* Returns 0 on success, negative on malformed input. */
int parse_record(const uint8_t *data, size_t len, struct note_record *out);

#endif
