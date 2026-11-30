/* Unit tests for the FIXED parser. Build: make test */
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "note_record.h"

static int failures = 0;
#define CHECK(cond) do { if (!(cond)) { \
    fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); failures++; } } while (0)

int main(void) {
    struct note_record r;

    /* valid record: title "Hi", body "Hello" */
    const uint8_t ok[] = {2, 'H', 'i', 0, 5, 'H', 'e', 'l', 'l', 'o'};
    CHECK(parse_record(ok, sizeof ok, &r) == 0);
    CHECK(strcmp(r.title, "Hi") == 0);
    CHECK(strcmp(r.body, "Hello") == 0);

    /* empty title and body are allowed */
    const uint8_t empty[] = {0, 0, 0};
    CHECK(parse_record(empty, sizeof empty, &r) == 0);

    /* boundary: title exactly TITLE_MAX */
    uint8_t maxt[1 + TITLE_MAX + 2];
    memset(maxt, 'T', sizeof maxt);
    maxt[0] = TITLE_MAX; maxt[1 + TITLE_MAX] = 0; maxt[2 + TITLE_MAX] = 0;
    CHECK(parse_record(maxt, sizeof maxt, &r) == 0);
    CHECK(strlen(r.title) == TITLE_MAX);

    /* malformed inputs must be rejected, never crash */
    CHECK(parse_record(NULL, 0, &r) < 0);
    CHECK(parse_record(ok, 0, &r) < 0);                        /* no data */
    const uint8_t big_title[] = {200, 'A', 'A'};
    CHECK(parse_record(big_title, sizeof big_title, &r) == -3);  /* overflow attempt */
    const uint8_t trunc_title[] = {5, 'A'};
    CHECK(parse_record(trunc_title, sizeof trunc_title, &r) == -4);
    const uint8_t no_body_len[] = {1, 'A', 0};
    CHECK(parse_record(no_body_len, sizeof no_body_len, &r) == -5);
    const uint8_t big_body[] = {0, 0xFF, 0xFF, 'x'};
    CHECK(parse_record(big_body, sizeof big_body, &r) == -6);    /* overflow attempt */
    const uint8_t trunc_body[] = {0, 0, 9, 'x'};
    CHECK(parse_record(trunc_body, sizeof trunc_body, &r) == -7);
    const uint8_t trailing[] = {0, 0, 0, 'x'};
    CHECK(parse_record(trailing, sizeof trailing, &r) == -8);

    if (failures == 0)
        printf("all parser tests passed\n");
    return failures ? 1 : 0;
}
