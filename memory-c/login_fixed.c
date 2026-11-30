/*
 * login_fixed.c -- FIXED: validate length first, copy with a bounded function.
 *
 *   ./login_fixed AAAAAAAAAAAAAAAAB     -> error: username too long (rejected)
 */
#include <stdio.h>
#include <string.h>

#define USERNAME_MAX 15     /* 15 chars + terminating NUL = 16 bytes */

struct session {
    char username[USERNAME_MAX + 1];
    int  is_admin;
};

int main(int argc, char **argv) {
    struct session s = {0};   /* zero-initialize: no stale stack data */

    if (argc != 2) {
        fprintf(stderr, "usage: %s <username>\n", argv[0]);
        return 2;
    }

    size_t len = strnlen(argv[1], USERNAME_MAX + 1);
    if (len == 0 || len > USERNAME_MAX) {          /* reject, don't truncate */
        fprintf(stderr, "error: username must be 1-%d characters\n", USERNAME_MAX);
        return 1;
    }
    memcpy(s.username, argv[1], len);              /* bounded copy */
    s.username[len] = '\0';

    printf("hello, %s\n", s.username);
    printf("is_admin = 0x%08x\n", (unsigned) s.is_admin);
    printf("access level: %s\n", s.is_admin ? "ADMIN" : "user");
    return 0;
}
