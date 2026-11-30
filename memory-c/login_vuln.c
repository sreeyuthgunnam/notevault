/*
 * login_vuln.c -- VULNERABLE: stack buffer overflow corrupts an adjacent field.
 *
 * A NoteVault "admin CLI" keeps the username and the privilege flag next to
 * each other in one struct. strcpy() copies the whole argument with no bounds
 * check, so a 17+ byte username spills into is_admin.
 *
 *   ./login_vuln alice                  -> access level: user
 *   ./login_vuln AAAAAAAAAAAAAAAAB       -> access level: ADMIN   (exploited)
 */
#include <stdio.h>
#include <string.h>

struct session {
    char username[16];
    int  is_admin;          /* sits right after the buffer in memory */
};

int main(int argc, char **argv) {
    struct session s;
    s.is_admin = 0;

    if (argc != 2) {
        fprintf(stderr, "usage: %s <username>\n", argv[0]);
        return 2;
    }

    strcpy(s.username, argv[1]);          /* BUG: no length check (CWE-120) */

    printf("hello, %.16s\n", s.username);
    printf("is_admin = 0x%08x\n", (unsigned) s.is_admin);
    printf("access level: %s\n", s.is_admin ? "ADMIN" : "user");
    return 0;
}
