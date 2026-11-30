# Memory-safety module (C)

Python is memory-safe, so buffer overflows are demonstrated in a small C
component in `memory-c/`, a parser for NoteVault's binary note-export
format plus a tiny admin-login CLI.

## Demo 1: overflow corrupts an adjacent variable (`make c-demo`)

```c
struct session { char username[16]; int is_admin; };
strcpy(s.username, argv[1]);          /* no bounds check */
```

| Build | Input `AAAAAAAAAAAAAAAAB` (17 bytes) | Result |
|---|---|---|
| `login_vuln`, no protections | overflows into `is_admin` (0x42 = 'B') | **access level: ADMIN** |
| Same code + hardening flags | `_FORTIFY_SOURCE=3` detects the overflow | `*** buffer overflow detected ***`, process aborted |
| `login_fixed` | length checked first, `memcpy` bounded | rejected: "username must be 1-15 characters" |

The hardened build shows that **compiler mitigations turn a takeover into a
crash** (a denial of service, but no compromise). Only fixing the code makes
it correct.

**Toolchain matters.** The hardened build uses GCC. With clang 18 the same
flags do *not* stop this overflow: clang's `_FORTIFY_SOURCE` only knows the
size of the whole struct (20 bytes), not of the `username[16]` member, so a
17-byte copy looks in-bounds and the program still prints `ADMIN`. We found
this while verifying the project from a fresh clone. It's one more reason
mitigations are a safety net, not a fix.

### Mitigations (`make -C memory-c hardening`)

| Mitigation | `login_vuln` | `login_fixed` | Stops |
|---|---|---|---|
| PIE (ASLR) | NO | yes | Hard-coded addresses in exploits |
| NX stack | NO | yes | Running shellcode on the stack |
| Stack canary | NO | yes | Overwriting the return address |
| FORTIFY_SOURCE | NO | yes | Overflows in `strcpy`/`memcpy` with known sizes |
| Full RELRO | NO | yes | Overwriting the GOT (used in return-to-libc chains) |

NX alone is not enough: **return-to-libc** reuses code already in libc
(for example `system("/bin/sh")`) instead of injecting new code. ASLR/PIE
randomize those addresses, canaries stop the return-address overwrite, and
RELRO protects the function-pointer table.

## Demo 2: fuzzing finds the parser bug (`make c-fuzz`)

`note_record_vuln.c` trusts the length bytes inside the file:

```c
size_t title_len = data[0];                 /* attacker-controlled, up to 255 */
memcpy(out->title, data + 1, title_len);    /* title[] holds only 32 bytes */
```

| Target | Tool | Result |
|---|---|---|
| Vulnerable parser | libFuzzer + AddressSanitizer | **Crash on the first input**: the single byte `0x0A` claims a 10-byte title that isn't there, so `heap-buffer-overflow READ of size 10` in `parse_record` (note_record_vuln.c:18) |
| Fixed parser | libFuzzer + ASan + UBSan | **~30 million inputs in 20 s, no crash** (CI runs 60 s) |
| Fixed parser | `test_record.c` unit tests | 12 cases: valid, boundary, every malformed shape |

**Fix pattern:** every length read from untrusted input is checked against
*both* the destination size *and* the bytes actually remaining, before use.
Malformed input is rejected (distinct error codes), never truncated.
