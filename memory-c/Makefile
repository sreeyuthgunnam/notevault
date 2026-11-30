# NoteVault memory-safety demo (course module 4: memory vulnerabilities).
#
#   make demo         run the overflow exploit against all three builds
#   make test         unit-test the fixed parser
#   make fuzz-vuln    fuzz the vulnerable parser (finds a crash fast)
#   make fuzz-fixed   fuzz the fixed parser (expects no crash)
#   make hardening    show which mitigations each binary has

CC         = clang
# The hardened builds use GCC on purpose: GCC's _FORTIFY_SOURCE knows the size of
# a struct *member* (username[16]), while clang 18 only knows the whole struct
# (20 bytes), so clang lets the 17-byte overflow through. Mitigations depend on
# the toolchain -- another reason they are a safety net, not a fix.
HCC       ?= gcc
WARN       = -Wall -Wextra -Wformat=2 -Wconversion -Wno-sign-conversion
# No protections at all: what an old/careless build looks like.
UNSAFE     = -O0 -fno-stack-protector -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0 -no-pie -z execstack
# Modern hardening flags.
HARDENED   = -O2 -fstack-protector-strong -D_FORTIFY_SOURCE=3 -fPIE -pie \
             -Wl,-z,relro,-z,now -Wl,-z,noexecstack -fstack-clash-protection
SANITIZE   = -g -O1 -fno-omit-frame-pointer -fsanitize=address,undefined
FUZZTIME  ?= 30

BUILD = build
.PHONY: all demo test fuzz-vuln fuzz-fixed hardening clean

all: $(BUILD)/login_vuln $(BUILD)/login_vuln_hardened $(BUILD)/login_fixed \
     $(BUILD)/test_record $(BUILD)/fuzz_vuln $(BUILD)/fuzz_fixed

$(BUILD):
	mkdir -p $(BUILD)

$(BUILD)/login_vuln: login_vuln.c | $(BUILD)
	$(CC) $(UNSAFE) -w -o $@ $<

$(BUILD)/login_vuln_hardened: login_vuln.c | $(BUILD)
	$(HCC) $(HARDENED) -w -o $@ $<

$(BUILD)/login_fixed: login_fixed.c | $(BUILD)
	$(HCC) $(HARDENED) $(WARN) -Werror -o $@ $<

$(BUILD)/test_record: test_record.c note_record_fixed.c note_record.h | $(BUILD)
	$(CC) $(SANITIZE) $(WARN) -Werror -o $@ test_record.c note_record_fixed.c

$(BUILD)/fuzz_vuln: fuzz_record.c note_record_vuln.c note_record.h | $(BUILD)
	$(CC) $(SANITIZE) -fsanitize=fuzzer -w -o $@ fuzz_record.c note_record_vuln.c

$(BUILD)/fuzz_fixed: fuzz_record.c note_record_fixed.c note_record.h | $(BUILD)
	$(CC) $(SANITIZE) -fsanitize=fuzzer $(WARN) -Werror -o $@ fuzz_record.c note_record_fixed.c

demo: $(BUILD)/login_vuln $(BUILD)/login_vuln_hardened $(BUILD)/login_fixed
	@echo "== 1. vulnerable build, no protections, normal input"
	@./$(BUILD)/login_vuln alice
	@echo; echo "== 2. vulnerable build, no protections, 17-byte username"
	@./$(BUILD)/login_vuln AAAAAAAAAAAAAAAAB || true
	@echo; echo "== 3. same bug, hardened compiler flags (FORTIFY_SOURCE)"
	@./$(BUILD)/login_vuln_hardened AAAAAAAAAAAAAAAAB || echo "(process aborted: exit $$?)"
	@echo; echo "== 4. fixed code"
	@./$(BUILD)/login_fixed AAAAAAAAAAAAAAAAB || echo "(rejected: exit $$?)"

test: $(BUILD)/test_record
	./$(BUILD)/test_record

fuzz-vuln: $(BUILD)/fuzz_vuln
	@mkdir -p $(BUILD)/corpus-vuln
	@echo "Fuzzing the VULNERABLE parser; a crash report is the expected result."
	-./$(BUILD)/fuzz_vuln -max_total_time=$(FUZZTIME) -artifact_prefix=$(BUILD)/ $(BUILD)/corpus-vuln

fuzz-fixed: $(BUILD)/fuzz_fixed
	@mkdir -p $(BUILD)/corpus-fixed
	./$(BUILD)/fuzz_fixed -max_total_time=$(FUZZTIME) -artifact_prefix=$(BUILD)/ $(BUILD)/corpus-fixed

hardening: $(BUILD)/login_vuln $(BUILD)/login_fixed
	@./check_hardening.sh $(BUILD)/login_vuln; echo
	@./check_hardening.sh $(BUILD)/login_fixed

clean:
	rm -rf $(BUILD) crash-* leak-* timeout-*
