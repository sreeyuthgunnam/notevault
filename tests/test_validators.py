"""Unit tests for secure/validators.py (allowlist validation and cleaning)."""

import pytest

from secure import validators as v
from secure.validators import ValidationError


class TestUsername:
    @pytest.mark.parametrize("name", ["abc", "alice_01", "A" * 20, "___"])
    def test_accepts_allowlisted(self, name):
        assert v.validate_username(name) == name

    @pytest.mark.parametrize(
        "name",
        [
            "",
            "ab",
            "A" * 21,
            "alice!",
            "al ice",
            "<script>",
            "admin' --",
            "élodie",
            "alice\n",
            "ali\x00ce",
            None,
        ],
    )
    def test_rejects_everything_else(self, name):
        with pytest.raises(ValidationError):
            v.validate_username(name)

    def test_strips_surrounding_whitespace(self):
        assert v.validate_username("  bob_1  ") == "bob_1"

    def test_fullwidth_digits_are_normalized_by_nfkc(self):
        # U+FF11 FULLWIDTH DIGIT ONE normalizes to "1"
        assert v.validate_username("bob１") == "bob1"


class TestEmail:
    @pytest.mark.parametrize("email", ["a@b.co", "First.Last+tag@uni.example.edu"])
    def test_accepts_and_lowercases(self, email):
        assert v.validate_email(email) == email.lower()

    @pytest.mark.parametrize(
        "email",
        [
            "",
            "plain",
            "@no-local.com",
            "no-domain@",
            "a@b",
            "a..b@c.com",
            "a@-bad.com",
            "a b@c.com",
            "a@b.c",
            "<x>@y.com",
            "x@y.com\nBcc: z@w.com",
            "a" * 65 + "@b.com",
        ],
    )
    def test_rejects_invalid(self, email):
        with pytest.raises(ValidationError):
            v.validate_email(email)

    def test_rejects_overlong(self):
        with pytest.raises(ValidationError):
            v.validate_email("a@" + "b" * 250 + ".com")


class TestPassword:
    def test_accepts_strong(self):
        assert v.validate_password("correct horse battery") == "correct horse battery"

    @pytest.mark.parametrize("pw", ["short", "x" * 129, "password123", "Password1"])
    def test_rejects_weak_or_bad_length(self, pw):
        with pytest.raises(ValidationError):
            v.validate_password(pw)

    def test_rejects_password_containing_username(self):
        with pytest.raises(ValidationError):
            v.validate_password("xx-alice-2026-xx", username="alice")

    def test_rejects_non_string(self):
        with pytest.raises(ValidationError):
            v.validate_password(12345678901)

    def test_password_is_not_normalized_or_stripped(self):
        assert v.validate_password("  spaced pass  ") == "  spaced pass  "


class TestCleanText:
    def test_removes_control_and_bidi_characters(self):
        # NUL, BEL, ZERO WIDTH SPACE, RIGHT-TO-LEFT OVERRIDE
        dirty = "he\x00l\x07lo\u200b \u202eworld"
        assert v.clean_text(dirty, max_len=50) == "hello world"

    def test_keeps_newlines_only_when_multiline(self):
        assert v.clean_text("a\r\nb", max_len=10, multiline=True) == "a\nb"
        assert v.clean_text("a\nb", max_len=10) == "ab"

    def test_length_is_checked_after_cleaning(self):
        assert v.clean_text("\u200b" * 5 + "ok", max_len=2) == "ok"

    def test_huge_input_rejected_before_normalizing(self):
        with pytest.raises(ValidationError, match="too long"):
            v.clean_text("x" * 1000, max_len=10)

    def test_required(self):
        with pytest.raises(ValidationError, match="required"):
            v.clean_text("   ", max_len=10)
        assert v.clean_text("   ", max_len=10, required=False) == ""

    def test_none_and_non_string(self):
        assert v.clean_text(None, max_len=5, required=False) == ""
        with pytest.raises(ValidationError):
            v.clean_text(42, max_len=5)

    def test_field_limits(self):
        assert v.validate_title("T" * v.TITLE_MAX)
        with pytest.raises(ValidationError):
            v.validate_title("T" * (v.TITLE_MAX + 1))
        with pytest.raises(ValidationError):
            v.validate_comment("c" * (v.COMMENT_MAX + 1))
        assert v.validate_body("line1\nline2") == "line1\nline2"
        assert v.validate_query("") == ""


class TestResetToken:
    def test_accepts_urlsafe_43(self):
        tok = "A" * 43
        assert v.validate_reset_token(tok) == tok

    @pytest.mark.parametrize("tok", ["", "123456", "A" * 42, "A" * 44, "A" * 42 + "!", None])
    def test_rejects_other_shapes(self, tok):
        with pytest.raises(ValidationError):
            v.validate_reset_token(tok)


class TestSafeRedirect:
    @pytest.mark.parametrize("target", ["/notes", "/notes/3?x=1", "/"])
    def test_allows_local_paths(self, target):
        assert v.safe_redirect_target(target) == target

    @pytest.mark.parametrize(
        "target",
        [
            "https://evil.example",
            "//evil.example",
            "/\\evil.example",
            "javascript:alert(1)",
            "http:/evil.example",
            "evil.example",
            "",
            None,
            "/\u202eevil",
            "\t//evil.example",
        ],
    )
    def test_blocks_offsite_and_tricky_targets(self, target):
        assert v.safe_redirect_target(target, default="/home") == "/home"


class TestStrictIdentifiers:
    @pytest.mark.parametrize("bad", ["ali\x00ce", "ali\u200bce", "alice\u202e", "alice\n"])
    def test_hidden_characters_in_identifiers_are_rejected_not_stripped(self, bad):
        with pytest.raises(ValidationError, match="invalid characters"):
            v.validate_username(bad)

    def test_hidden_characters_in_email_rejected(self):
        with pytest.raises(ValidationError):
            v.validate_email("a\u200b@b.com")

    def test_free_text_is_cleaned_instead(self):
        assert v.validate_title("ali\u200bce") == "alice"
