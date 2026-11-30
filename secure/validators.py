"""Input validation and cleaning for NoteVault (secure version).

Strategy (course module 2, "Input Validation"):
  1. Canonicalize first  -> Unicode NFKC normalization, strip whitespace.
  2. Clean               -> drop control / zero-width / bidi-override characters.
  3. Validate by allowlist -> full-match regexes and explicit length bounds.
  4. Reject, don't repair -> invalid input raises ValidationError; the caller
     shows a generic message. Identifiers (usernames, emails) are validated in
     *strict* mode: hidden characters cause rejection instead of being removed,
     so "ali\x00ce" can never silently become "alice". Free text (notes,
     comments) has invisible characters removed, then is length-checked.

Output encoding (escaping) is a *separate* defense handled by Jinja2
autoescaping; validation alone is never relied on to stop XSS.
"""

import re
import unicodedata
from urllib.parse import urlsplit


class ValidationError(ValueError):
    """Raised when user input fails validation. Message is safe to display."""


# --------------------------------------------------------------- patterns --
# All patterns are anchored by using re.fullmatch, so partial matches can't slip through.
USERNAME_RE = re.compile(r"[A-Za-z0-9_]{3,20}")
# Pragmatic email allowlist: local@domain.tld with conservative character sets.
EMAIL_RE = re.compile(
    r"[A-Za-z0-9](?:[A-Za-z0-9._%+-]{0,62}[A-Za-z0-9])?"
    r"@(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}"
)
RESET_TOKEN_RE = re.compile(r"[A-Za-z0-9_-]{43}")  # secrets.token_urlsafe(32)

# Bounds (characters, after normalization)
TITLE_MAX = 120
BODY_MAX = 10_000
COMMENT_MAX = 1_000
QUERY_MAX = 100
EMAIL_MAX = 254
PASSWORD_MIN = 10
PASSWORD_MAX = 128

# Small deny-list of the most common passwords (a real system would use a
# breached-password list such as the "Have I Been Pwned" k-anonymity API).
COMMON_PASSWORDS = frozenset(
    {
        "password",
        "password1",
        "password123",
        "123456789",
        "1234567890",
        "qwertyuiop",
        "iloveyou12",
        "sunshine12",
        "letmein123",
        "welcome123",
        "admin12345",
        "football12",
        "baseball12",
        "monkey1234",
        "dragon1234",
    }
)

# Characters removed during cleaning: Unicode "Cc" (control) and "Cf" (format:
# zero-width joiners, bidi overrides like U+202E) categories.
_STRIP_CATEGORIES = {"Cc", "Cf"}


# ---------------------------------------------------------------- cleaning --
def clean_text(value, *, max_len, multiline=False, field="Input", required=True, strict=False):
    """Canonicalize and clean free text, then enforce length bounds.

    With strict=True, any control/format character is an error instead of
    being stripped. Returns the cleaned string or raises ValidationError.
    """
    if value is None:
        value = ""
    if not isinstance(value, str):
        raise ValidationError(f"{field} must be text.")
    # Cheap pre-check so a huge payload can't make normalization expensive.
    if len(value) > max_len * 4:
        raise ValidationError(f"{field} is too long (max {max_len} characters).")

    value = unicodedata.normalize("NFKC", value)
    if multiline:
        value = value.replace("\r\n", "\n").replace("\r", "\n")
    allowed = {"\n", "\t"} if multiline else set()
    if strict and any(
        ch not in allowed and unicodedata.category(ch) in _STRIP_CATEGORIES for ch in value
    ):
        raise ValidationError(f"{field} contains invalid characters.")
    value = "".join(
        ch for ch in value if ch in allowed or unicodedata.category(ch) not in _STRIP_CATEGORIES
    )
    value = value.strip()

    if required and not value:
        raise ValidationError(f"{field} is required.")
    if len(value) > max_len:
        raise ValidationError(f"{field} is too long (max {max_len} characters).")
    return value


# -------------------------------------------------------------- validators --
def validate_username(value):
    value = clean_text(value, max_len=20, field="Username", strict=True)
    if not USERNAME_RE.fullmatch(value):
        raise ValidationError("Username must be 3-20 characters: letters, digits, or underscore.")
    return value


def validate_email(value):
    value = clean_text(value, max_len=EMAIL_MAX, field="Email", strict=True).lower()
    if ".." in value or not EMAIL_RE.fullmatch(value):
        raise ValidationError("Please enter a valid email address.")
    return value


def validate_password(value, *, username=None):
    # Passwords are NOT normalized or stripped: what the user typed is what we hash.
    if not isinstance(value, str):
        raise ValidationError("Password must be text.")
    if not PASSWORD_MIN <= len(value) <= PASSWORD_MAX:
        raise ValidationError(f"Password must be {PASSWORD_MIN}-{PASSWORD_MAX} characters long.")
    if value.lower() in COMMON_PASSWORDS:
        raise ValidationError("That password is too common. Please choose another.")
    if username and username.lower() in value.lower():
        raise ValidationError("Password must not contain your username.")
    return value


def validate_title(value):
    return clean_text(value, max_len=TITLE_MAX, field="Title")


def validate_body(value):
    return clean_text(value, max_len=BODY_MAX, multiline=True, field="Note body")


def validate_comment(value):
    return clean_text(value, max_len=COMMENT_MAX, multiline=True, field="Comment")


def validate_query(value):
    return clean_text(value, max_len=QUERY_MAX, field="Search", required=False)


def validate_reset_token(value):
    if not isinstance(value, str) or not RESET_TOKEN_RE.fullmatch(value.strip()):
        raise ValidationError("Invalid or expired reset code.")
    return value.strip()


def safe_redirect_target(target, default="/notes"):
    """Allow only same-site, path-only redirect targets (prevents open redirect).

    Accepts "/notes/3"; rejects "https://evil.example", "//evil.example",
    "/\\evil.example", "javascript:...", and anything with a scheme or host.
    """
    if not target or not isinstance(target, str):
        return default
    if any(unicodedata.category(ch) in _STRIP_CATEGORIES for ch in target):
        return default
    if not target.startswith("/") or target.startswith("//") or "\\" in target:
        return default
    parts = urlsplit(target)
    if parts.scheme or parts.netloc:
        return default
    return target
