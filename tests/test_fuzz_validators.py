"""Property-based fuzzing of the validators with Hypothesis.

Instead of hand-picking inputs, Hypothesis generates thousands of random
strings (including control characters, emoji, RTL marks, huge inputs...) and
checks that security *properties* always hold.
"""

import unicodedata
from urllib.parse import urlsplit

from hypothesis import given, settings
from hypothesis import strategies as st

from secure import validators as v
from secure.validators import ValidationError

any_text = st.text(max_size=400)
FUZZ = settings(max_examples=1500, deadline=None)


@FUZZ
@given(any_text)
def test_username_output_always_matches_allowlist(s):
    try:
        out = v.validate_username(s)
    except ValidationError:
        return
    assert v.USERNAME_RE.fullmatch(out)
    assert 3 <= len(out) <= 20


@FUZZ
@given(any_text)
def test_email_output_always_matches_allowlist(s):
    try:
        out = v.validate_email(s)
    except ValidationError:
        return
    assert v.EMAIL_RE.fullmatch(out)
    assert out == out.lower() and len(out) <= v.EMAIL_MAX
    assert "\n" not in out and " " not in out  # no header injection


@FUZZ
@given(any_text, st.integers(min_value=1, max_value=200), st.booleans())
def test_clean_text_never_returns_control_chars_or_overlong(s, max_len, multiline):
    try:
        out = v.clean_text(s, max_len=max_len, multiline=multiline)
    except ValidationError:
        return
    assert 0 < len(out) <= max_len
    for ch in out:
        if ch in "\n\t" and multiline:
            continue
        assert unicodedata.category(ch) not in {"Cc", "Cf"}


@FUZZ
@given(any_text)
def test_clean_text_is_idempotent(s):
    try:
        once = v.clean_text(s, max_len=500, multiline=True, required=False)
    except ValidationError:
        return
    assert v.clean_text(once, max_len=500, multiline=True, required=False) == once


@FUZZ
@given(st.one_of(any_text, st.from_regex(r"(https?:)?//[a-z.]+/\w*", fullmatch=True)))
def test_safe_redirect_never_leaves_the_site(s):
    out = v.safe_redirect_target(s, default="/notes")
    parts = urlsplit(out)
    assert out.startswith("/") and not out.startswith("//")
    assert not parts.scheme and not parts.netloc and "\\" not in out


@FUZZ
@given(st.one_of(any_text, st.none(), st.integers(), st.binary()))
def test_validators_only_ever_raise_validation_error(x):
    """No input may crash a validator with an unexpected exception type."""
    for fn in (
        v.validate_username,
        v.validate_email,
        v.validate_password,
        v.validate_title,
        v.validate_body,
        v.validate_comment,
        v.validate_query,
        v.validate_reset_token,
    ):
        try:
            fn(x)
        except ValidationError:
            pass
