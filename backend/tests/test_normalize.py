import pytest

from app.models import IndicatorType as T
from app.normalize import InvalidIndicator, normalize_indicator

VALID = [
    ("185.220.101.4", T.ip, "185.220.101.4"),
    ("  185.220.101.4  ", T.ip, "185.220.101.4"),
    ("185[.]220[.]101[.]4", T.ip, "185.220.101.4"),
    ("2001:0DB8:0:0:0:0:0:1", T.ip, "2001:db8::1"),
    ("Evil-Example.COM.", T.domain, "evil-example.com"),
    ("evil[.]com", T.domain, "evil.com"),
    ("hxxps://Evil.com/Path?a=B#frag", T.url, "https://evil.com/Path?a=B"),
    ("http://evil.com:80/", T.url, "http://evil.com/"),
    ("http://evil.com", T.url, "http://evil.com/"),
    ("http://Evil.com:8080/a", T.url, "http://evil.com:8080/a"),
    ("D41D8CD98F00B204E9800998ECF8427E", T.hash_md5, "d41d8cd98f00b204e9800998ecf8427e"),
    ("da39a3ee5e6b4b0d3255bfef95601890afd80709", T.hash_sha1, "da39a3ee5e6b4b0d3255bfef95601890afd80709"),
    ("E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855", T.hash_sha256,
     "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
    ("cve-2021-44228", T.cve, "CVE-2021-44228"),
    ("Analyst@Evil.COM", T.email, "analyst@evil.com"),
    ("user[@]evil[.]com", T.email, "user@evil.com"),
]

INVALID = ["", "   ", "not an indicator", "999.1.1.1", "abc", "http://", "-bad-.com", "g" * 32]


@pytest.mark.parametrize("raw,expected_type,expected_value", VALID)
def test_normalises_and_detects_type(raw, expected_type, expected_value):
    result = normalize_indicator(raw)
    assert result.type == expected_type
    assert result.value == expected_value


@pytest.mark.parametrize("raw", INVALID)
def test_rejects_invalid_input(raw):
    with pytest.raises(InvalidIndicator):
        normalize_indicator(raw)


@pytest.mark.parametrize("raw,expected_type,expected_value", VALID)
def test_normalisation_is_idempotent(raw, expected_type, expected_value):
    once = normalize_indicator(raw)
    assert normalize_indicator(once.value) == once


def test_declared_type_must_match_detected_type():
    assert normalize_indicator("evil.com", T.domain).value == "evil.com"
    with pytest.raises(InvalidIndicator):
        normalize_indicator("evil.com", T.ip)