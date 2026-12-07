"""ping-monitor input validation: every route into the database goes through these."""
import pytest

from uapp.plugins.ping_monitor import validate as v
from uapp.plugins.ping_monitor.validate import ValidationError


@pytest.mark.parametrize("raw,expected", [("  core   switch ", "core switch"), ("a\tb", "a b"), ("x" * 60, "x" * 60),
                                           ("Ünïcode-ñame", "Ünïcode-ñame")])
def test_clean_name_ok(raw, expected):
    assert v.clean_name(raw) == expected


@pytest.mark.parametrize("raw,why", [("", "required"), ("   ", "required"), (None, "required"), ("x" * 61, "too long"),
                                      ("a\x00b", "control character"), ("a\x07b", "control character")])
def test_clean_name_rejects(raw, why):
    with pytest.raises(ValidationError, match=why):
        v.clean_name(raw)


@pytest.mark.parametrize("raw,expected", [
    ("10.0.0.1", "10.0.0.1"), (" 10.0.0.1 ", "10.0.0.1"), ("2001:db8::1", "2001:db8::1"), ("2001:DB8:0::1", "2001:db8::1"),
    ("Router1.Corp.Example.com", "router1.corp.example.com"), ("router1.corp.example.com.", "router1.corp.example.com"),
    ("fileserver", "fileserver"), ("my_host-01", "my_host-01"), ("a" * 63 + ".com", "a" * 63 + ".com"),
])
def test_clean_host_ok(raw, expected):
    assert v.clean_host(raw) == expected


@pytest.mark.parametrize("raw", [
    "", "  ", None, "http://10.0.0.1", "10.0.0.1/24", "10.0.0.1:443", "host name", "-oProxyCommand=x", "a;b", "a|b", "$(id)",
    "`id`", "host\nname", "10.0.0.256", "999.1.1.1", "10.0.0", "1.2.3.4.5", "fe80::1%eth0", "a..b", ".leading", "-lead.com",
    "trail-.com", "a" * 64 + ".com", "x" * 254, "über.example.com", "[::1]",
])
def test_clean_host_rejects(raw):
    with pytest.raises(ValidationError):
        v.clean_host(raw)


def test_clean_check():
    assert v.clean_check("ping") == ("ping", None) and v.clean_check("PING", 443) == ("ping", None)
    assert v.clean_check("tcp", "443") == ("tcp", 443) and v.clean_check(None) == ("ping", None)
    for bad_port in (None, "", "abc", "0", "65536", "-1", "4.5"):
        with pytest.raises(ValidationError):
            v.clean_check("tcp", bad_port)
    with pytest.raises(ValidationError, match="must be one of"):
        v.clean_check("http", 80)


def test_clean_down_after_and_notes():
    assert v.clean_down_after("") is None and v.clean_down_after(None) is None and v.clean_down_after(" 5 ") == 5
    for bad in ("0", "21", "x", "1.5", "-2"):
        with pytest.raises(ValidationError):
            v.clean_down_after(bad)
    assert v.clean_notes("  hi\x00 there\nline2 ") == "hi there\nline2"
    with pytest.raises(ValidationError):
        v.clean_notes("x" * 501)


@pytest.mark.parametrize("text,expected", [
    ("ping", ("ping", None)), ("", ("ping", None)), ("icmp", ("ping", None)), ("tcp:443", ("tcp", 443)),
    ("TCP/22", ("tcp", 22)), ("tcp 3389", ("tcp", 3389)), (" tcp : 80".replace(" : ", ":"), ("tcp", 80)),
])
def test_parse_check_field(text, expected):
    assert v.parse_check_field(text) == expected


@pytest.mark.parametrize("text", ["http", "tcp", "tcp:", "tcp:abc", "tcp:0", "tcp:99999", "udp:53"])
def test_parse_check_field_rejects(text):
    with pytest.raises(ValidationError):
        v.parse_check_field(text)


def test_parse_bulk_formats_and_skips():
    rows, errs = v.parse_bulk("""
# a comment
core, 10.0.0.1
fileserver, 10.0.0.20, tcp:445, core
10.0.0.50
web\t10.0.0.9\ttcp:443

""".replace("web\t10.0.0.9", "web,10.0.0.9"))
    assert errs == []
    assert rows == [
        {"name": "core", "host": "10.0.0.1", "check_type": "ping", "port": None, "parent": ""},
        {"name": "fileserver", "host": "10.0.0.20", "check_type": "tcp", "port": 445, "parent": "core"},
        {"name": "10.0.0.50", "host": "10.0.0.50", "check_type": "ping", "port": None, "parent": ""},
        {"name": "web", "host": "10.0.0.9", "check_type": "tcp", "port": 443, "parent": ""},
    ]


def test_parse_bulk_tab_separated():
    rows, errs = v.parse_bulk("sw1\t10.0.0.2\tping\tcore")
    assert errs == [] and rows[0]["parent"] == "core" and rows[0]["host"] == "10.0.0.2"


def test_parse_bulk_reports_every_bad_line_with_its_number():
    rows, errs = v.parse_bulk("ok, 10.0.0.1\nbad, http://x\nalso bad, 10.0.0.2, tcp:abc\nok, 10.0.0.3\n"
                              "a, b, c, d, e\ndup2, 10.0.0.4\ndup2, 10.0.0.5")
    assert [e.split(":")[0] for e in errs] == ["line 2", "line 3", "line 4", "line 5", "line 7"]
    assert "not a valid IP address" in errs[0] and "not a check" in errs[1]
    assert "'ok' appears twice" in errs[2] and "Too many fields" in errs[3] and "'dup2' appears twice" in errs[4]


def test_parse_bulk_limits():
    rows, errs = v.parse_bulk("\n".join(f"h{i}, 10.0.{i // 250}.{i % 250 + 1}" for i in range(v.MAX_BULK_LINES + 1)))
    assert rows == [] and "Too many lines" in errs[0]
    assert v.parse_bulk("") == ([], []) and v.parse_bulk(None) == ([], [])
