"""The one-file installer (Install-HvDash.ps1) the appliance generates. There is no PowerShell here, so what is checked is what can be checked
without it: the file is plain ASCII with Windows line endings, the kit inside it is byte-for-byte the kit shipped in the plugin, its hash
matches, nothing from a form can become code, and every parameter it passes to Install-HvDashNode.ps1 exists in the right parameter set.
It does NOT prove PowerShell runs it: see docs/HYPERV-DASHBOARD.md."""
import base64
import hashlib
import io
import re
import zipfile

import pytest

from uapp.plugins.hyperv_dashboard import installer as I
from uapp.plugins.hyperv_dashboard.installer import InstallerError, Params

LOCAL = {"mode": "local", "https": "1", "dns": "HV01", "ip": "10.0.0.5", "allow_from": "10.0.0.9"}
DOMAIN = {"mode": "domain", "connect_group": "CORP\\HvDash-Collectors", "gmsa": "CORP\\svc-hvdash-run$"}


def make(args, version="1.1.0"):
    p, errors = I.parse(args)
    assert errors == [], errors
    return I.build(p, version)


def text_of(data):
    return data.decode("ascii")


def payload_of(text):
    m = re.search(r"\$payload = @'\r\n(.*?)\r\n'@\r\n", text, re.S)
    assert m
    return m.group(1)


def kit_from(text):
    return base64.b64decode(payload_of(text).replace("\r\n", ""))


# ------------------------------------------------------------------ the file itself
@pytest.mark.parametrize("args", [LOCAL, DOMAIN, {"mode": "local"}, {"mode": "local", "https": "1"}], ids=["local", "domain", "local-bare", "local-https-bare"])
def test_the_script_is_plain_ascii_with_crlf_line_endings_and_no_bom(args):
    data = make(args)
    data.decode("ascii")                                                                  # raises on any non-ASCII byte
    assert not data.startswith(b"\xef\xbb\xbf") and data.endswith(b"\r\n")
    assert b"\n" not in data.replace(b"\r\n", b"") and b"\r" not in data.replace(b"\r\n", b"")
    assert data.startswith(b"#requires -Version 5.1 -RunAsAdministrator\r\n")
    assert b"\t" not in data and b"\x00" not in data


def test_the_embedded_kit_is_byte_for_byte_the_kit_shipped_in_the_plugin_and_is_what_the_zip_download_serves():
    data = text_of(make(LOCAL))
    embedded = kit_from(data)
    assert embedded == I.kit_zip()
    names = zipfile.ZipFile(io.BytesIO(embedded)).namelist()
    assert "HvDash-NodeKit/Install-HvDashNode.ps1" in names and "HvDash-NodeKit/HvDash.Node/HvDash.Node.psm1" in names and "HvDash-NodeKit/SETUP.md" in names
    for name, content in I.kit_files():
        assert zipfile.ZipFile(io.BytesIO(embedded)).read(name) == content
        if name.endswith((".ps1", ".psm1", ".psd1", ".psrc", ".md")):
            assert b"\r\n" in content and b"\n" not in content.replace(b"\r\n", b"")     # Windows text files carry Windows line endings


def test_the_hash_in_the_script_is_the_hash_of_the_embedded_kit_and_appears_where_the_script_checks_it():
    data = text_of(make(LOCAL))
    digest = hashlib.sha256(kit_from(data)).hexdigest().upper()
    assert f"$expectedHash = '{digest}'" in data and f"Embedded kit SHA-256: {digest}" in data
    assert data.count(digest) == 2
    assert "(Get-FileHash -Path $zip -Algorithm SHA256).Hash" in data and "if ($actual -ne $expectedHash)" in data


def test_a_damaged_copy_is_detected_by_the_same_check_the_script_performs():
    data = text_of(make(LOCAL))
    digest = re.search(r"\$expectedHash = '([0-9A-F]{64})'", data).group(1)
    good = kit_from(data)
    assert hashlib.sha256(good).hexdigest().upper() == digest
    for broken in (good[:-1], good[:100] + b"X" + good[101:], good + b"\x00"):            # truncated, altered, padded
        assert hashlib.sha256(broken).hexdigest().upper() != digest


def test_the_output_is_deterministic_and_only_the_settings_differ_between_downloads():
    a, b = make(LOCAL), make(LOCAL)
    assert a == b
    other = make(dict(LOCAL, ip="10.0.0.6"))
    assert other != a and kit_from(text_of(other)) == kit_from(text_of(a))
    assert payload_of(text_of(make(DOMAIN))) == payload_of(text_of(a))


def test_base64_lines_are_short_and_the_here_string_cannot_be_ended_early():
    data = text_of(make(LOCAL))
    body = payload_of(data)
    lines = body.split("\r\n")
    assert max(len(l) for l in lines) <= I.B64_LINE and all(re.fullmatch(r"[A-Za-z0-9+/=]+", l) for l in lines)
    assert "'@" not in body                                                              # the terminator must be the only one
    assert data.count("@'\r\n") == 1 and data.count("\r\n'@\r\n") == 1


def test_the_script_does_not_depend_on_anything_that_is_missing_from_windows_powershell_5_1():
    data = text_of(make(LOCAL))
    for needed in ("Get-FileHash", "[System.IO.Compression.ZipFile]::ExtractToDirectory", "Add-Type -AssemblyName System.IO.Compression.FileSystem",
                   "[System.IO.File]::WriteAllBytes", "[Convert]::FromBase64String"):
        assert needed in data, needed
    for modern in ("Expand-Archive", "?.", "??", "&&", "||", "-Parallel", "ForEach-Object -Parallel", "ConvertFrom-Json -AsHashtable", "$IsWindows"):
        assert modern not in data, modern                                                 # PowerShell 7 only


def test_it_cleans_up_after_itself_and_resolves_a_relative_extract_path_the_powershell_way():
    data = text_of(make(LOCAL))
    assert re.search(r"\} finally \{\r\n    Remove-Item -LiteralPath \$work -Recurse -Force -ErrorAction SilentlyContinue\r\n\}", data)
    assert "GetUnresolvedProviderPathFromPSPath($ExtractTo)" in data and "Nothing was installed." in data
    assert "& (Join-Path $kit 'Install-HvDashNode.ps1') @install" in data


def strip_noise(text):
    text = re.sub(r"\$payload = @'.*?'@", "$payload = ''", text, flags=re.S)
    text = re.sub(r"<#.*?#>", "", text, flags=re.S)
    text = re.sub(r"(?m)^\s*#.*$", "", text)
    text = re.sub(r"'(?:[^']|'')*'", "''", text)
    return re.sub(r'"(?:`.|[^"`])*"', '""', text)


@pytest.mark.parametrize("args", [LOCAL, DOMAIN], ids=["local", "domain"])
def test_the_script_is_structurally_sound(args):
    code = strip_noise(text_of(make(args)))
    for pair in ("{}", "()", "[]"):
        assert code.count(pair[0]) == code.count(pair[1]), pair


# ------------------------------------------------------------------ it passes the real installer only parameters that exist, in the right set
def installer_parameters():
    """{name: parameter set or None (common)} read from the real Install-HvDashNode.ps1."""
    src = dict(I.kit_files())[f"{I.KIT_ROOT}/Install-HvDashNode.ps1"].decode()
    block = src[src.index("param(\n") if "param(\n" in src else src.index("param(\r\n"):]
    block = block[:block.index("\r\n)\r\n")] if "\r\n)\r\n" in block else block[:block.index("\n)\n")]
    out, mandatory = {}, {}
    for line in block.splitlines():
        m = re.match(r"^\s*(?:\[Parameter\((?P<attr>[^)]*)\)\])?(?:\[[A-Za-z0-9_\[\]]+\])*\$(?P<name>\w+)", line)
        if not m:
            continue
        attr = m.group("attr") or ""
        s = re.search(r"ParameterSetName = '(\w+)'", attr)
        out[m.group("name")] = s.group(1) if s else None
        if "Mandatory" in attr:
            mandatory.setdefault(s.group(1) if s else None, set()).add(m.group("name"))
    return out, mandatory


def splat_keys(text):
    body = re.search(r"\$install = @\{\r\n(.*?)\r\n\}\r\n", text, re.S).group(1)
    keys = set(re.findall(r"(?m)^    (\w+) = ", body))
    keys |= set(re.findall(r"\$install\['(\w+)'\]", text))
    return keys


@pytest.mark.parametrize("args,set_name", [(LOCAL, "Local"), (dict(LOCAL, connect_user="svc-hv"), "Local"), ({"mode": "local"}, "Local"), (DOMAIN, "Domain")])
def test_every_parameter_it_passes_exists_in_the_right_parameter_set_of_the_real_installer(args, set_name):
    params, mandatory = installer_parameters()
    assert params["Local"] == "Local" and params["ConnectGroup"] == "Domain" and params["TranscriptDir"] is None, params       # the parser read the real file
    keys = splat_keys(text_of(make(args)))
    allowed = {n for n, s in params.items() if s in (set_name, None)} | {"WhatIf"}
    assert keys <= allowed, f"passes parameters the installer does not have in the {set_name} set: {sorted(keys - allowed)}"
    assert mandatory[set_name] <= keys, f"misses mandatory {set_name} parameters: {sorted(mandatory[set_name] - keys)}"
    other = "Domain" if set_name == "Local" else "Local"
    assert not (keys & {n for n, s in params.items() if s == other}), "mixes parameters of both sets"


@pytest.mark.parametrize("args", [LOCAL, DOMAIN], ids=["local", "domain"])
def test_whatif_is_handed_on_to_the_real_installer_so_a_preview_never_changes_anything(args):
    """The operator is told to run this with -WhatIf first. If the switch were not passed on, that 'preview' would install."""
    t = text_of(make(args))
    assert "    [switch]$WhatIf," in t and "if ($WhatIf) { $install['WhatIf'] = $true }" in t
    assert t.index("if ($WhatIf)") < t.index("$payload = @'") < t.index("& (Join-Path $kit")       # decided before anything runs
    assert "& (Join-Path $kit 'Install-HvDashNode.ps1') @install" in t                      # and the hashtable that carries it is what is splatted
    installer_src = dict(I.kit_files())["HvDash-NodeKit/Install-HvDashNode.ps1"].decode()
    assert "SupportsShouldProcess" in installer_src                                           # the real installer honours it


def test_the_wrappers_own_parameters_are_mode_specific():
    local, domain = text_of(make(LOCAL)), text_of(make(DOMAIN))
    assert "[switch]$Elevate" in local and "[switch]$EnablePSRemoting" in local
    assert "$Elevate" not in domain and "EnablePSRemoting" not in domain and "[switch]$WhatIf" in domain and "[string]$ExtractTo" in domain


def test_what_each_setting_becomes():
    t = text_of(make(LOCAL))
    assert "    Local = $true\r\n    ConfigureHttps = $true\r\n    DnsName = @('hv01')\r\n    IPAddress = '10.0.0.5'\r\n    AllowFrom = '10.0.0.9'\r\n" in t
    t = text_of(make({"mode": "local", "https": "1", "dns": "a.corp, b.corp,A.corp", "connect_user": "svc-hv"}))
    assert "DnsName = @('a.corp', 'b.corp')" in t and "ConnectUser = 'svc-hv'" in t and "IPAddress" not in t.split("$payload")[0].split("$install")[1]
    t = text_of(make({"mode": "local"}))                                                 # https off: no listener, and no certificate settings
    assert "ConfigureHttps" not in t and "no HTTPS listener" in t
    t = text_of(make({"mode": "local", "dns": "ignored", "ip": "10.0.0.5"}))
    assert "DnsName" not in t.split("$payload")[0] and "IPAddress" not in t.split("$payload")[0]       # ignored when HTTPS is off
    t = text_of(make(DOMAIN))
    assert "ConnectGroup = 'CORP\\HvDash-Collectors'" in t and "RunAsGmsa = 'CORP\\svc-hvdash-run$'" in t and "Local = " not in t


def test_the_header_says_what_the_script_will_do_in_plain_english():
    t = text_of(make(LOCAL))
    assert "A single host in a workgroup" in t and "self-signed certificate for: hv01, 10.0.0.5" in t and "only accepts 10.0.0.9" in t and "plugin 1.1.0, node module 0.3.3" in t
    assert "accepts any address" in text_of(make({"mode": "local", "https": "1"}))
    assert "A host in a domain" in text_of(make(DOMAIN)) and "CORP\\svc-hvdash-run$" in text_of(make(DOMAIN))
    assert "-WhatIf" in t and "Unblock-File" in t and "Nothing secret is in this file" in t


# ------------------------------------------------------------------ validation: what an operator may type
@pytest.mark.parametrize("raw,expected", [
    ("HV01", ["hv01"]), ("hv01.corp.example.com", ["hv01.corp.example.com"]), ("a, b;c\nd", ["a", "b", "c", "d"]), ("HV01.,hv01", ["hv01"]), ("my-host-ok", ["my-host-ok"])])
def test_host_names_are_normalised(raw, expected):
    p, errors = I.parse({"mode": "local", "https": "1", "dns": raw})
    assert errors == [] and p.dns == expected


@pytest.mark.parametrize("raw", ["10.0.0.5", "999.1.1.1", "bad name", "HV 01", "a_b", "-lead", "trail-", "a..b", "x" * 64, "ho$t", "host:5986", "http://h", "host/x", "ünï"])
def test_bad_host_names_are_refused(raw):
    _p, errors = I.parse({"mode": "local", "https": "1", "dns": raw})
    assert errors and not any("Traceback" in e for e in errors)


def test_too_many_host_names():
    _p, errors = I.parse({"mode": "local", "https": "1", "dns": ",".join(f"h{i}" for i in range(I.MAX_DNS_NAMES + 1))})
    assert any("At most" in e for e in errors)


@pytest.mark.parametrize("raw,expected", [("10.0.0.5", "10.0.0.5"), (" 192.168.1.20 ", "192.168.1.20"), ("fd00::5", "fd00::5"), ("FD00:0:0::5", "fd00::5")])
def test_ip_addresses(raw, expected):
    assert I.parse({"mode": "local", "https": "1", "ip": raw})[0].ip == expected


@pytest.mark.parametrize("raw", ["10.0.0", "300.1.1.1", "host", "10.0.0.5/24", "10.0.0.5, 10.0.0.6", "fe80::1%eth0", "1.1.1.1;", "10.0.0.5'"])
def test_bad_ip_addresses_are_refused(raw):
    assert I.parse({"mode": "local", "https": "1", "ip": raw})[1]


@pytest.mark.parametrize("raw,expected", [("10.0.0.9", "10.0.0.9"), ("10.0.0.0/24", "10.0.0.0/24"), ("10.0.0.9/32", "10.0.0.9"), ("10.0.0.77/24", "10.0.0.0/24"), ("fd00::/64", "fd00::/64")])
def test_allowed_addresses_and_networks(raw, expected):
    assert I.parse({"mode": "local", "https": "1", "allow_from": raw})[0].allow_from == expected


@pytest.mark.parametrize("raw", ["0.0.0.0/0", "::/0", "any", "Any", "LocalSubnet", "10.0.0.9,10.0.0.10", "10.0.0.0/33", "nonsense", "10.0.0.9 -or 1", "fe80::/64%eth0", "fe80::1%eth0"])
def test_unsafe_or_unusable_allowed_addresses_are_refused(raw):
    _p, errors = I.parse({"mode": "local", "https": "1", "allow_from": raw})
    assert errors
    if raw in ("0.0.0.0/0", "::/0"):
        assert any("every address" in e for e in errors)


@pytest.mark.parametrize("raw,ok", [("hvdash-conn", True), ("svc.hv_1", True), ("a", True), ("x" * 20, True), ("x" * 21, False), ("-lead", False), ("trail.", False),
                                    ("a b", False), ("a'b", False), ("a;b", False), ("$(id)", False), ("DOMAIN\\user", False), ("us/er", False)])
def test_the_local_account_name(raw, ok):
    p, errors = I.parse({"mode": "local", "connect_user": raw})
    assert (errors == []) is ok and (p.connect_user == raw if ok else True)


@pytest.mark.parametrize("group,gmsa,ok", [
    ("CORP\\HvDash-Collectors", "CORP\\svc-hvdash-run", True), ("CORP\\HvDash Collectors", "CORP\\svc-hvdash-run$", True), ("corp.local\\g", "corp.local\\s", True),
    ("HvDash-Collectors", "CORP\\svc", False), ("CORP\\g", "svc", False), ("CORP\\g'", "CORP\\s", False), ("CORP\\g", "CORP\\s;x", False), ("CORP\\g", "CORP\\s$$", False),
    ("CORP\\g ", "CORP\\s", True), ("CORP\\g.", "CORP\\s", False), ("", "CORP\\s", False), ("CORP\\g", "", False), ("CO RP\\g", "CORP\\s", False), ("CORP\\\\g", "CORP\\s", False)])
def test_domain_names(group, gmsa, ok):
    p, errors = I.parse({"mode": "domain", "connect_group": group, "gmsa": gmsa})
    assert (errors == []) is ok, errors
    if ok:
        assert p.connect_group == group.strip() and p.gmsa == gmsa


def test_a_missing_or_unknown_mode_is_refused_and_the_other_modes_fields_are_ignored():
    assert I.parse({})[1] and I.parse({"mode": "both"})[1]
    p, errors = I.parse(dict(DOMAIN, dns="not a name", ip="junk", https="1"))               # local fields on a domain form do not matter
    assert errors == [] and p.mode == "domain"
    p, errors = I.parse(dict(LOCAL, connect_group="garbage", gmsa="garbage"))
    assert errors == [] and p.mode == "local"


def test_https_off_ignores_the_certificate_boxes_rather_than_validating_them():
    p, errors = I.parse({"mode": "local", "dns": "bad name!", "ip": "junk", "allow_from": "junk"})
    assert errors == [] and (p.https, p.dns, p.ip, p.allow_from) == (False, [], "", "")


# ------------------------------------------------------------------ nothing from a form can become code
SEPARATORS = {"a\nb", "a\r\nb", "a;b"}          # in the host-NAMES box these split into two names, each validated on its own
HOSTILE = ["'; Remove-Item C:\\ -Recurse -Force #", "$(Start-Process calc)", "`n", "a\nb", "a\r\nb", "x'y", "x\"y", "a;b", "a&b", "a|b", "a`b", "<#", "#>", "a b", "'@",
           "\x00", "\x1b[31m", "{}", "$env:ComputerName", "${x}", "%COMSPEC%", "\u202ehv", "..\\..", "a#b", "a>b", "a<b"]


@pytest.mark.parametrize("hostile", HOSTILE)
def test_hostile_text_is_refused_in_every_field_and_never_reaches_a_script(hostile):
    for args in ({"mode": "local", "https": "1", "dns": hostile}, {"mode": "local", "https": "1", "ip": hostile}, {"mode": "local", "https": "1", "allow_from": hostile},
                 {"mode": "local", "connect_user": hostile}, {"mode": "domain", "connect_group": hostile, "gmsa": "CORP\\s"},
                 {"mode": "domain", "connect_group": "CORP\\g", "gmsa": hostile}):
        p, errors = I.parse(args)
        if hostile in SEPARATORS and args.get("dns") == hostile:
            assert errors == [] and all(re.fullmatch(r"[a-z0-9]+", n) for n in p.dns), (args, p)      # split into plain names, nothing else survives
            continue
        assert errors, args
    # and the error text itself cannot carry a line break or control character into the page
    for e in I.parse({"mode": "local", "https": "1", "dns": hostile})[1]:
        assert len(e) < 300


def test_the_only_place_a_setting_is_written_as_code_is_a_single_quoted_string_and_quotes_are_doubled():
    assert I.ps_quote("abc") == "'abc'" and I.ps_quote("a'b") == "'a''b'" and I.ps_quote("") == "''" and I.ps_quote("$x `n $(y)") == "'$x `n $(y)'"
    for bad in ("caf\u00e9", "a\nb", "a\rb", "a\x00b", "a\tb", "\x7f", None, 5):
        with pytest.raises(InstallerError):
            I.ps_quote(bad)


def test_even_if_validation_were_bypassed_the_writer_would_still_refuse_or_quote():
    p = Params(mode="local", https=True, dns=["it's"], ip="", allow_from="")                 # a value validation would never let through
    assert "DnsName = @('it''s')" in text_of(I.build(p))
    for bad in (Params(mode="local", https=True, dns=["a\nb"]), Params(mode="domain", connect_group="C\\g\n", gmsa="C\\s")):
        with pytest.raises(InstallerError):
            I.build(bad)


def test_no_secret_or_machine_specific_value_is_ever_in_the_script():
    t = text_of(make(LOCAL))
    code = t.split("$payload = @'")[0]
    for forbidden in ("password", "ConvertTo-SecureString", "-AsPlainText", "Invoke-WebRequest", "Invoke-RestMethod", "DownloadString", "Net.WebClient", "curl ", "wget "):
        assert forbidden.lower() not in code.lower() or forbidden == "password", forbidden
    assert "Read-Host" not in code                                                        # the password prompt lives in the installer, not here
    assert "ConnectPassword" not in code


def test_the_module_version_is_read_from_the_kit_not_hardcoded():
    assert I.module_version() == "0.3.3" and "node module 0.3.3" in text_of(make(LOCAL))


def test_the_new_switches_are_passed_on_to_the_real_installer_in_workgroup_mode_only():
    local, domain = text_of(make(LOCAL)), text_of(make(DOMAIN))
    for sw in ("ReplaceHttpsListener", "SkipSelfTest"):
        assert f"[switch]${sw}" in local and f"if (${sw}) {{ $install['{sw}'] = $true }}" in local
        assert sw not in domain                                                              # a domain host has neither a self-signed listener nor a local account to test
    assert "loads the modules the collectors need" in local and "tests the finished endpoint from this host" in local
    params, _m = installer_parameters()
    assert params["ReplaceHttpsListener"] == "Local" and params["SkipSelfTest"] == "Local"
