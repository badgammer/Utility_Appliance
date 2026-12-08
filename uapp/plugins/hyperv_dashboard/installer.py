r"""
The one-file installer: `Install-HvDash.ps1`, generated on request by the appliance.

WHAT IT IS. A single PowerShell script that carries the whole node kit inside it (as a base64 zip), checks the copy arrived
intact, unpacks it to a temporary folder, and runs Install-HvDashNode.ps1 with settings chosen on the appliance's Nodes page.
So the operator downloads ONE file, copies it to the host, and runs it: no zip to extract, no parameters to remember.

WHY IT IS GENERATED. The node kit is shipped inside this plugin, so the script an appliance hands out always matches the
collectors that appliance expects (the plugin and the module are versioned together). The settings (which names and addresses
the certificate should carry, which address may reach the host, which domain group) are filled in from the form.

WHAT IS TRUSTED. Everything that comes from a form field becomes text inside a script that an administrator runs, as
administrator, on a server. So no field is ever written without being validated against a strict pattern first (parse()), and
then written only inside a single-quoted PowerShell string with quotes doubled (ps_quote()). The patterns exclude every character
that could end a string, a comment or a line, so the escaping is a second wall, not the only one. No password or secret is ever
put in the file: the installer asks for the local account's password when it has to create the account.

CHECKED, NOT TRUSTED TO BE INTACT. A script copied through a remote console is easily truncated or altered. The embedded kit
carries its SHA-256 in the script, and the script refuses to run if the bytes do not match.

Not tested here: that PowerShell runs it (there is none where this was built). What is tested is that the file is plain ASCII
with CRLF line endings (Windows PowerShell 5.1 misreads anything else in a script without a byte-order mark), that the embedded
kit is byte-for-byte the kit shipped in the plugin, that the hash matches, and that every parameter it passes exists in the
right parameter set of Install-HvDashNode.ps1.
"""
import base64
import hashlib
import io
import ipaddress
import os
import re
import zipfile
from dataclasses import dataclass, field

KIT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "nodekit")
KIT_ROOT = "HvDash-NodeKit"
FILENAME = "Install-HvDash.ps1"
WINDOWS_TEXT = (".ps1", ".psm1", ".psd1", ".psrc", ".md")
B64_LINE = 76

MODES = ("local", "domain")
MAX_DNS_NAMES = 8

_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
_USER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,19}$")
_DOMAIN_PART = r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}"
_GROUP_RE = re.compile(rf"^{_DOMAIN_PART}\\[A-Za-z0-9][A-Za-z0-9._ -]{{0,63}}$")
_GMSA_RE = re.compile(rf"^{_DOMAIN_PART}\\[A-Za-z0-9][A-Za-z0-9._-]{{0,62}}\$?$")


class InstallerError(ValueError):
    """Message is safe to show an operator."""


@dataclass
class Params:
    mode: str = "local"
    https: bool = True
    dns: list = field(default_factory=list)       # names the appliance will use for the host (the certificate carries them)
    ip: str = ""                                  # address the appliance will use, if it connects by IP
    allow_from: str = ""                          # who the host's firewall lets in on 5986 (an address or a network)
    connect_user: str = ""                        # blank: the installer's default (hvdash-conn)
    connect_group: str = ""                       # domain mode
    gmsa: str = ""                                # domain mode


# ------------------------------------------------------------------ the kit, as the single source for both downloads
def kit_files() -> list:
    """[(archive name, bytes)] in a stable order. Windows text files get Windows line endings."""
    out = []
    for root, dirs, files in os.walk(KIT_DIR):
        dirs.sort()
        for name in sorted(files):
            full = os.path.join(root, name)
            with open(full, "rb") as f:
                data = f.read()
            if name.endswith(WINDOWS_TEXT):
                data = data.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
            out.append((f"{KIT_ROOT}/" + os.path.relpath(full, KIT_DIR).replace(os.sep, "/"), data))
    return out


def kit_zip() -> bytes:
    """The node kit as a zip. Deterministic: the same plugin version always gives the same bytes."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in kit_files():
            info = zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(info, data)
    return buf.getvalue()


def module_version() -> str:
    with open(os.path.join(KIT_DIR, "HvDash.Node", "HvDash.Node.psd1"), "rb") as f:
        m = re.search(rb"ModuleVersion\s*=\s*'([0-9.]+)'", f.read())
    return m.group(1).decode() if m else "?"


# ------------------------------------------------------------------ validation
def _split(text) -> list:
    """Names separated by commas, semicolons or line breaks. NOT by spaces: 'HV 01' must be refused as one bad name, not read as two good ones
    that would put the wrong names in a certificate."""
    return [p.strip() for p in re.split(r"[,;\r\n]+", str(text or "")) if p.strip()]


def _check_dns(name: str) -> str:
    n = name.strip().rstrip(".").lower()
    if not n or len(n) > 253 or not all(_LABEL_RE.match(label) for label in n.split(".")):
        raise InstallerError(f"'{name[:40]}' is not a valid host name (letters, digits and '-', separated by dots). Put an IP address in the IP address box.")
    if all(label.isdigit() for label in n.split(".")):
        raise InstallerError(f"'{name[:40]}' looks like an IP address. Put it in the IP address box, not the names box.")
    return n


def _check_ip(value: str) -> str:
    if "%" in value:                                             # Python accepts an IPv6 zone ("fe80::1%eth0"); a certificate cannot carry one
        raise InstallerError("An IPv6 zone suffix (%name) is not supported; use a routable address.")
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        raise InstallerError(f"'{value[:40]}' is not a valid IP address.") from None


def _check_allow(value: str) -> str:
    if "%" in value:
        raise InstallerError("An IPv6 zone suffix (%name) is not supported; use a routable address or network.")
    try:
        net = ipaddress.ip_network(value.strip(), strict=False)
    except ValueError:
        raise InstallerError(f"'{value[:40]}' is not a valid address or network (for example 10.0.0.9 or 10.0.0.0/24).") from None
    if net.prefixlen == 0:
        raise InstallerError("That would let every address reach the host. Leave the box empty to allow any, or name the appliance's address.")
    return str(net.network_address) if net.num_addresses == 1 else str(net)


def parse(args) -> tuple:
    """(Params, errors) from a mapping with .get (a query string, a form). Nothing is generated when errors is non-empty. Fields that belong to the
    other mode are ignored, so one page can carry both forms."""
    errors = []
    mode = (args.get("mode") or "").strip()
    if mode not in MODES:
        return Params(), ["Choose a workgroup host or a domain host."]
    p = Params(mode=mode)
    if mode == "local":
        p.https = (args.get("https") or "") in ("1", "on", "true", "yes")
        if p.https:
            names = _split(args.get("dns"))
            if len(names) > MAX_DNS_NAMES:
                errors.append(f"At most {MAX_DNS_NAMES} host names.")
            for n in names[:MAX_DNS_NAMES]:
                try:
                    c = _check_dns(n)
                    if c not in p.dns:
                        p.dns.append(c)
                except InstallerError as exc:
                    errors.append(str(exc))
            for key, check, label in (("ip", _check_ip, "IP address"), ("allow_from", _check_allow, "Allowed address")):
                raw = (args.get(key) or "").strip()
                if raw:
                    try:
                        setattr(p, key, check(raw))
                    except InstallerError as exc:
                        errors.append(str(exc))
        user = (args.get("connect_user") or "").strip()
        if user:
            if not _USER_RE.match(user) or user.endswith("."):
                errors.append("Connect account name: up to 20 letters, digits, '.', '_' or '-', starting with a letter or digit.")
            else:
                p.connect_user = user
    else:
        group, gmsa = (args.get("connect_group") or "").strip(), (args.get("gmsa") or "").strip()
        if not group:
            errors.append("Enter the group allowed to connect, as DOMAIN\\Group.")
        elif not _GROUP_RE.match(group) or group != group.strip() or group.endswith((" ", ".")):
            errors.append("Connect group: use the form DOMAIN\\Group (letters, digits, spaces, '.', '_' and '-').")
        else:
            p.connect_group = group
        if not gmsa:
            errors.append("Enter the group-managed service account the endpoint runs as, as DOMAIN\\Name.")
        elif not _GMSA_RE.match(gmsa):
            errors.append("Run-as account: use the form DOMAIN\\Name (a trailing $ is fine).")
        else:
            p.gmsa = gmsa
    return p, errors


# ------------------------------------------------------------------ the script
def ps_quote(value: str) -> str:
    """A PowerShell single-quoted string. Refuses anything that is not printable ASCII (validated input never is anything else)."""
    if not isinstance(value, str) or any(not (32 <= ord(c) < 127) for c in value):
        raise InstallerError("A value contains a character that cannot be written into the script.")
    return "'" + value.replace("'", "''") + "'"


def describe(p: Params) -> list:
    """Plain-English lines for the script's header comment."""
    if p.mode == "domain":
        return ["A host in a domain:", f"  the endpoint may be opened by the group  {p.connect_group}",
                f"  and runs as the group-managed service account  {p.gmsa}"]
    lines = ["A single host in a workgroup (no domain):",
             f"  creates a local user ({p.connect_user or 'hvdash-conn'}) and the local group HvDash-Collectors, and registers the endpoint so only that group may open it",
             "  runs the endpoint as a temporary virtual account in the 'Hyper-V Administrators' group only (add -Elevate to also add 'Administrators')",
             "  loads the modules the collectors need (Hyper-V, Storage, NetAdapter, CIM, and Failover Clustering if the host has it) without exposing their commands",
             "  tests the finished endpoint from this host (asks for the connect account's password; -SkipSelfTest to skip)"]
    if p.https:
        who = ", ".join(p.dns + ([p.ip] if p.ip else [])) or "this computer's name"
        lines += [f"  creates a self-signed certificate for: {who}", "  creates an HTTPS WinRM listener on port 5986 and a firewall rule"
                  + (f" that only accepts {p.allow_from}" if p.allow_from else " that accepts any address"),
                  "  prints the certificate, to paste into the appliance (Hyper-V > Nodes > CA certificate to trust)"]
    else:
        lines.append("  no HTTPS listener (plain WinRM on 5985 is used; NTLM is still encrypted at the message level)")
    return lines


def _splat(p: Params) -> list:
    entries = []
    if p.mode == "domain":
        entries += [f"ConnectGroup = {ps_quote(p.connect_group)}", f"RunAsGmsa = {ps_quote(p.gmsa)}"]
    else:
        entries.append("Local = $true")
        if p.connect_user:
            entries.append(f"ConnectUser = {ps_quote(p.connect_user)}")
        if p.https:
            entries.append("ConfigureHttps = $true")
            if p.dns:
                entries.append("DnsName = @(" + ", ".join(ps_quote(n) for n in p.dns) + ")")
            if p.ip:
                entries.append(f"IPAddress = {ps_quote(p.ip)}")
            if p.allow_from:
                entries.append(f"AllowFrom = {ps_quote(p.allow_from)}")
    return entries


def build(p: Params, plugin_version: str = "") -> bytes:
    """The one-file installer for `p` (already validated by parse()). ASCII, CRLF."""
    payload = kit_zip()
    digest = hashlib.sha256(payload).hexdigest().upper()
    b64 = base64.b64encode(payload).decode("ascii")
    chunks = [b64[i:i + B64_LINE] for i in range(0, len(b64), B64_LINE)]
    local = p.mode == "local"
    out = []
    add = out.append
    add("#requires -Version 5.1 -RunAsAdministrator")
    add("<#")
    add(".SYNOPSIS  One-file installer for the HvDash collector endpoint on THIS Hyper-V host.")
    add(".DESCRIPTION")
    add(f"  Generated by the Utility Appliance (Hyper-V Dashboard plugin {plugin_version or '?'}, node module {module_version()}). It contains the whole node kit,")
    add("  checks that it arrived intact, unpacks it to a temporary folder, and runs Install-HvDashNode.ps1 with the settings chosen on the appliance:")
    add("")
    out.extend("  " + line for line in describe(p))
    add("")
    add("  Run it in an elevated PowerShell prompt on the host. Add -WhatIf first to see what it would do without changing anything.")
    add("  Nothing secret is in this file. A password is asked for when a local account has to be created.")
    add("  If Windows refuses to run it because it came from the Internet:  Unblock-File .\\Install-HvDash.ps1")
    add("  (or run it with:  powershell -ExecutionPolicy Bypass -File .\\Install-HvDash.ps1)")
    add("")
    add(f"  Embedded kit SHA-256: {digest}")
    add(".PARAMETER WhatIf          Show what would be done and change nothing.")
    add(".PARAMETER ExtractTo       Unpack the kit to this folder and stop (nothing is installed). Use it to read or edit the kit's files.")
    if local:
        add(".PARAMETER Elevate         Also put the endpoint's temporary account in 'Administrators'. Only if the storage information comes back empty.")
        add(".PARAMETER EnablePSRemoting  Run Enable-PSRemoting first (a host where WinRM has never been set up).")
        add(".PARAMETER ReplaceHttpsListener  Replace an HTTPS listener whose certificate this installer did not make (one it made is replaced by itself when it is missing, expiring or for other names).")
        add(".PARAMETER SkipSelfTest    Do not test the finished endpoint from this host. (The test asks for the connect account's password, unless the account was just created.)")
    add("#>")
    add("[CmdletBinding()]")
    add("param(")
    add("    [switch]$WhatIf,")
    if local:
        add("    [string]$ExtractTo,")
        add("    [switch]$Elevate,")
        add("    [switch]$EnablePSRemoting,")
        add("    [switch]$ReplaceHttpsListener,")
        add("    [switch]$SkipSelfTest")
    else:
        add("    [string]$ExtractTo")
    add(")")
    add("$ErrorActionPreference = 'Stop'")
    add("")
    add(f"$expectedHash = '{digest}'")
    add("$install = @{")
    out.extend("    " + e for e in _splat(p))
    add("}")
    add("if ($WhatIf) { $install['WhatIf'] = $true }")
    if local:
        add("if ($Elevate) { $install['Elevate'] = $true }")
        add("if ($EnablePSRemoting) { $install['EnablePSRemoting'] = $true }")
        add("if ($ReplaceHttpsListener) { $install['ReplaceHttpsListener'] = $true }")
        add("if ($SkipSelfTest) { $install['SkipSelfTest'] = $true }")
    add("")
    add("$payload = @'")
    out.extend(chunks)
    add("'@")
    add("")
    add("$work = Join-Path ([System.IO.Path]::GetTempPath()) ('HvDashKit-' + [guid]::NewGuid().ToString('N'))")
    add("try {")
    add("    New-Item -ItemType Directory -Path $work -Force | Out-Null")
    add("    try {")
    add("        $bytes = [Convert]::FromBase64String(($payload -replace '\\s', ''))")
    add("    } catch {")
    add("        throw 'The kit inside this script is damaged (it is not valid base64). Download the script again, and copy it as a file rather than pasting its text.'")
    add("    }")
    add("    $zip = Join-Path $work 'kit.zip'")
    add("    [System.IO.File]::WriteAllBytes($zip, $bytes)")
    add("    $actual = (Get-FileHash -Path $zip -Algorithm SHA256).Hash")
    add("    if ($actual -ne $expectedHash) {")
    add("        throw \"The kit inside this script is damaged: its SHA-256 is $actual but should be $expectedHash. Download the script again, and copy it as a file rather than pasting its text.\"")
    add("    }")
    add("    Add-Type -AssemblyName System.IO.Compression.FileSystem")
    add("    # .NET resolves a relative path against the process's working directory, which is not always PowerShell's: resolve it here.")
    add("    $dest = if ($ExtractTo) { $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ExtractTo) } else { Join-Path $work 'kit' }")
    add("    [System.IO.Compression.ZipFile]::ExtractToDirectory($zip, $dest)")
    add(f"    $kit = Join-Path $dest '{KIT_ROOT}'")
    add("    if ($ExtractTo) {")
    add("        Write-Host \"The kit was unpacked to $kit. Nothing was installed.\"")
    add("        return")
    add("    }")
    add("    & (Join-Path $kit 'Install-HvDashNode.ps1') @install")
    add("} finally {")
    add("    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue")
    add("}")
    text = "\r\n".join(out) + "\r\n"
    data = text.encode("ascii")                      # raises if anything non-ASCII slipped in: a script that 5.1 would misread must not be produced
    return data
