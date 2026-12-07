"""The PowerShell node kit. There is no PowerShell on the machine that runs these tests, so what is checked here is what can
be checked without it: that the module, the role capability and the appliance's list of collectors agree exactly, that every
collector speaks the -Json contract the transport relies on, that the module never changes anything on a host, and that the
files are well-formed enough to catch the usual typos. It does NOT prove the PowerShell runs: see docs/HYPERV-DASHBOARD.md."""
import os
import re

import pytest

from uapp.plugins.hyperv_dashboard import transport
from uapp.plugins.hyperv_dashboard.model import COLLECTORS

KIT = os.path.join(os.path.dirname(transport.__file__), "nodekit")


def read(*parts):
    return open(os.path.join(KIT, *parts), newline="").read()


PSM1 = read("HvDash.Node", "HvDash.Node.psm1")
PSD1 = read("HvDash.Node", "HvDash.Node.psd1")
PSRC = read("HvDash.Node", "RoleCapabilities", "HvDashCollector.psrc")
CMDLETS = sorted(s.cmdlet for s in COLLECTORS.values())


def quoted_list(text, key):
    block = re.search(key + r"\s*=\s*@\((.*?)\)", text, re.S).group(1)
    return sorted(re.findall(r"'([^']+)'", block))


def strip_noise(text):
    text = re.sub(r"<#.*?#>", "", text, flags=re.S)
    text = re.sub(r"(?m)^\s*#.*$", "", text)
    text = re.sub(r"'(?:[^']|'')*'", "''", text)
    return re.sub(r'"(?:`.|[^"`])*"', '""', text)


def test_manifest_role_capability_and_the_appliance_list_the_same_collectors():
    assert quoted_list(PSD1, "FunctionsToExport") == CMDLETS
    assert quoted_list(PSRC, "VisibleFunctions") == CMDLETS
    tail = PSM1[PSM1.index("Export-ModuleMember"):]
    assert sorted(re.findall(r"Get-HvDash\w+", tail)) == CMDLETS


def test_the_role_exposes_nothing_but_those_functions():
    body = re.sub(r"(?m)^\s*#.*$", "", PSRC)
    assert "VisibleCmdlets" not in body and "VisibleExternalCommands" not in body and "VisibleProviders" not in body and "ScriptsToProcess" not in body
    assert "ModulesToImport = @('HvDash.Node')" in PSRC


@pytest.mark.parametrize("name,spec", sorted(COLLECTORS.items()))
def test_every_collector_honours_the_json_contract(name, spec):
    m = re.search(r"function " + spec.cmdlet + r" \{(.*?)\n\}\n", PSM1, re.S)
    assert m, spec.cmdlet
    body = m.group(1)
    assert "[switch]$Json" in body
    assert f"Out-HvDashResult (New-Envelope '{name}'" in body and "$Json.IsPresent" in body
    # nothing may return an envelope the plain way and skip the JSON switch
    assert not re.search(r"^\s*(?:return )?New-Envelope", body, re.M)


def test_json_is_built_from_the_object_not_the_pipeline_so_single_element_arrays_stay_arrays():
    assert "ConvertTo-Json -InputObject $Envelope -Depth 8 -Compress" in PSM1


def psm1_string(name):
    return re.search(r"\$script:" + name + r"\s*=\s*'(.*)'\s*$", PSM1, re.M).group(1)


def test_the_vhd_scan_accepts_only_a_cluster_volume_root_or_a_checked_folder():
    from uapp.plugins.hyperv_dashboard import model
    # -CsvPath is now a cluster volume root and nothing else (it used to accept a bare drive root, including C:\\)
    assert f"[ValidatePattern('{model.CSV_PATH_PATTERN}')]" in PSM1 and transport.CSV_PATH_RE.pattern == model.CSV_PATH_PATTERN
    assert "Path traversal is not allowed" in PSM1
    assert "[CmdletBinding(DefaultParameterSetName = 'Csv')]" in PSM1 and "ParameterSetName = 'Folder'" in PSM1
    assert "Test-HvDashScanFolder $_" in PSM1


def test_the_folder_rules_in_the_module_are_the_appliances_rules_character_for_character():
    from uapp.plugins.hyperv_dashboard import model
    assert psm1_string("FolderFormPattern") == model.FOLDER_FORM_PATTERN
    block = re.search(r"\$script:FolderDenyPatterns = @\((.*?)\n\)", PSM1, re.S).group(1)
    assert re.findall(r"'((?:[^']|'')*)'", block) == list(model.FOLDER_DENY_PATTERNS)
    assert f"$Path.Length -gt {model.FOLDER_MAX}" in PSM1


def test_the_module_rule_behaves_like_the_python_rule():
    """Run the module's own patterns (taken from the PowerShell source) through .NET-compatible regex in Python, against the same cases."""
    from uapp.plugins.hyperv_dashboard import model
    form = re.compile(psm1_string("FolderFormPattern"), re.I)
    deny = [re.compile(p, re.I) for p in re.findall(r"'((?:[^']|'')*)'", re.search(r"\$script:FolderDenyPatterns = @\((.*?)\n\)", PSM1, re.S).group(1))]

    def ps_rule(path, system="C:"):
        if not path or len(path) > 260 or not form.match(path) or ".." in path or any(d.search(path) for d in deny):
            return False
        return not (re.match(r"^[A-Za-z]:\\$", path) and path[:2].upper() == system)
    cases = ["D:\\VMs", "D:\\", "C:\\", "C:\\Windows", "C:\\Windows\\System32", "C:\\Users", "C:\\Users\\Bob", "C:\\Users\\Public\\Documents\\Hyper-V",
             "C:\\ProgramData", "C:\\ProgramData\\Microsoft\\Windows\\Hyper-V\\x", "C:\\ProgramData\\Other", "D:\\a\\..\\b", "\\\\nas\\vm", "D:VMs",
             "D:\\V*M", "E:\\Program Files\\x", "d:\\windows", "D:\\VMs\\", "D:\\Hyper-V\\Virtual Hard Disks", "", "D:\\" + "x" * 300]
    for c in cases:
        assert ps_rule(c) == (model.check_scan_folder(c, "C:") == ""), c


def test_the_new_collector_reads_only_what_an_ordinary_account_can_and_marks_the_system_drive():
    body = re.search(r"function Get-HvDashLocalVolumes \{(.*?)\n\}\n", PSM1, re.S).group(1)
    assert "Win32_LogicalDisk" in body and "DriveType=3" in body and "$env:SystemDrive" in body and "is_system" in body
    for field in ("name", "path", "size_bytes", "free_bytes", "fs_type"):
        assert re.search(rf"\b{field}\s*=", body), field


def test_physical_disks_fall_back_to_the_hosts_own_only_when_it_is_not_clustered():
    body = re.search(r"function Get-HvDashStorageHealth \{(.*?)\n\}\n", PSM1, re.S).group(1)
    assert "if ($pdisks.Count -eq 0 -and -not (Get-OptionalClusterNode))" in body          # a partial answer on a clustered node would make the appliance forget the rest
    assert body.count("ConvertTo-PhysicalDiskRow") == 2


# Commands whose verb implies a change. The module may use none of them except these, which only build objects in memory.
ALLOWED = {"New-Envelope", "New-Object", "Out-HvDashResult"}
MUTATING = ("Set", "New", "Remove", "Add", "Start", "Stop", "Restart", "Move", "Copy", "Rename", "Enable", "Disable", "Install", "Uninstall",
            "Register", "Unregister", "Update", "Clear", "Invoke", "Out", "Write", "Import", "Export", "Grant", "Revoke", "Suspend", "Resume",
            "Repair", "Reset", "Initialize", "Format", "Optimize", "Merge", "Mount", "Dismount", "Save", "Send", "Publish", "Connect", "Disconnect")


def test_the_module_never_changes_anything():
    code = strip_noise(PSM1)
    used = set(re.findall(r"(?<![\w-])([A-Z][a-z]+-[A-Z]\w+)", code))
    bad = sorted(c for c in used if c.split("-")[0] in MUTATING and c not in ALLOWED and c != "Export-ModuleMember")
    assert bad == [], f"Commands that can change a host: {bad}"
    assert "Set-Content" not in code and "Out-File" not in code and ">>" not in code


@pytest.mark.parametrize("path", ["HvDash.Node/HvDash.Node.psm1", "Install-HvDashNode.ps1", "tools/Invoke-HvDashProbe.ps1"])
def test_scripts_are_structurally_sound(path):
    text = strip_noise(read(*path.split("/")))
    for pair in ("()", "[]"):
        assert text.count(pair[0]) == text.count(pair[1]), (path, pair)
    assert "\r" not in read(*path.split("/")), "sources are kept with LF; the download converts them to CRLF"


def test_the_psm1_braces_balance():
    assert strip_noise(PSM1).count("{") == strip_noise(PSM1).count("}")


def test_the_module_version_moved_with_the_contract_and_the_installer_reads_it():
    assert "ModuleVersion     = '0.3.0'" in PSD1
    assert "Import-PowerShellDataFile" in read("Install-HvDashNode.ps1") and "RunAsAdministrator" in read("Install-HvDashNode.ps1")


def test_the_probe_can_run_every_collector():
    probe = read("tools", "Invoke-HvDashProbe.ps1")
    assert sorted(re.findall(r"'(Get-HvDash\w+)'", re.search(r"ValidateSet\((.*?)\)\]", probe, re.S).group(1))) == CMDLETS


def test_setup_guide_matches_the_appliance():
    guide = read("SETUP.md")
    for needle in ("Install-HvDashNode.ps1", "HvDashCollector", "NTLM", "5986", "-WhatIf", "svc-hvdash-conn", "Hyper-V Administrators", "Get-Process"):
        assert needle in guide, needle


# ------------------------------------------------------------------ the installer (static: there is no PowerShell here)
INSTALL = read("Install-HvDashNode.ps1")


def test_the_installer_has_a_domain_mode_and_a_workgroup_mode_that_cannot_be_mixed():
    assert "DefaultParameterSetName = 'Domain'" in INSTALL
    for p in ("ConnectGroup", "RunAsGmsa"):
        assert re.search(rf"\[Parameter\(Mandatory, ParameterSetName = 'Domain'\)\]\[string\]\${p}", INSTALL), p
    assert "[Parameter(Mandatory, ParameterSetName = 'Local')][switch]$Local" in INSTALL
    for p in ("ConnectUser", "ConnectPassword", "VirtualAccountGroups", "Elevate", "ConfigureHttps", "DnsName", "IPAddress", "AllowFrom", "EnablePSRemoting"):
        assert re.search(rf"\[Parameter\(ParameterSetName = 'Local'\)\].*\${p}\b", INSTALL), p


def test_the_workgroup_endpoint_runs_as_a_virtual_account_with_only_hyper_v_administrators_unless_told_otherwise():
    assert "[string[]]$VirtualAccountGroups = @('Hyper-V Administrators')" in INSTALL
    assert "-RunAsVirtualAccount -RunAsVirtualAccountGroups $vgroups" in INSTALL
    assert "if ($Elevate -and ($vgroups -notcontains 'Administrators'))" in INSTALL
    local_part = INSTALL[INSTALL.index("if ($isLocal) {\n    $vgroups"):INSTALL.index("Test-PSSessionConfigurationFile")]
    assert "GroupManagedServiceAccount" not in local_part.split("} else {")[0]          # a workgroup host has no gMSA
    assert "-GroupManagedServiceAccount $RunAsGmsa" in INSTALL                            # the domain path is unchanged


def test_only_the_local_group_may_connect_and_the_account_gets_no_other_rights():
    assert '$connectPrincipal = "$env:COMPUTERNAME\\$groupName"' in INSTALL and "$groupName = 'HvDash-Collectors'" in INSTALL
    assert "RoleDefinitions     = @{ $connectPrincipal = @{ RoleCapabilities = 'HvDashCollector' } }" in INSTALL
    assert "Add-LocalGroupMember -Group $groupName -Member $ConnectUser" in INSTALL
    for forbidden in ("Add-LocalGroupMember -Group 'Administrators'", "Remote Management Users", "Set-Item WSMan", "AllowUnencrypted", "TrustedHosts"):
        assert forbidden not in INSTALL, forbidden


def test_the_certificate_has_the_names_and_server_auth_and_the_listener_matches_its_name():
    assert "-TextExtension @(\"2.5.29.17={text}$san\", '2.5.29.37={text}1.3.6.1.5.5.7.3.1')" in INSTALL
    assert "-DnsName" not in INSTALL.split("New-SelfSignedCertificate")[1].split("New-WSManInstance")[0]            # DnsName and a custom SAN cannot be combined
    assert "$san += \"&IPAddress=$IPAddress\"" in INSTALL and "[System.Net.IPAddress]::Parse($IPAddress)" in INSTALL
    assert "-ValueSet @{ Hostname = $cn; CertificateThumbprint = $cert.Thumbprint }" in INSTALL and '-Subject "CN=$cn"' in INSTALL
    assert "Cert:\\LocalMachine\\My" in INSTALL and "-KeyLength 2048" in INSTALL


def test_the_installer_is_cautious_about_what_it_changes():
    assert "SupportsShouldProcess" in INSTALL and INSTALL.count("ShouldProcess(") >= 8
    assert "-not $ConnectPassword -and -not $WhatIfPreference" in INSTALL                 # -WhatIf does not prompt for a password
    assert "already exists; its password is left as it is" in INSTALL
    assert "An HTTPS WinRM listener already exists and is left as it is" in INSTALL
    assert "(Get-Service WinRM).Status -ne 'Running'" in INSTALL and "Enable-PSRemoting -Force -SkipNetworkProfileCheck" in INSTALL
    assert "(Get-PSSessionConfiguration -Name HvDashCollector).Permission" in INSTALL and "ShowSecurityDescriptorUI" in INSTALL


def test_the_probe_takes_a_credential_and_can_scan_a_folder():
    probe = read("tools", "Invoke-HvDashProbe.ps1")
    assert "[pscredential]$Credential" in probe and "[switch]$UseSSL" in probe and "New-PSSession @sessionArgs" in probe
    assert "[string[]]$Folder" in probe and "-Folder" in probe


def test_the_setup_guide_covers_a_single_workgroup_host():
    guide = read("SETUP.md")
    for needle in ("workgroup", "-Local", "-ConfigureHttps", "-IPAddress", "Hyper-V Administrators", "-Elevate", "hvdash-conn", "CA certificate to trust", "Enable-PSRemoting",
                   "Install-HvDash.ps1", "Install on a host", "Unblock-File", "-ExtractTo"):
        assert needle in guide, needle


def test_the_local_account_cmdlets_are_given_values_inside_the_limits_windows_enforces():
    """A real failure on first contact with a Windows host: New-LocalGroup / New-LocalUser refuse a -Description over 48 characters
    ("Cannot validate argument on parameter 'Description'"). Nothing here can run PowerShell, so the limits are checked from the source.
    Limits (Windows PowerShell 5.1, Microsoft.PowerShell.LocalAccounts): -Description 48, user -Name 20."""
    descriptions = re.findall(r"-Description\s+'([^']*)'", INSTALL)
    assert len(descriptions) == 2, descriptions                                           # the group and the user: if one is added, it is checked too
    for d in descriptions:
        assert len(d) <= 48, f"{len(d)} characters (max 48): {d!r}"
    assert "$ConnectUser = 'hvdash-conn'" in INSTALL.replace("[string]", "") or "[string]$ConnectUser = 'hvdash-conn'" in INSTALL
    assert len("hvdash-conn") <= 20
    from uapp.plugins.hyperv_dashboard import installer
    assert installer._USER_RE.pattern.endswith("{0,19}$")                                  # the generator allows at most 20 characters, the same limit
