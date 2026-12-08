"""The PowerShell node kit. There is no PowerShell on the machine that runs these tests, so what is checked here is what can
be checked without it: that the module, the role capability and the appliance's list of collectors agree exactly, that every
collector speaks the -Json contract the transport relies on, that the module never changes anything on a host, and that the
files are well-formed enough to catch the usual typos. It does NOT prove the PowerShell runs: see docs/HYPERV-DASHBOARD.md."""
import os
import re

import pytest

from uapp.plugins.hyperv_dashboard import transport
from pshelp import check_balance
from uapp.plugins.hyperv_dashboard.model import COLLECTORS

KIT = os.path.join(os.path.dirname(transport.__file__), "nodekit")


def read(*parts):
    return open(os.path.join(KIT, *parts), newline="").read()


PSM1 = read("HvDash.Node", "HvDash.Node.psm1")
PSD1 = read("HvDash.Node", "HvDash.Node.psd1")
PSRC = read("HvDash.Node", "RoleCapabilities", "HvDashCollector.psrc")
CMDLETS = sorted(s.cmdlet for s in COLLECTORS.values())


def shipped_modules():
    """The modules the shipped role definition loads, in order."""
    body = re.search(r"ModulesToImport\s*=\s*@\(([^)]*)\)", re.sub(r"(?m)^\s*#.*$", "", PSRC)).group(1)
    return re.findall(r"'([^']+)'", body)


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
    assert "VisibleCmdlets" not in body and "VisibleExternalCommands" not in body and "ScriptsToProcess" not in body and "VisibleAliases" not in body
    assert "VisibleProviders = @('FileSystem')" in PSRC                                     # the scan needs it; no visible command can use it
    assert shipped_modules() == ["HvDash.Node", "CimCmdlets", "Hyper-V", "Storage", "NetAdapter"]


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


@pytest.mark.parametrize("path", ["HvDash.Node/HvDash.Node.psm1", "Install-HvDashNode.ps1", "tools/Invoke-HvDashProbe.ps1", "HvDash.Node/HvDash.Node.psd1",
                                  "HvDash.Node/RoleCapabilities/HvDashCollector.psrc"])
def test_scripts_are_structurally_sound(path):
    """(), [] and {} balance, judged by a lexer that understands PowerShell quoting, nested $( ) and here-strings (tests/pshelp.py). The regex
    stripping this replaced miscounted a correct installer once, which is why it was replaced rather than patched."""
    text = read(*path.split("/"))
    assert check_balance(text) == [], path
    assert "\r" not in text, "sources are kept with LF; the download converts them to CRLF"
    text.encode("ascii")                                                                   # Windows PowerShell 5.1 misreads non-ASCII in a script with no BOM


def test_the_bracket_checker_itself_catches_what_it_is_for():
    for broken in ("if ($a) { 1\n", "foo())\n", "$a = 'abc\n", "{ ( } )\n", "$x = @(1, 2\n"):
        assert check_balance(broken), broken
    assert check_balance("$a = '}' ; $b = \"{ $(if ($x) { '(' }) }\" ; <# ( #> # {\n") == []        # brackets inside strings and comments do not count
    assert check_balance("$h = @'\n{ ( [\n'@\n$x = 1\n") == []                                       # nor inside a here-string
    # a double quote INSIDE $( ) belongs to the sub-expression, not to the outer string: reading it as the end of the string would flip every
    # bracket after it from "inside a string" to "code" (or the reverse) and misjudge the rest of the file
    assert check_balance('$a = "x $(Get-Thing "}" ) y"\n$b = {\n}\n') == []
    assert check_balance('$a = "x $(Get-Thing "(" ) y" ; $b = (\n') != []


def test_the_module_version_moved_with_the_contract_and_the_installer_reads_it():
    assert "ModuleVersion     = '0.3.3'" in PSD1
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
    block = INSTALL[INSTALL.index("if ($isLocal) {\n        $vgroups"):INSTALL.index("Test-PSSessionConfigurationFile")]
    local_branch, domain_branch = block.split("} else {")
    assert "GroupManagedServiceAccount" not in local_branch                              # a workgroup host has no gMSA
    assert "-GroupManagedServiceAccount $RunAsGmsa" in domain_branch                      # the domain path is unchanged


def test_only_the_local_group_may_connect_and_the_account_gets_no_other_rights():
    assert '$connectPrincipal = "$env:COMPUTERNAME\\$groupName"' in INSTALL and "$groupName = 'HvDash-Collectors'" in INSTALL
    assert "RoleDefinitions     = @{ $connectPrincipal = $role }" in INSTALL               # only that principal is given the role
    assert "$role = if ($explicit) { @{ RoleCapabilityFiles = $roleFile } } else { @{ RoleCapabilities = $roleName } }" in INSTALL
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
    assert "is left as it is. If the appliance does not trust it" in INSTALL                 # a certificate this installer did not make is not replaced unasked
    assert "(Get-Service WinRM).Status -ne 'Running'" in INSTALL and "Enable-PSRemoting -Force -SkipNetworkProfileCheck" in INSTALL
    assert "(Get-PSSessionConfiguration -Name HvDashCollector).Permission" in INSTALL and "ShowSecurityDescriptorUI" in INSTALL


def test_the_probe_takes_a_credential_and_can_scan_a_folder():
    probe = read("tools", "Invoke-HvDashProbe.ps1")
    assert "[pscredential]$Credential" in probe and "[switch]$UseSSL" in probe and "New-PSSession @sessionArgs" in probe
    assert "[string[]]$Folder" in probe and "-Folder" in probe


def test_the_setup_guide_covers_a_single_workgroup_host():
    guide = read("SETUP.md")
    for needle in ("workgroup", "-Local", "-ConfigureHttps", "-IPAddress", "Hyper-V Administrators", "-Elevate", "hvdash-conn", "CA certificate to trust", "Enable-PSRemoting",
                   "Install-HvDash.ps1", "Install on a host", "Unblock-File", "-ExtractTo", "cannot find its role definition", "#4105", "Get-PSSessionCapability",
                   "Check certificate", "Trust this certificate", "SHA-256 fingerprint", "openssl s_client"):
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



# ------------------------------------------------------------------ where the module is installed (a real failure on first contact with a Windows host)
def jea_find_role_capability(module_path_entries, name):
    """What Windows does to find a JEA role definition (PowerShell issue #4105): for each folder in the module path, for each module folder in it,
    look for RoleCapabilities\\<name>.psrc DIRECTLY inside the module folder. It does not look inside version subfolders."""
    found = []
    for entry in module_path_entries:
        if not os.path.isdir(entry):
            continue
        for module in sorted(os.listdir(entry)):
            candidate = os.path.join(entry, module, "RoleCapabilities", name + ".psrc")
            if os.path.isfile(candidate):
                found.append(candidate)
    return found


def lay_out_like_the_installer(modules_dir, versioned):
    """Copy the kit's module into a Modules folder the way the installer does (versioned=True is the layout that broke)."""
    import shutil
    src = os.path.join(KIT, "HvDash.Node")
    dest = os.path.join(modules_dir, "HvDash.Node", *( [re.search(r"ModuleVersion\s*=\s*'([0-9.]+)'", PSD1).group(1)] if versioned else []))
    shutil.copytree(src, dest)
    return dest


def test_the_kit_laid_out_the_way_the_installer_now_does_it_has_a_role_definition_windows_can_find(tmp_path):
    lay_out_like_the_installer(str(tmp_path), versioned=False)
    found = jea_find_role_capability([str(tmp_path)], "HvDashCollector")
    assert [os.path.relpath(f, tmp_path).replace(os.sep, "/") for f in found] == ["HvDash.Node/RoleCapabilities/HvDashCollector.psrc"]
    assert os.path.isfile(tmp_path / "HvDash.Node" / "HvDash.Node.psd1") and os.path.isfile(tmp_path / "HvDash.Node" / "HvDash.Node.psm1")


def test_the_version_folder_layout_that_failed_in_the_field_is_NOT_found_by_the_same_search(tmp_path):
    """This is the failure: it registered fine, then every connection said 'Could not find the role capability'. The test exists so a return to that
    layout (or a kit that nests the role file deeper) is caught here, not on a customer's host."""
    lay_out_like_the_installer(str(tmp_path), versioned=True)
    assert jea_find_role_capability([str(tmp_path)], "HvDashCollector") == []


def test_the_role_name_the_endpoint_asks_for_is_the_file_name_the_kit_ships():
    assert os.path.isfile(os.path.join(KIT, "HvDash.Node", "RoleCapabilities", "HvDashCollector.psrc"))
    assert "$roleName = 'HvDashCollector'" in INSTALL and "RoleCapabilities = $roleName" in INSTALL


def test_the_installer_puts_the_module_directly_in_its_own_folder_and_replaces_any_older_copy():
    dest = re.search(r"^\$dest\s*=\s*(.*)$", INSTALL, re.M).group(1)
    assert "$ver" not in dest and dest.endswith("'WindowsPowerShell\\Modules\\HvDash.Node'"), dest          # no version subfolder
    assert "Remove-Item -LiteralPath $dest -Recurse -Force" in INSTALL                      # clears a version folder left by the older installer
    assert INSTALL.index("Remove-Item -LiteralPath $dest") < INSTALL.index("Copy-Item -Path (Join-Path $src '*') -Destination $dest")
    assert "Join-Path $programFiles 'WindowsPowerShell\\Modules\\HvDash.Node'" in INSTALL
    assert "if ($env:ProgramW6432) { $env:ProgramW6432 } else { $env:ProgramFiles }" in INSTALL   # a 32-bit PowerShell's ProgramFiles is the x86 folder WinRM does not search


def test_the_installer_proves_the_role_definition_is_findable_before_it_registers_anything():
    fn = re.search(r"function Find-HvDashRoleCapability \{(.*?)\n\}\n", INSTALL, re.S).group(1)
    assert "RoleCapabilities\\$Name.psrc" in fn and "Get-ChildItem -LiteralPath $dir -Directory" in fn
    assert "GetEnvironmentVariable('PSModulePath', 'Machine')" in fn                        # the machine path WinRM uses, not this session's
    assert "$found = @(Find-HvDashRoleCapability $roleName)" in INSTALL and "if ($found.Count -eq 0) {" in INSTALL
    assert INSTALL.index("Find-HvDashRoleCapability $roleName") < INSTALL.index("Register-PSSessionConfiguration")
    assert INSTALL.index("Find-HvDashRoleCapability $roleName") < INSTALL.index("New-LocalGroup")      # before any account is created
    assert "Windows will find the role definition at:" in INSTALL


def test_a_workgroup_install_asks_windows_what_the_endpoint_grants_and_falls_back_to_the_files_full_path():
    assert "Get-PSSessionCapability -ConfigurationName HvDashCollector -Username $User" in INSTALL
    assert "$expectedFunctionNames = @((Import-PowerShellDataFile (Join-Path $src 'HvDash.Node.psd1')).FunctionsToExport)" in INSTALL and "$expectedFunctions = $expectedFunctionNames.Count" in INSTALL
    assert "if ($isLocal) { @($false, $true) } else { @($false) }" in INSTALL                 # a fallback only where it can be verified
    assert "@{ RoleCapabilityFiles = $roleFile }" in INSTALL and "@{ RoleCapabilities = $roleName }" in INSTALL
    assert "if ($check.Error -notmatch 'role capabilit')" in INSTALL                          # any other failure is reported, not 'fixed' by re-registering
    assert "if (-not $PSCmdlet.ShouldProcess('HvDashCollector', 'Register PSSession configuration')) { break }" in INSTALL      # -WhatIf registers nothing
    assert INSTALL.count("Register-PSSessionConfiguration -Name HvDashCollector") == 1       # one call site, run once per attempt


def test_the_modules_exported_function_count_is_what_the_installer_will_check_for():
    exported = quoted_list(PSD1, "FunctionsToExport")
    assert len(exported) == len(COLLECTORS) and exported == CMDLETS


def test_the_plugin_guide_documents_the_node_states_and_the_certificate_tools():
    guide = open(os.path.join(os.path.dirname(transport.__file__), "..", "..", "..", "docs", "HYPERV-DASHBOARD.md")).read()
    for needle in ("When a node shows no data", "answering, but no data is arriving", "connected, waiting for the first data", "Certificates (Check certificate",
                   "Trust this certificate", "OpenSSL does not take someone else's certificate", "172.18.0.19", "`172`", "appliance's Linux console", "Nodes that need attention"):
        assert needle in guide, needle


# ------------------------------------------------------------------ the module must not call the commands a restricted (JEA) endpoint replaces
# Found on a real host: Get-HvDashVmInventory failed through the endpoint with "A parameter cannot be found that matches parameter name 'First'"
# (NamedParameterNotFound,Select-Object) although it worked at an ordinary prompt. A restricted endpoint replaces eight commands with cut-down copies,
# for module code too. There is no PowerShell here, so the rule is enforced from the module's source: none of the eight may appear at all.
RESTRICTED = ("Select-Object", "Measure-Object", "Get-Command", "Get-Help", "Get-FormatData", "Out-Default", "Clear-Host", "Exit-PSSession")
BROKEN_UTILITY_FUNCTIONS = ("ConvertFrom-SddlString", "Format-Hex", "Get-FileHash", "Import-PowerShellDataFile", "New-Guid", "New-TemporaryFile")


def code_of(text):
    text = re.sub(r"<#.*?#>", "", text, flags=re.S)
    text = re.sub(r"(?m)^\s*#.*$", "", text)
    return re.sub(r"'(?:[^']|'')*'", "''", text)


def restricted_calls(code):
    """[(command, line text)] for every use of a restricted-proxy command (or an alias of one) in `code`."""
    aliases = {"select": "Select-Object", "measure": "Measure-Object", "gcm": "Get-Command"}
    found = []
    for line in code.splitlines():
        for cmd in RESTRICTED:
            if re.search(r"(?<![\w-])" + re.escape(cmd) + r"(?![\w-])", line):
                found.append((cmd, line.strip()))
        for alias, cmd in aliases.items():
            if re.search(r"\|\s*" + alias + r"(\s|$)", line):
                found.append((cmd, line.strip()))
    return found


def test_the_module_calls_none_of_the_commands_a_restricted_endpoint_replaces():
    assert restricted_calls(code_of(PSM1)) == []


def test_the_rule_check_catches_each_form_the_bug_can_take():
    for line in ("$x | Select-Object -First 1", "$x | select -first 1", "($a | Measure-Object).Count", "Get-Command -All", "$x | Get-Help", "Get-FormatData", "Out-Default",
                 "Clear-Host", "Exit-PSSession", "$a | gcm Foo"):
        assert restricted_calls(code_of(line)), line
    for fine in ("@($x)[0]", "@($x).Count", "$x | Where-Object { $_ }", "$x | ForEach-Object { 1 }", "$selected = 1", "# Select-Object is described here", "'Select-Object' in a string"):
        assert restricted_calls(code_of(fine)) == [], fine


def test_the_places_that_used_select_object_first_now_use_an_index_and_still_yield_null_when_empty():
    for line in ("$info = @($_.SharedVolumeInfo)[0]", "$bad = @($st | Where-Object { $_.StateInfo -ne 'Direct' })[0]",
                 "$pool = @($_ | Get-StoragePool -ErrorAction SilentlyContinue | Where-Object { -not $_.IsPrimordial })[0]", "primary_ip       = @($nics.ip_addresses)[0]"):
        assert line in PSM1, line
    assert "Set-StrictMode" not in PSM1                      # an out-of-range index on an array reads as $null; the module does not enable strict mode anyway


def test_the_module_does_not_use_the_utility_functions_that_disappear_inside_a_restricted_module():
    """With VisibleFunctions in the role definition, six functions of Microsoft.PowerShell.Utility vanish for module code (a documented JEA bug)."""
    code = code_of(PSM1)
    assert [f for f in BROKEN_UTILITY_FUNCTIONS if re.search(r"(?<![\w-])" + re.escape(f) + r"(?![\w-])", code)] == []


def test_the_rule_is_written_at_the_top_of_the_module_for_whoever_edits_it_next():
    head = PSM1[:PSM1.index("$script:SchemaVersion")]
    assert "RULE FOR THIS FILE" in head and "Select-Object" in head and "@(...)[0]" in head and "tests/test_hv_nodekit.py" in head


# ------------------------------------------------------------------ the endpoint must load the modules the collectors' own code needs
DEFAULT_LOADED = {      # in modules a restricted session loads by itself (Microsoft.PowerShell.Core/Diagnostics/Host/Management/Security/Utility, WSMan.Management)
    "Get-ChildItem", "Test-Path", "Get-Date", "New-Object", "Where-Object", "ForEach-Object", "Sort-Object", "ConvertTo-Json",
    "Get-Item", "Join-Path", "Get-Content", "Export-ModuleMember", "Import-Module", "Write-Error", "Write-Warning", "Write-Verbose"}
OWN = {"New-Envelope", "Out-HvDashResult", "Get-OptionalClusterNode", "Get-NodeDrainText", "Test-HvDashScanFolder", "ConvertTo-PhysicalDiskRow", "ConvertTo-Epoch"}


def commands_the_module_calls():
    return sorted(set(re.findall(r"(?<![\w-])([A-Z][a-z]+-[A-Z][A-Za-z]+)", code_of(PSM1))))


def test_every_command_the_module_calls_comes_from_a_module_the_endpoint_loads():
    loaded = set(shipped_modules()) | {"FailoverClusters"}          # the installer adds FailoverClusters when the host has it
    problems = []
    for cmd in commands_the_module_calls():
        if cmd.startswith("Get-HvDash") or cmd in OWN or cmd in DEFAULT_LOADED:
            continue
        module = transport.MODULE_OF.get(cmd)
        if module is None:
            problems.append(f"{cmd}: which module provides it? Add it to transport.MODULE_OF (and the role definition) or to DEFAULT_LOADED in this test")
        elif module not in loaded:
            problems.append(f"{cmd} comes from {module}, which the role definition does not load")
    assert problems == []


def test_the_commands_that_started_failing_on_a_real_host_are_covered():
    modules = set(shipped_modules())
    for cmd, module in (("Get-CimInstance", "CimCmdlets"), ("Get-VM", "Hyper-V"), ("Get-StoragePool", "Storage"), ("Get-NetAdapter", "NetAdapter")):
        assert cmd in commands_the_module_calls() and transport.MODULE_OF[cmd] == module and module in modules, cmd


def test_failover_clusters_is_not_in_the_shipped_list_because_a_missing_module_stops_every_session():
    assert "FailoverClusters" not in shipped_modules()
    assert "FailoverClusters" in INSTALL and "'FailoverClusters' | Where-Object { $declared -notcontains $_ }" in INSTALL


def installer_role_regex():
    m = re.search(r"\$updated = \$original -replace '([^']+)', \('([^']+)' \+ \$list \+ '([^']*)'\)", INSTALL)
    assert m, "the installer's rewrite of ModulesToImport was not found"
    return m.group(1), m.group(2), m.group(3)


def shipped_modules_of(text):
    body = re.search(r"ModulesToImport\s*=\s*@\(([^)]*)\)", re.sub(r"(?m)^\s*#.*$", "", text)).group(1)
    return re.findall(r"'([^']+)'", body)


def rewrite_like_the_installer(text, available):
    pattern, head, tail = installer_role_regex()
    declared = shipped_modules_of(text)
    want = declared + [m for m in ("FailoverClusters",) if m not in declared]
    keep = [m for m in want if m == "HvDash.Node" or m in available]
    lst = ", ".join(f"'{m}'" for m in keep)
    return re.sub(pattern.replace("(?m)", ""), head.replace("${1}", r"\g<1>") + lst + tail, text, flags=re.M), keep


@pytest.mark.parametrize("available,expected", [
    ({"CimCmdlets", "Hyper-V", "Storage", "NetAdapter"}, ["HvDash.Node", "CimCmdlets", "Hyper-V", "Storage", "NetAdapter"]),
    ({"CimCmdlets", "Hyper-V", "Storage", "NetAdapter", "FailoverClusters"}, ["HvDash.Node", "CimCmdlets", "Hyper-V", "Storage", "NetAdapter", "FailoverClusters"]),
    ({"CimCmdlets", "Storage", "NetAdapter"}, ["HvDash.Node", "CimCmdlets", "Storage", "NetAdapter"]),
    (set(), ["HvDash.Node"]),
])
def test_the_installers_rewrite_of_the_module_list_keeps_only_modules_the_host_has(available, expected):
    for text in (PSRC, PSRC.replace("\n", "\r\n")):
        new, keep = rewrite_like_the_installer(text, available)
        assert keep == expected and shipped_modules_of(new) == expected
        assert "VisibleFunctions" in new and "VisibleProviders = @('FileSystem')" in new and new.count("ModulesToImport") == text.count("ModulesToImport")
        assert new.rstrip().endswith("}") and new.count("@(") == text.count("@(") and new.count(")") == text.count(")")


def test_the_installer_writes_the_module_list_after_the_copy_and_before_registering_and_restores_the_file_on_a_mismatch():
    assert INSTALL.index("Remove-Item -LiteralPath $dest") < INSTALL.index("$mods = Set-HvDashRoleModules $roleFile") < INSTALL.index("Register-PSSessionConfiguration -Name HvDashCollector")
    fn = re.search(r"function Set-HvDashRoleModules \{(.*?)\n\}\n", INSTALL, re.S).group(1)
    assert "if ($m -eq 'HvDash.Node' -or (Get-Module -ListAvailable -Name $m" in fn
    assert "Import-PowerShellDataFile -Path $RoleFile" in fn and "if (($check -join ',') -ne ($keep -join ','))" in fn
    assert "WriteAllText($RoleFile, $original" in fn and "The original file was restored" in fn
    assert "New-Object System.Text.ASCIIEncoding" in fn
    assert "-Name $m" in fn and "Hyper-V" not in re.sub(r"(?m)^\s*#.*$", "", fn)
    assert "is not installed on this host, which is normal for a host that is not in a cluster" in INSTALL


# ------------------------------------------------------------------ the installer tests the finished endpoint the way the appliance uses it
def test_the_self_test_runs_every_collector_and_tries_commands_that_must_be_refused():
    fn = re.search(r"function Test-HvDashEndpointEndToEnd \{(.*?)\n\}\n", INSTALL, re.S).group(1)
    assert "New-PSSession -ComputerName localhost -ConfigurationName HvDashCollector -Credential $cred" in fn
    assert "foreach ($fn in $Functions)" in fn and "StartsWith('{\"schema\"')" in fn and "-Json" in fn
    assert "'Get-VM', 'Get-CimInstance -ClassName Win32_OperatingSystem', 'Get-Process', 'Get-ChildItem C:\\'" in fn
    assert "The endpoint also ALLOWS" in fn and "Self-test passed" in fn
    assert "if ($fn -eq 'Get-HvDashVhdScan') { \"$fn -Folder 'C:\\ProgramData\\Microsoft\\Windows\\Hyper-V' -Json\" }" in fn
    from uapp.plugins.hyperv_dashboard import model
    assert model.check_scan_folder("C:\\ProgramData\\Microsoft\\Windows\\Hyper-V", "C:") == ""
    assert "Remove-PSSession $session" in fn and "finally {" in fn
    assert INSTALL.count("Test-HvDashEndpointEndToEnd") == 2 and "$expectedFunctionNames" in INSTALL


def test_the_self_test_is_never_fatal_and_never_runs_when_it_should_not():
    call = INSTALL[INSTALL.index("if ($isLocal -and -not $SkipSelfTest -and -not $WhatIfPreference) {"):INSTALL.index("# ---- workgroup: an HTTPS listener")]
    assert "try {" in call and "catch {" in call and "The self-test itself failed to run" in call and "throw" not in call
    assert "Read-Host -AsSecureString" in call and "press Enter to skip" in call and "-not $ConnectPassword" in call
    fn = re.search(r"function Test-HvDashEndpointEndToEnd \{(.*?)\n\}\n", INSTALL, re.S).group(1)
    assert fn.count("throw") == 0 and "return" in fn and "Write-Warning \"Could not open the endpoint" in fn
    assert "[Parameter(ParameterSetName = 'Local')][switch]$SkipSelfTest" in INSTALL


# ------------------------------------------------------------------ an existing HTTPS listener is inspected, not ignored
def https_block():
    return INSTALL[INSTALL.index("if ($isLocal -and $ConfigureHttps) {"):INSTALL.index("if ($isLocal) {\n    $target")]


def test_a_listener_whose_certificate_was_deleted_is_replaced_and_so_is_a_stale_one_the_installer_made():
    b = https_block()
    assert "if (-not $l.Certificate) {" in b and "its certificate no longer exists (it was deleted)" in b
    assert "$l.Certificate.FriendlyName -like 'HvDash WinRM*'" in b and "$l.Certificate.FriendlyName -ne $friendly" in b and "was made for different names" in b
    assert "$l.Certificate.NotAfter -le (Get-Date).AddDays(30)" in b and "$reuse = $l.Certificate" in b
    assert "$friendly = 'HvDash WinRM: ' + " in b and "Sort-Object -Unique" in b and "-FriendlyName $friendly" in b


def test_a_certificate_the_installer_did_not_make_is_only_replaced_when_asked():
    b = https_block()
    assert b.index("elseif ($ReplaceHttpsListener)") < b.index("$foreign = $l.Certificate")
    assert "is left as it is" in b and "-ReplaceHttpsListener" in b
    assert b.count("Remove-Item -LiteralPath $r.Listener.Path") == 1 and "foreach ($r in $replace)" in b
    assert "Where-Object { $_.FriendlyName -like 'HvDash WinRM*'" in b


def test_a_good_listener_is_kept_and_its_certificate_is_still_printed_and_whatif_says_what_it_would_do():
    b = https_block()
    assert "It is kept." in b and "Write-HvDashCertificate $cert $why" in b
    assert b.index("$reuse = $l.Certificate") < b.index("New-SelfSignedCertificate")
    assert "$PSCmdlet.ShouldProcess(\"the HTTPS WinRM listener" in b and "\"Remove it: $($r.Why)\"" in b
    assert "$PSCmdlet.ShouldProcess('WinRM HTTPS on port 5986', \"Create a certificate for $($shown -join ', ')" in b
    assert "if ($cert -and -not $WhatIfPreference) {" in b


def test_the_firewall_rule_follows_a_later_run_and_the_removal_happens_before_the_new_listener_is_created():
    b = https_block()
    assert "Set-NetFirewallRule -DisplayName $rule.DisplayName -RemoteAddress $AllowFrom" in b
    assert b.index("Remove-Item -LiteralPath $r.Listener.Path") < b.index("New-WSManInstance")
    assert "-ValueSet @{ Hostname = $cn; CertificateThumbprint = $cert.Thumbprint }" in b


def test_the_listener_reader_handles_a_certificate_that_is_gone():
    fn = re.search(r"function Get-HvDashHttpsListeners \{(.*?)\n\}\n", INSTALL, re.S).group(1)
    assert "$_.Keys -contains 'Transport=HTTPS'" in fn and "CertificateThumbprint" in fn and "Cert:\\LocalMachine\\My" in fn
    assert "$cert = $null" in fn and "if ($thumb) {" in fn


# ------------------------------------------------------------------ commands printed in the guides must do what they say
GUIDE = open(os.path.join(KIT, "SETUP.md")).read()
OLD_ROLE = ("@{\n    GUID            = 'e0a2a8d6-3b3f-4a78-8f0e-6a1d9c5b7f21'\n    Author          = 'HvDash'\n    Description     = 'Read-only HvDash collectors. No other commands are exposed.'\n"
            "    ModulesToImport = @('HvDash.Node')\n    VisibleFunctions = @(\n        'Get-HvDashHostState'\n    )\n}\n")


def test_no_guide_or_script_pipes_a_data_file_into_select_object_expandproperty():
    """Import-PowerShellDataFile returns a HASHTABLE: Select-Object -ExpandProperty reads properties, not hashtable keys, so it fails whatever the file says."""
    docs = os.path.join(os.path.dirname(transport.__file__), "..", "..", "..", "docs", "HYPERV-DASHBOARD.md")
    for name, text in (("SETUP.md", GUIDE), ("HYPERV-DASHBOARD.md", open(docs).read()), ("installer", INSTALL)):
        for line in text.splitlines():
            if "Import-PowerShellDataFile" in line:
                assert "ExpandProperty" not in line and not re.search(r"Import-PowerShellDataFile[^|]*\|\s*Select-Object", line), (name, line)
    assert "(Import-PowerShellDataFile $f).ModulesToImport -join ', '" in GUIDE and "(Import-PowerShellDataFile $f).VisibleProviders -join ', '" in GUIDE


def guide_repair_patterns():
    block = GUIDE[GUIDE.index("This works whatever the file says now"):]
    block = block[:block.index("```\n", block.index("```powershell"))]
    pattern = re.search(r"-replace '(\(\?m\)\^\(\\s\*ModulesToImport\\s\*=\\s\*\)@\\\(\[\^\)\]\*\\\))', ", block).group(1)
    modules = re.search(r'"`\$1@\((.*?)\)"', block).group(1)
    return pattern, re.findall(r"'([^']+)'", modules), block


@pytest.mark.parametrize("text", [OLD_ROLE, OLD_ROLE.replace("\n", "\r\n"), PSRC, PSRC.replace("\n", "\r\n")], ids=["old", "old-crlf", "shipped", "shipped-crlf"])
def test_the_repair_in_the_guide_fixes_an_old_role_file_leaves_a_good_one_and_is_safe_to_run_twice(text):
    pattern, modules, block = guide_repair_patterns()
    assert modules == shipped_modules() and "Set-Content $f $t -Encoding Ascii" in block
    lst = "@(" + ", ".join(f"'{m}'" for m in modules) + ")"

    def run(t):
        t = re.sub(pattern, lambda m: m.group(1) + lst, t)
        if "VisibleProviders" not in t:
            t = re.sub(r"(?m)^(\s*ModulesToImport[^\r\n]*)", lambda m: m.group(1) + "\r\n    VisibleProviders = @('FileSystem')", t)
        return t
    once = run(text)
    assert shipped_modules_of(once) == shipped_modules() and once.count("VisibleProviders =") == 1 and "VisibleFunctions" in once
    assert run(once) == once
    assert block.count("$t -notmatch 'VisibleProviders'") == 1


def test_the_guides_document_the_restricted_command_rule_and_the_new_installer_behaviour():
    docs = open(os.path.join(os.path.dirname(transport.__file__), "..", "..", "..", "docs", "HYPERV-DASHBOARD.md")).read()
    for needle in ("parameter name 'First'", "NamedParameterNotFound,Select-Object", "cut-down copies", "Select-Object", "Measure-Object", "Node module 0.3.2", "section 8"):
        assert needle in docs or needle in GUIDE, needle
    for needle in ("Running it again is safe", "-ReplaceHttpsListener", "-SkipSelfTest", "CommandNotFoundException", "ModulesToImport", "(Import-PowerShellDataFile $f).ModulesToImport",
                   "### 8. If one collector fails", "### 9. Check the lockdown"):
        assert needle in GUIDE, needle
    for needle in ("Argument types do not match", "issue 27558", "A scan that has never worked is not a clean volume", "0.3.3",
                   "tests the finished endpoint from the host", "loads the modules the collectors need", "replaces its own stale HTTPS certificate"):
        assert needle in docs, needle


# ------------------------------------------------------------------ typed lists: a real failure (vhd_scan, 'Argument types do not match')
def list_hazards(code):
    """Lines that build a generic list with New-Object, or wrap a list variable in @( ). Both are what failed on a real host:
    @($list) throws 'Argument types do not match' when $list came from New-Object System.Collections.Generic.List[...] (PowerShell issue 27558)."""
    found = []
    for line in code.splitlines():
        if re.search(r"New-Object\s+(?:-TypeName\s+)?\[?System\.Collections\.Generic\.\w+", line, re.I):
            found.append(("New-Object of a generic collection", line.strip()))
    lists = set(re.findall(r"\$(\w+)\s*=\s*\[System\.Collections\.Generic\.\w+\[[^\]]+\]\]::new\(", code))
    for name in lists:
        for line in code.splitlines():
            if re.search(r"@\(\s*\$" + name + r"\s*\)", line):
                found.append((f"@( ) around the list ${name}", line.strip()))
    return found


def test_the_module_builds_its_lists_with_new_and_converts_them_with_toarray():
    assert list_hazards(code_of(PSM1)) == []
    assert "$files = [System.Collections.Generic.List[object]]::new()" in PSM1
    assert "(New-Envelope 'vhd_scan' $files.ToArray() $t0)" in PSM1 and "@($files)" not in code_of(PSM1)


def test_the_list_check_catches_each_form_of_the_bug_and_leaves_ordinary_code_alone():
    for bad in ("$files = New-Object System.Collections.Generic.List[object]", "$x = New-Object -TypeName System.Collections.Generic.List[string]",
                "$l = [System.Collections.Generic.List[object]]::new()\n$r = @($l)", "$l = [System.Collections.Generic.List[int]]::new()\nf @( $l )"):
        assert list_hazards(code_of(bad)), bad
    for fine in ("$files = [System.Collections.Generic.List[object]]::new()\n$r = $files.ToArray()", "$a = @(Get-VM)", "$o = New-Object psobject", "$files.Add($x)",
                 "# New-Object System.Collections.Generic.List[object]", "$s = 'New-Object System.Collections.Generic.List[object]'"):
        assert list_hazards(code_of(fine)) == [], fine


def test_the_empty_scan_is_the_case_that_must_work_and_the_module_returns_an_array_for_it():
    """An empty list is where the original construction failed on the host. ToArray() on an empty list is an empty array, which serialises as []."""
    scan = re.search(r"function Get-HvDashVhdScan \{(.*?)\n\}\n", PSM1, re.S).group(1)
    assert scan.index("[System.Collections.Generic.List[object]]::new()") < scan.index("foreach ($root in $roots)") < scan.index("$files.ToArray()")
    assert "ConvertTo-Json -InputObject $Envelope -Depth 8 -Compress" in PSM1                  # an empty array stays [] (InputObject, not the pipeline)
