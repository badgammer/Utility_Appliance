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


def test_the_vhd_scan_still_refuses_anything_but_a_volume_root():
    assert r"[ValidatePattern('^(?:[A-Za-z]:\\ClusterStorage\\[^\\]+|[A-Za-z]:\\)$')]" in PSM1
    assert "Path traversal is not allowed" in PSM1
    assert transport.CSV_PATH_RE.pattern == r"^(?:[A-Za-z]:\\ClusterStorage\\[^\\]+|[A-Za-z]:\\)$"          # the appliance checks the same rule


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
    assert "ModuleVersion     = '0.2.0'" in PSD1
    assert "Import-PowerShellDataFile" in read("Install-HvDashNode.ps1") and "RunAsAdministrator" in read("Install-HvDashNode.ps1")


def test_the_probe_can_run_every_collector():
    probe = read("tools", "Invoke-HvDashProbe.ps1")
    assert sorted(re.findall(r"'(Get-HvDash\w+)'", re.search(r"ValidateSet\((.*?)\)\]", probe, re.S).group(1))) == CMDLETS


def test_setup_guide_matches_the_appliance():
    guide = read("SETUP.md")
    for needle in ("Install-HvDashNode.ps1", "HvDashCollector", "NTLM", "5986", "-WhatIf", "svc-hvdash-conn", "Hyper-V Administrators", "Get-Process"):
        assert needle in guide, needle
