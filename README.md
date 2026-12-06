# Utility Appliance (uapp)

A small Rocky Linux 10 appliance with a web UI and a plugin system. You install the core once, then
enable only the plugins a given customer needs:

```
sudo ./install.sh                      # core: web UI, accounts, email alerts, plugin manager
sudo uappctl plugin list
sudo uappctl plugin enable pa-acme     # Let's Encrypt certificates -> Palo Alto / IIS
```

| Plugin | State |
|---|---|
| `pa-acme` | **Done (phase 0).** The former PA-LE-APP appliance, moved over as plugin number one. |
| `ping-monitor` | Planned (phase 2) |
| `smtp-relay` | Planned (phase 3) |
| `hyperv-dashboard` | Planned (phase 4) |

See `docs/ARCHITECTURE.md` for the design, `docs/PLUGINS.md` for writing a plugin, and
`docs/MIGRATING-FROM-PA-LE-APP.md` for moving an existing appliance over.

## What this repository does and does not give you yet

Phase 0 proves the plugin contract on code that already worked in production. Everything that was
testable without a real appliance is covered by the test suite (`pytest`, 135 tests). Things that
**have not been run** and need a first pass on a real host:

- `install.sh` on Rocky Linux 10 (syntax-checked only), including the kickstart and the ISO builder
  (`build-iso.sh` has not been run against a real Rocky 10 ISO)
- `uappctl plugin enable` doing real `dnf`, `pip`, `systemctl` and `firewall-cmd` calls (the test suite
  records those commands instead of executing them; `uappctl --dry-run plugin enable pa-acme` shows exactly what would run)
- a real certificate issuance and a real Palo Alto / IIS deployment through the moved code
  (the provider code is unchanged and its original tests pass, but it has not talked to a live firewall from this layout)

## Rocky Linux 10 notes

- **CPU level.** Rocky 10 needs an x86-64-v3 CPU (AVX2 and related instructions) and there is no v2 build; AlmaLinux 10
  does ship one. A VM can fail to boot, or fail after a live migration, if the hypervisor masks CPU features (a mixed-age
  cluster, or a processor-compatibility setting). Check from **inside** the guest, on every host it may run on:
  `/lib64/ld-linux-x86-64.so.2 --help | grep supported` and look for `x86-64-v3 (supported, searched)`.
  On Hyper-V, check that processor compatibility mode is off for this VM, and test after a live migration.
  I have not verified how Hyper-V's masking interacts with this; the check above is the test.
- **Python.** The system Python is 3.12; the test suite was run on 3.12.
- **certbot** comes from EPEL 10. `plugin enable pa-acme` enables CRB first (EPEL's own guidance), then installs
  `epel-release` and `certbot`.
- **Hyper-V Gen 2** guests need the Secure Boot template set to "Microsoft UEFI Certificate Authority" (or Secure Boot off)
  to boot a Linux installer.

## Layout

```
uapp/core/              web shell, auth, email alerts, plugin manager, system updates
uapp/plugins/pa_acme/   the first plugin (manifest.yaml, web, scripts, DNS + deploy providers)
bin/uappctl             console wrapper          systemd/    web UI unit, runtime dirs
libexec/                root-only helpers        install.sh  core installer / updater
tests/                  pytest suite             iso-build/  kickstart, Packer, ISO builder
```

On the appliance: code in `/opt/uapp`, config in `/etc/uapp` (each plugin gets a private
`/etc/uapp/plugins/<id>/`), state in `/var/lib/uapp`, logs in `/var/log/uapp`.

## Development

```
pip install -r requirements-dev.txt
python -m pytest
```

No root and no systemd needed: the tests point every path at a temp directory and swap the OS layer
for a recorder (`UAPP_FAKE_SYSTEM=1`).
