"""
The step-up password check. The first version verified the password inside the unprivileged web process,
which can never work with pam_unix (a non-root process may only verify its OWN password), and its test
faked PAM, so it could not notice. These tests cover the root helper's protocol, the way the web side talks
to it, and the sudoers / script contract.
"""
import io
import json
import os
import shutil
import stat
import subprocess
import sys

import pytest

from uapp.core import stepup_helper as sh, system_updates as su

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


@pytest.fixture(autouse=True)
def _reset_lockouts():
    su._FAILED_STEPUP_ATTEMPTS.clear()
    yield
    su._FAILED_STEPUP_ATTEMPTS.clear()


def helper_argv(code, record=None):
    script = ("import sys, json; raw = sys.stdin.read(); "
              + (f"open({record!r}, 'w').write(json.dumps({{'argv': sys.argv[1:], 'stdin': raw}})); " if record else "")
              + f"sys.exit({code})")
    return [sys.executable, "-c", script]


# ------------------------------------------------------------------ the root helper: check()

def test_check_returns_a_distinct_code_for_each_outcome():
    ok = lambda u, p: True       # noqa: E731
    no = lambda u, p: False      # noqa: E731
    yes_g = lambda u: True       # noqa: E731
    no_g = lambda u: False       # noqa: E731
    assert sh.check("cody", "pw", ok, yes_g) == sh.OK
    assert sh.check("cody", "pw", no, yes_g) == sh.BAD_CREDENTIALS
    assert sh.check("cody", "pw", ok, no_g) == sh.NOT_IN_GROUP


def test_group_is_only_consulted_after_the_password_is_right():
    asked = []
    sh.check("cody", "wrong", lambda u, p: False, lambda u: asked.append(u) or True)
    assert asked == []            # a wrong password must not reveal whether the account is in wheel


@pytest.mark.parametrize("user", ["", "a b", "x;rm -rf /", "../etc", "-rf", "a\nb", "u" * 80, "1abc", "a|b", "$(id)"])
def test_unsafe_usernames_are_rejected_before_pam(user):
    called = []
    assert sh.check(user, "pw", lambda u, p: called.append(1) or True, lambda u: True) == sh.BAD_INPUT
    assert called == []


@pytest.mark.parametrize("user", ["cody", "Cody.Holoday", "svc_acme-1", "a$", "_x"])
def test_ordinary_linux_usernames_are_accepted(user):
    assert sh.check(user, "pw", lambda u, p: True, lambda u: True) == sh.OK


def test_missing_credentials_and_wrong_types():
    for u, p in (("cody", ""), ("", "pw"), (None, "pw"), ("cody", None), (1, 2)):
        assert sh.check(u, p, lambda *a: True, lambda u: True) == sh.BAD_INPUT


def test_missing_python_pam_has_its_own_code(monkeypatch):
    monkeypatch.setitem(sys.modules, "pam", None)         # makes `import pam` raise ImportError
    assert sh.check("cody", "pw") == sh.NO_PAM


# ------------------------------------------------------------------ the root helper: main()

def run_main(payload, monkeypatch, euid=0, check_result=sh.OK):
    monkeypatch.setattr(sh, "check", lambda u, p, *a, **k: check_result)
    raw = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
    return sh.main(stdin=io.BytesIO(raw), geteuid=lambda: euid)


def test_main_refuses_to_run_unless_root(monkeypatch, capsys):
    # Running unprivileged would fail every check for the reason this module exists, silently. Say so instead.
    assert run_main({"username": "cody", "password": "x"}, monkeypatch, euid=1001) == sh.NOT_ROOT
    assert "not running as root" in capsys.readouterr().err


@pytest.mark.parametrize("payload", [b"not json", b"[]", b"{}", b'{"username": "cody"}', b'{"password": "x"}',
                                      b"\xff\xfe", b"x" * (sh.MAX_INPUT + 10)])
def test_main_rejects_malformed_or_oversized_input(payload, monkeypatch):
    assert run_main(payload, monkeypatch) == sh.BAD_INPUT


def test_main_passes_the_pair_to_check_and_returns_its_code(monkeypatch):
    seen = []
    monkeypatch.setattr(sh, "check", lambda u, p, *a, **k: seen.append((u, p)) or sh.BAD_CREDENTIALS)
    rc = sh.main(stdin=io.BytesIO(json.dumps({"username": "cody", "password": "s3cret"}).encode()), geteuid=lambda: 0)
    assert rc == sh.BAD_CREDENTIALS and seen == [("cody", "s3cret")]


def test_helper_never_prints_the_password(monkeypatch, capsys):
    run_main({"username": "cody", "password": "TOPSECRET-123"}, monkeypatch, check_result=sh.BAD_CREDENTIALS)
    out = capsys.readouterr()
    assert "TOPSECRET-123" not in out.out + out.err


# ------------------------------------------------------------------ web side

def test_credentials_travel_on_stdin_only(monkeypatch, tmp_path):
    rec = tmp_path / "seen.json"
    monkeypatch.setattr(su, "STEPUP_ARGV", helper_argv(0, str(rec)))
    su.verify_step_up_credentials("cody", "TOPSECRET-123")
    seen = json.loads(rec.read_text())
    assert seen["argv"] == []                                   # nothing on the command line (visible in `ps`)
    assert json.loads(seen["stdin"]) == {"username": "cody", "password": "TOPSECRET-123"}


@pytest.mark.parametrize("code,expect", [
    (10, "Invalid username or password."),
    (11, "is not a member of the 'wheel' sudo group"),
    (12, "python-pam"),
    (13, "unexpected characters"),
])
def test_each_helper_code_maps_to_the_right_message(monkeypatch, code, expect):
    monkeypatch.setattr(su, "STEPUP_ARGV", helper_argv(code))
    with pytest.raises(su.StepUpAuthError) as exc:
        su.verify_step_up_credentials("cody", "pw")
    assert expect in str(exc.value)


def test_a_sudo_or_install_problem_is_not_reported_as_a_wrong_password(monkeypatch):
    for argv in (helper_argv(1), ["/definitely/not/here"], helper_argv(14)):
        monkeypatch.setattr(su, "STEPUP_ARGV", argv)
        with pytest.raises(su.StepUpAuthError) as exc:
            su.verify_step_up_credentials("cody", "pw")
        msg = str(exc.value)
        assert "Invalid username or password" not in msg and "install.sh" in msg


def test_success_returns_quietly_and_clears_the_failure_count(monkeypatch):
    monkeypatch.setattr(su, "STEPUP_ARGV", helper_argv(10))
    with pytest.raises(su.StepUpAuthError):
        su.verify_step_up_credentials("cody", "bad")
    assert su._FAILED_STEPUP_ATTEMPTS["cody"][0] == 1
    monkeypatch.setattr(su, "STEPUP_ARGV", helper_argv(0))
    assert su.verify_step_up_credentials("cody", "good") is None
    assert "cody" not in su._FAILED_STEPUP_ATTEMPTS


def test_web_lockout_comes_before_the_linux_accounts_own_lockout(monkeypatch):
    # pam_faillock's default is deny=3 on Rocky/RHEL, and the check now goes through the real PAM stack.
    assert su.MAX_STEPUP_ATTEMPTS < 3
    monkeypatch.setattr(su, "STEPUP_ARGV", helper_argv(10))
    calls = []
    real = su._run_stepup_helper
    monkeypatch.setattr(su, "_run_stepup_helper", lambda u, p: calls.append(1) or real(u, p))
    for _ in range(su.MAX_STEPUP_ATTEMPTS):
        with pytest.raises(su.StepUpAuthError, match="Invalid"):
            su.verify_step_up_credentials("cody", "bad")
    with pytest.raises(su.StepUpAuthError, match="Too many failed attempts"):
        su.verify_step_up_credentials("cody", "bad")
    assert len(calls) == su.MAX_STEPUP_ATTEMPTS                  # the extra try never reached PAM


def test_the_web_process_no_longer_checks_passwords_itself():
    src = open(su.__file__).read()
    assert "import pam" not in src and "pam.pam(" not in src


# ------------------------------------------------------------------ sudoers / script / installer contract

def _rules():
    text = open(os.path.join(ROOT, "iso-build", "sudoers.d", "uapp-updates")).read()
    return [l.strip() for l in text.splitlines() if l.strip() and not l.startswith("#")]


def test_sudoers_allows_the_helper_with_no_arguments():
    assert su.STEPUP_ARGV[:2] == ["sudo", "-n"]
    assert f'uapp ALL=(root) NOPASSWD: {su.STEPUP_ARGV[2]} ""' in _rules()      # "" = no arguments allowed
    assert not any("*" in r for r in _rules())


@pytest.mark.skipif(shutil.which("visudo") is None, reason="visudo not installed")
def test_sudoers_file_passes_visudo():
    r = subprocess.run(["visudo", "-c", "-f", os.path.join(ROOT, "iso-build", "sudoers.d", "uapp-updates")],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr


def test_wrapper_script_is_fixed_and_takes_no_arguments():
    p = os.path.join(ROOT, "libexec", "verify-stepup.sh")
    text = open(p).read()
    assert os.stat(p).st_mode & stat.S_IXUSR
    assert text.startswith("#!/bin/bash")
    assert "exec /opt/uapp/venv/bin/python -m uapp.core.stepup_helper" in text
    assert "$@" not in text and "$1" not in text and "$*" not in text         # nothing from the caller is used
    assert "\r" not in text


def test_installer_makes_the_wrapper_executable_and_root_owned():
    text = open(os.path.join(ROOT, "install.sh")).read()
    assert '"$HOME_DIR"/libexec/*.sh' in text                                  # covered by the chmod +x loop
    assert 'chown -R root:root "$HOME_DIR"' in text


def test_web_unit_no_longer_claims_pam_needs_setuid_in_the_web_process():
    unit = open(os.path.join(ROOT, "systemd", "uapp-web.service")).read()
    assert "unix_chkpwd" not in unit.replace("never needs to read /etc/shadow", "")
