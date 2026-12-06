"""
Root-side password check for the web UI's "step-up" prompts (System Updates, Plugins).

WHY THIS EXISTS. The web UI runs as the unprivileged 'uapp' account. pam_unix only lets a non-root
process verify ITS OWN password (the setuid unix_chkpwd helper is for re-authenticating the calling
user, e.g. a screen lock). So an in-process PAM check of "cody"'s password from the uapp account can
never succeed, however correct the password is. The Linux-PAM maintainers say this is by design.
Checking as root fixes that; so the check runs here, as root, through one sudoers line.

    web process (uapp)                                   root
    ------------------                                   ----
    sudo -n /opt/uapp/libexec/verify-stepup.sh   --->    python -m uapp.core.stepup_helper
      stdin: {"username": ..., "password": ...}            PAM (service "login") as root
      (a pipe: the password never touches disk)            wheel-group check
    <---  exit code: 0 ok / 10 bad credentials / 11 not in sudo group / 12 no python-pam / 13 bad input / 14 not root

The sudoers line permits that one script with NO arguments (the trailing "" in the rule). Nothing the
caller sends is ever used as a command, path or shell string: it is parsed as JSON, the user name is
matched against a strict pattern, and the only thing done with the pair is one PAM call.

Be clear-eyed about what this adds: a process that can run this helper can test Linux passwords
(rate limited by the web UI and by the account's own PAM lockout policy). That process can already start
the root plugin and update units, so it was root-equivalent before; this does not widen that. It is the
same trust level as `sudo uappctl`.
"""
import json
import re
import sys

OK, BAD_CREDENTIALS, NOT_IN_GROUP, NO_PAM, BAD_INPUT, NOT_ROOT = 0, 10, 11, 12, 13, 14
SERVICE = "login"
MAX_INPUT = 8192
USER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,63}\$?$")

MESSAGES = {
    OK: "ok",
    BAD_CREDENTIALS: "bad credentials",
    NOT_IN_GROUP: "not in the sudo group",
    NO_PAM: "python-pam is not installed",
    BAD_INPUT: "bad input",
    NOT_ROOT: "not running as root",
}


def check(username: str, password: str, authenticate=None, in_group=None) -> int:
    """Return one of the exit codes above. `authenticate` / `in_group` are injectable for tests."""
    if not isinstance(username, str) or not isinstance(password, str) or not username or not password:
        return BAD_INPUT
    if not USER_RE.match(username):
        return BAD_INPUT
    if authenticate is None:
        try:
            import pam
        except ImportError:
            return NO_PAM
        authenticate = lambda u, p: pam.pam().authenticate(u, p, service=SERVICE)  # noqa: E731
    if in_group is None:
        from uapp.core import system_updates
        in_group = system_updates._is_in_sudo_group
    if not authenticate(username, password):
        return BAD_CREDENTIALS
    if not in_group(username):
        return NOT_IN_GROUP
    return OK


def main(stdin=None, geteuid=None) -> int:
    import os
    geteuid = geteuid or os.geteuid
    stdin = stdin or sys.stdin.buffer
    if geteuid() != 0:
        print(MESSAGES[NOT_ROOT], file=sys.stderr)
        return NOT_ROOT
    raw = stdin.read(MAX_INPUT + 1)
    if len(raw) > MAX_INPUT:
        return BAD_INPUT
    try:
        data = json.loads(raw.decode("utf-8"))
        username, password = data["username"], data["password"]
    except (ValueError, KeyError, TypeError, UnicodeDecodeError):
        return BAD_INPUT
    finally:
        raw = None  # noqa: F841
    rc = check(username, password)
    password = None  # noqa: F841
    if rc != OK:
        print(MESSAGES.get(rc, "failed"), file=sys.stderr)
    return rc


if __name__ == "__main__":
    sys.exit(main())
