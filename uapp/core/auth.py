"""Local authentication for the appliance web UI: bcrypt-hashed passwords plus optional TOTP MFA.

Plugins never see credentials; they only get a logged-in session (see uapp.core.web.security)."""
import time

import bcrypt
import pyotp

from uapp.core import paths, yamlstore


_FAILED_ATTEMPTS = {}
MAX_ATTEMPTS = 5
LOCKOUT_SECONDS = 300


def load_users() -> dict:
    data = yamlstore.load(paths.users_file(), {"users": {}})
    data.setdefault("users", {})
    return data


def save_users(data: dict) -> None:
    yamlstore.save(paths.users_file(), data, backup=False)


def any_users_exist() -> bool:
    return bool(load_users().get("users"))


def create_user(username: str, password: str, totp_enabled: bool = False) -> str:
    data = load_users()
    pw_hash = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")
    totp_secret = pyotp.random_base32() if totp_enabled else ""
    data.setdefault("users", {})[username] = {
        "password_hash": pw_hash, "totp_secret": totp_secret, "totp_enabled": totp_enabled,
    }
    save_users(data)
    return totp_secret


def set_password(username: str, new_password: str) -> None:
    data = load_users()
    user = data["users"][username]
    user["password_hash"] = bcrypt.hashpw(new_password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")
    save_users(data)


def set_totp(username: str, enabled: bool) -> str:
    data = load_users()
    user = data["users"][username]
    if enabled and not user.get("totp_secret"):
        user["totp_secret"] = pyotp.random_base32()
    user["totp_enabled"] = enabled
    save_users(data)
    return user.get("totp_secret", "")


def _is_locked_out(username: str) -> bool:
    entry = _FAILED_ATTEMPTS.get(username)
    if not entry:
        return False
    count, locked_at = entry
    if count >= MAX_ATTEMPTS and (time.time() - locked_at) < LOCKOUT_SECONDS:
        return True
    if count >= MAX_ATTEMPTS and (time.time() - locked_at) >= LOCKOUT_SECONDS:
        _FAILED_ATTEMPTS.pop(username, None)
    return False


def _record_failure(username: str) -> None:
    count, _ = _FAILED_ATTEMPTS.get(username, (0, time.time()))
    _FAILED_ATTEMPTS[username] = (count + 1, time.time())


def _clear_failures(username: str) -> None:
    _FAILED_ATTEMPTS.pop(username, None)


def verify_password(username: str, password: str) -> bool:
    if _is_locked_out(username):
        return False
    data = load_users()
    user = data.get("users", {}).get(username)
    if not user:
        _record_failure(username)
        return False
    ok = bcrypt.checkpw(password.encode("utf-8"), user["password_hash"].encode("utf-8"))
    if ok:
        _clear_failures(username)
    else:
        _record_failure(username)
    return ok


def requires_totp(username: str) -> bool:
    data = load_users()
    user = data.get("users", {}).get(username, {})
    return bool(user.get("totp_enabled") and user.get("totp_secret"))


def verify_totp(username: str, code: str) -> bool:
    data = load_users()
    user = data.get("users", {}).get(username, {})
    secret = user.get("totp_secret")
    if not secret:
        return False
    return pyotp.TOTP(secret).verify(code, valid_window=1)


def totp_provisioning_uri(username: str, secret: str, issuer: str = "Utility Appliance") -> str:
    return pyotp.totp.TOTP(secret).provisioning_uri(name=username, issuer_name=issuer)
