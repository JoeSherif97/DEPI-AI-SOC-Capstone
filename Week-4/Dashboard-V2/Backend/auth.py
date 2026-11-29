"""DEPI P5 Dashboard-V2 - analyst authentication (Phase 1B).

Design
------
* Exactly three analyst accounts are recognised (ANALYSTS). No self-registration.
* Passwords are never stored in source code or in git. They are typed during local
  provisioning (provision_analysts.py) and only a salted scrypt hash is written to
  Backend/instance/analysts.json, which is git-ignored.
* The Flask session secret is generated locally on first start and stored in
  Backend/instance/secret_key (git-ignored).
* Sessions: signed, HttpOnly, SameSite=Strict cookie with an 8-hour lifetime.
  The session is cleared on login (no fixation) and on logout.
* Every state-changing request must carry the per-session CSRF token in the
  X-CSRF-Token header.
* Failed logins are throttled per username and per client address.
"""
import hmac
import json
import os
import secrets
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from werkzeug.security import check_password_hash, generate_password_hash

INSTANCE_DIR = Path(__file__).resolve().parent / "instance"
ACCOUNTS_FILE = INSTANCE_DIR / "analysts.json"
SECRET_FILE = INSTANCE_DIR / "secret_key"

# username -> default display name (the name recorded on analyst decisions)
ANALYSTS = {
    "youssef_sherif": "Youssef Sherif",
    "shahinda_jamal": "Shahinda Jamal",
    "mohammed_walid": "Mohammed Walid",
}

ROLE = "analyst"
MIN_PASSWORD_LENGTH = 12
def _pick_hash_method():
    # scrypt is preferred; fall back to PBKDF2-SHA256 on Python builds without it.
    try:
        import hashlib
        hashlib.scrypt(b"x", salt=b"y", n=2, r=1, p=1)
        return "scrypt"
    except (AttributeError, ValueError):
        return "pbkdf2:sha256:600000"


HASH_METHOD = _pick_hash_method()

MAX_FAILURES = 5
LOCKOUT_SECONDS = 300
SESSION_HOURS = 8

_lock = threading.Lock()
_failures = {}   # key -> [count, first_failure_ts]


def utc_now():
    return datetime.now(timezone.utc).isoformat()


# ---------------------------------------------------------------- storage

def _write_private(path, text):
    INSTANCE_DIR.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, path)


def load_accounts():
    if not ACCOUNTS_FILE.is_file():
        return {}
    data = json.loads(ACCOUNTS_FILE.read_text(encoding="utf-8"))
    accounts = data.get("accounts", {}) if isinstance(data, dict) else {}
    # Only the three recognised analysts are ever honoured.
    return {u: a for u, a in accounts.items() if u in ANALYSTS and isinstance(a, dict)}


def save_accounts(accounts):
    payload = {
        "format": "depi-p5-analyst-accounts/1",
        "note": "Local only. Contains password hashes, never plaintext. Do not commit.",
        "accounts": accounts,
    }
    _write_private(ACCOUNTS_FILE, json.dumps(payload, indent=2))


def get_secret_key():
    if SECRET_FILE.is_file():
        key = SECRET_FILE.read_text(encoding="utf-8").strip()
        if len(key) >= 64:
            return key
    key = secrets.token_hex(32)
    _write_private(SECRET_FILE, key)
    return key


def accounts_ready():
    return bool(load_accounts())


# ---------------------------------------------------------------- passwords

def validate_new_password(username, password):
    problems = []
    if len(password) < MIN_PASSWORD_LENGTH:
        problems.append(f"at least {MIN_PASSWORD_LENGTH} characters")
    if password.lower() == username.lower() or username.lower() in password.lower():
        problems.append("must not contain the username")
    classes = sum(bool(any(f(c) for c in password)) for f in
                  (str.islower, str.isupper, str.isdigit, lambda c: not c.isalnum()))
    if classes < 3:
        problems.append("use at least three of: lower case, upper case, digits, symbols")
    return problems


def set_password(username, password, display_name=None):
    if username not in ANALYSTS:
        raise ValueError("Unknown analyst account")
    problems = validate_new_password(username, password)
    if problems:
        raise ValueError("Password rejected: " + "; ".join(problems))
    accounts = load_accounts()
    previous = accounts.get(username, {})
    accounts[username] = {
        "display_name": (display_name or previous.get("display_name") or ANALYSTS[username]).strip(),
        "role": ROLE,
        "password_hash": generate_password_hash(password, method=HASH_METHOD),
        "active": True,
        "password_set_utc": utc_now(),
        "created_utc": previous.get("created_utc") or utc_now(),
    }
    save_accounts(accounts)
    return accounts[username]


def set_active(username, active):
    accounts = load_accounts()
    if username not in accounts:
        raise ValueError("Account is not provisioned")
    accounts[username]["active"] = bool(active)
    save_accounts(accounts)


# ---------------------------------------------------------------- login throttling

def _throttle_keys(username, client):
    return ("user:" + username.lower(), "client:" + str(client))


def is_locked(username, client):
    now = time.time()
    with _lock:
        for key in _throttle_keys(username, client):
            entry = _failures.get(key)
            if entry and entry[0] >= MAX_FAILURES and now - entry[1] < LOCKOUT_SECONDS:
                return True
            if entry and now - entry[1] >= LOCKOUT_SECONDS:
                _failures.pop(key, None)
    return False


def _record_failure(username, client):
    now = time.time()
    with _lock:
        for key in _throttle_keys(username, client):
            entry = _failures.get(key)
            if not entry or now - entry[1] >= LOCKOUT_SECONDS:
                _failures[key] = [1, now]
            else:
                entry[0] += 1


def _clear_failures(username, client):
    with _lock:
        for key in _throttle_keys(username, client):
            _failures.pop(key, None)


def reset_throttling():
    with _lock:
        _failures.clear()


# A real hash used to keep timing similar when the username is unknown.
_DUMMY_HASH = generate_password_hash(secrets.token_hex(16), method=HASH_METHOD)


def authenticate(username, password, client):
    """Return the account dict on success, None on failure. Raises PermissionError when locked."""
    username = (username or "").strip().lower()
    if is_locked(username, client):
        raise PermissionError("Too many failed sign-in attempts. Try again in a few minutes.")
    account = load_accounts().get(username)
    stored = account.get("password_hash") if account else _DUMMY_HASH
    ok = check_password_hash(stored, password or "")
    if not ok or not account or not account.get("active", False):
        _record_failure(username, client)
        return None
    _clear_failures(username, client)
    return {"username": username, "display_name": account["display_name"], "role": account.get("role", ROLE)}


# ---------------------------------------------------------------- CSRF

def new_csrf_token():
    return secrets.token_urlsafe(32)


def csrf_matches(expected, supplied):
    return bool(expected) and bool(supplied) and hmac.compare_digest(str(expected), str(supplied))
