import atexit
import base64
import ctypes
import ctypes.wintypes as wintypes
import hashlib
import hmac
import os
import re
import stat
import tempfile
import time
from colorama import Style

from core import theme
from core.crypto import (
    FORMAT_VERSION,
    MAX_VAULT_BYTES,
    decrypt_with_header,
    derive_key,
    encrypt_with_key,
    needs_kdf_migration,
    zero_bytearray,
)
from core.password_gen import (
    MAX_PASSWORD_LENGTH,
    MIN_PASSWORD_LENGTH,
    generate_password,
    generate_salt,
)

if os.name == "nt":
    import msvcrt
else:
    import fcntl


def _default_vault_dir() -> str:
    env_dir = os.environ.get("CREDMAN_VAULT_DIR", "").strip()
    if env_dir:
        return os.path.abspath(os.path.expanduser(env_dir))
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
        return os.path.join(os.path.abspath(base), "credman", "vaults")
    base = os.environ.get("XDG_DATA_HOME") or os.path.join(
        os.path.expanduser("~"), ".local", "share"
    )
    return os.path.join(os.path.abspath(base), "credman", "vaults")


VAULT_DIR = _default_vault_dir()

VAULT_NAME_PATTERN = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
WINDOWS_RESERVED_NAMES = {
    "CON",
    "PRN",
    "AUX",
    "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
}

MAX_OPEN_ATTEMPTS = 3
MAX_VERIFY_ATTEMPTS = 5
BASE_LOCKOUT_SECONDS = 5.0
MAX_LOCKOUT_SECONDS = 300.0

MASTER_MIN_LENGTH = 12
CUSTOM_MIN_LENGTH = 8

ACTIVE_VAULT_NAME: str | None = None
ACTIVE_VAULT_DATA: dict | None = None
ACTIVE_VAULT_KEY: bytearray | None = None
ACTIVE_VAULT_KDF: dict | None = None
ACTIVE_VAULT_DIRTY: bool = False
ACTIVE_VAULT_LOCK_FD: int | None = None
ACTIVE_VAULT_FILE_HASH: str | None = None
ACTIVE_VAULT_NEEDS_MIGRATION: bool = False

_OPEN_FAILURES: dict[str, tuple[int, float]] = {}
_VERIFY_FAILURES: int = 0
_VERIFY_LOCKED_UNTIL: float = 0.0
_WINDOWS_USER_SID: str | None = None


def _get_windows_user_sid() -> str:
    global _WINDOWS_USER_SID
    if _WINDOWS_USER_SID is not None:
        return _WINDOWS_USER_SID

    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    TOKEN_QUERY = 0x0008
    TokenUser = 1

    class SID_AND_ATTRIBUTES(ctypes.Structure):
        _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", wintypes.DWORD)]

    class TOKEN_USER(ctypes.Structure):
        _fields_ = [("User", SID_AND_ATTRIBUTES)]

    advapi32.OpenProcessToken.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.HANDLE),
    ]
    advapi32.OpenProcessToken.restype = wintypes.BOOL
    advapi32.GetTokenInformation.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    advapi32.GetTokenInformation.restype = wintypes.BOOL
    advapi32.ConvertSidToStringSidW.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.LPWSTR),
    ]
    advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE

    token = wintypes.HANDLE()
    if not advapi32.OpenProcessToken(
        kernel32.GetCurrentProcess(), TOKEN_QUERY, ctypes.byref(token)
    ):
        raise ctypes.WinError(ctypes.get_last_error())

    try:
        needed = wintypes.DWORD()
        advapi32.GetTokenInformation(token, TokenUser, None, 0, ctypes.byref(needed))
        buf = ctypes.create_string_buffer(needed.value)
        if not advapi32.GetTokenInformation(
            token, TokenUser, buf, needed, ctypes.byref(needed)
        ):
            raise ctypes.WinError(ctypes.get_last_error())

        tu = ctypes.cast(buf, ctypes.POINTER(TOKEN_USER)).contents
        sid_ptr = wintypes.LPWSTR()
        if not advapi32.ConvertSidToStringSidW(tu.User.Sid, ctypes.byref(sid_ptr)):
            raise ctypes.WinError(ctypes.get_last_error())

        try:
            _WINDOWS_USER_SID = sid_ptr.value
            return _WINDOWS_USER_SID
        finally:
            kernel32.LocalFree(sid_ptr)
    finally:
        kernel32.CloseHandle(token)


def _restrict_windows_acl(path: str, is_dir: bool = False) -> None:
    sid_str = _get_windows_user_sid()
    sddl = (
        f"D:P(A;OICI;FA;;;{sid_str})" if is_dir else f"D:P(A;;FA;;;{sid_str})"
    )

    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    SE_FILE_OBJECT = 1
    DACL_SECURITY_INFORMATION = 0x00000004
    PROTECTED_DACL_SECURITY_INFORMATION = 0x80000000

    advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(wintypes.ULONG),
    ]
    advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = (
        wintypes.BOOL
    )
    advapi32.GetSecurityDescriptorDacl.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.BOOL),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(wintypes.BOOL),
    ]
    advapi32.GetSecurityDescriptorDacl.restype = wintypes.BOOL
    advapi32.SetNamedSecurityInfoW.argtypes = [
        wintypes.LPWSTR,
        ctypes.c_int,
        wintypes.DWORD,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
    ]
    advapi32.SetNamedSecurityInfoW.restype = wintypes.DWORD
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]

    sd = ctypes.c_void_p()
    if not advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
        sddl, 1, ctypes.byref(sd), None
    ):
        raise ctypes.WinError(ctypes.get_last_error())

    try:
        dacl_present = wintypes.BOOL()
        dacl = ctypes.c_void_p()
        dacl_defaulted = wintypes.BOOL()
        if not advapi32.GetSecurityDescriptorDacl(
            sd,
            ctypes.byref(dacl_present),
            ctypes.byref(dacl),
            ctypes.byref(dacl_defaulted),
        ):
            raise ctypes.WinError(ctypes.get_last_error())

        err = advapi32.SetNamedSecurityInfoW(
            os.path.abspath(path),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            None,
            None,
            dacl,
            None,
        )
        if err != 0:
            raise ctypes.WinError(err)
    finally:
        kernel32.LocalFree(sd)


def _restrict_permissions(path: str, is_dir: bool = False) -> None:
    if os.name == "nt":
        _restrict_windows_acl(path, is_dir=is_dir)
    else:
        mode = 0o700 if is_dir else (stat.S_IRUSR | stat.S_IWUSR)
        os.chmod(path, mode)


def validate_vault_name(name: str) -> str:
    if not isinstance(name, str) or not VAULT_NAME_PATTERN.fullmatch(name):
        raise ValueError(
            "Invalid vault name. Use 1-64 characters: letters, digits, '_' or '-'."
        )
    if name.upper() in WINDOWS_RESERVED_NAMES:
        raise ValueError("Invalid vault name: reserved device name.")
    return name


def _ensure_vault_dir() -> str:
    if os.path.islink(VAULT_DIR):
        raise OSError("Vault directory cannot be a symbolic link")
    os.makedirs(VAULT_DIR, exist_ok=True)
    _restrict_permissions(VAULT_DIR, is_dir=True)
    return VAULT_DIR


def _safe_resolve_in_vault_dir(filename: str) -> str:
    real_dir = os.path.realpath(VAULT_DIR)
    candidate = os.path.join(VAULT_DIR, filename)
    if os.path.islink(candidate):
        raise OSError("Vault files cannot be symbolic links")
    real_candidate = os.path.realpath(candidate)
    if (
        os.path.commonpath([real_dir, real_candidate]) != real_dir
        or os.path.dirname(real_candidate) != real_dir
    ):
        raise ValueError("Invalid vault path outside vault directory")
    return candidate


def _vault_path(name: str) -> str:
    safe_name = validate_vault_name(name)
    return _safe_resolve_in_vault_dir(f"{safe_name}.enc")


def _lock_path(name: str) -> str:
    safe_name = validate_vault_name(name)
    return _safe_resolve_in_vault_dir(f".{safe_name}.lock")


def vault_exists(name: str) -> bool:
    return os.path.exists(_vault_path(name))


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _atomic_write(path: str, payload: bytes) -> None:
    if os.path.islink(path):
        raise OSError("Refusing to write through symbolic link")

    parent_dir = os.path.dirname(os.path.abspath(path))
    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=parent_dir,
            prefix=".credman_",
            suffix=".tmp",
            delete=False,
        ) as tmp_file:
            tmp_path = tmp_file.name
            _restrict_permissions(tmp_path)
            tmp_file.write(payload)
            tmp_file.flush()
            os.fsync(tmp_file.fileno())

        os.replace(tmp_path, path)
        tmp_path = None
        _restrict_permissions(path)

        if os.name != "nt":
            dir_fd = os.open(parent_dir, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
    finally:
        if tmp_path is not None and os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass


def _acquire_lock(name: str) -> int:
    _ensure_vault_dir()
    lock_file = _lock_path(name)
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(lock_file, flags, 0o600)
    try:
        _restrict_permissions(lock_file)
        if os.name == "nt":
            if os.fstat(fd).st_size == 0:
                os.write(fd, b"\x00")
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        else:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return fd
    except OSError as e:
        os.close(fd)
        raise RuntimeError(f"Vault '{name}' is locked by another process") from e


def _release_lock(fd: int | None) -> None:
    if fd is None:
        return
    try:
        if os.name == "nt":
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        else:
            fcntl.flock(fd, fcntl.LOCK_UN)
    except OSError:
        pass
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def validate_password_strength(
    password: str,
    label: str = "Password",
    min_length: int = MASTER_MIN_LENGTH,
) -> None:
    if not isinstance(password, str) or not password or not password.strip():
        raise ValueError(f"{label} cannot be empty")
    if any(ord(c) < 32 or ord(c) == 127 for c in password):
        raise ValueError(f"{label} cannot contain control characters")
    if len(password) < min_length:
        raise ValueError(f"{label} must be at least {min_length} characters long")
    if not any(c.isupper() for c in password):
        raise ValueError(f"{label} must contain at least one uppercase letter")
    if not any(c.islower() for c in password):
        raise ValueError(f"{label} must contain at least one lowercase letter")
    if not any(c.isdigit() for c in password):
        raise ValueError(f"{label} must contain at least one digit")
    if not any(not c.isalnum() and not c.isspace() for c in password):
        raise ValueError(f"{label} must contain at least one special character")


def _validate_credential_text(value: object, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Vault schema error: '{field_name}' must be a non-empty string")
    cleaned = value.strip()
    if any(ord(c) < 32 or ord(c) == 127 for c in cleaned):
        raise ValueError(
            f"Vault schema error: '{field_name}' contains invalid control characters"
        )
    return cleaned


def validate_vault_data(data: object, is_legacy_v1: bool = False) -> dict:
    if not isinstance(data, dict):
        raise ValueError("Corrupted vault: root must be a JSON object")

    if is_legacy_v1:
        version = data.get("version", 1)
        revision = data.get("revision", 1)
        if version not in (1, FORMAT_VERSION):
            raise ValueError("Incompatible legacy vault version")
    else:
        if data.get("version") != FORMAT_VERSION:
            raise ValueError(
                f"Incompatible or missing vault version: {data.get('version')}"
            )
        revision = data.get("revision")

    if isinstance(revision, bool) or not isinstance(revision, int) or revision < 1:
        raise ValueError("Corrupted vault: invalid revision number")

    raw_creds = data.get("credentials")
    if not isinstance(raw_creds, list):
        raise ValueError("Corrupted vault: 'credentials' must be a list")

    seen_pairs: set[tuple[str, str]] = set()
    normalized_creds: list[dict] = []

    for entry in raw_creds:
        if not isinstance(entry, dict):
            raise ValueError("Corrupted vault: credential entry must be an object")

        service = _validate_credential_text(entry.get("service"), "service")
        username = _validate_credential_text(entry.get("username"), "username")
        pair = (service, username)
        if pair in seen_pairs:
            raise ValueError(
                f"Corrupted vault: duplicate credential for '{service}' ({username})"
            )
        seen_pairs.add(pair)

        mode = entry.get("mode")
        if mode not in ("generated", "custom"):
            raise ValueError(f"Corrupted vault: invalid credential mode '{mode}'")

        if mode == "custom":
            pwd = entry.get("password")
            if not isinstance(pwd, str) or not pwd:
                raise ValueError(
                    "Corrupted vault: custom credential missing valid password"
                )
            normalized_creds.append(
                {
                    "service": service,
                    "username": username,
                    "mode": "custom",
                    "password": pwd,
                }
            )
        else:
            salt_b64 = entry.get("salt")
            if not isinstance(salt_b64, str) or not salt_b64:
                raise ValueError(
                    "Corrupted or incompatible vault: generated credential missing salt"
                )
            try:
                salt_bytes = base64.urlsafe_b64decode(salt_b64.encode("ascii"))
            except Exception as e:
                raise ValueError(
                    "Corrupted vault: invalid generated credential salt"
                ) from e
            if len(salt_bytes) < 16:
                raise ValueError("Corrupted vault: generated credential salt too short")

            length = entry.get("length", 16)
            if (
                isinstance(length, bool)
                or not isinstance(length, int)
                or not (MIN_PASSWORD_LENGTH <= length <= MAX_PASSWORD_LENGTH)
            ):
                raise ValueError("Corrupted vault: invalid generated password length")

            kdf_tag = entry.get("kdf", "argon2id-v2")
            if kdf_tag != "argon2id-v2":
                raise ValueError(f"Unsupported credential generator version: {kdf_tag}")

            normalized_creds.append(
                {
                    "service": service,
                    "username": username,
                    "mode": "generated",
                    "salt": salt_b64,
                    "length": length,
                    "kdf": "argon2id-v2",
                }
            )

    return {
        "version": FORMAT_VERSION,
        "revision": revision,
        "credentials": normalized_creds,
    }


def _clear_active_state() -> None:
    global ACTIVE_VAULT_NAME
    global ACTIVE_VAULT_DATA
    global ACTIVE_VAULT_KEY
    global ACTIVE_VAULT_KDF
    global ACTIVE_VAULT_DIRTY
    global ACTIVE_VAULT_LOCK_FD
    global ACTIVE_VAULT_FILE_HASH
    global ACTIVE_VAULT_NEEDS_MIGRATION
    global _VERIFY_FAILURES
    global _VERIFY_LOCKED_UNTIL

    zero_bytearray(ACTIVE_VAULT_KEY)
    ACTIVE_VAULT_KEY = None

    if isinstance(ACTIVE_VAULT_DATA, dict):
        creds = ACTIVE_VAULT_DATA.get("credentials")
        if isinstance(creds, list):
            for cred in creds:
                if isinstance(cred, dict):
                    cred.clear()
            creds.clear()
        ACTIVE_VAULT_DATA.clear()
    ACTIVE_VAULT_DATA = None

    _release_lock(ACTIVE_VAULT_LOCK_FD)
    ACTIVE_VAULT_LOCK_FD = None
    ACTIVE_VAULT_NAME = None
    ACTIVE_VAULT_KDF = None
    ACTIVE_VAULT_DIRTY = False
    ACTIVE_VAULT_FILE_HASH = None
    ACTIVE_VAULT_NEEDS_MIGRATION = False
    _VERIFY_FAILURES = 0
    _VERIFY_LOCKED_UNTIL = 0.0


atexit.register(_clear_active_state)


def get_active_vault() -> str | None:
    return ACTIVE_VAULT_NAME


def is_open() -> bool:
    return ACTIVE_VAULT_DATA is not None


def has_unsaved_changes() -> bool:
    return is_open() and ACTIVE_VAULT_DIRTY


def _attempt_key(name: str) -> str:
    return f"{os.path.realpath(VAULT_DIR)}:{name}"


def _check_open_rate_limit(name: str) -> tuple[str, int]:
    attempt_id = _attempt_key(name)
    fail_count, locked_until = _OPEN_FAILURES.get(attempt_id, (0, 0.0))
    now = time.monotonic()
    if now < locked_until:
        wait = locked_until - now
        raise PermissionError(
            f"Too many failed attempts for '{name}'. Try again in {wait:.1f}s."
        )
    return attempt_id, fail_count


def _record_open_failure(attempt_id: str, fail_count: int) -> None:
    fail_count += 1
    new_locked_until = 0.0
    if fail_count >= MAX_OPEN_ATTEMPTS:
        delay = min(
            BASE_LOCKOUT_SECONDS * (2 ** (fail_count - MAX_OPEN_ATTEMPTS)),
            MAX_LOCKOUT_SECONDS,
        )
        new_locked_until = time.monotonic() + delay
    _OPEN_FAILURES[attempt_id] = (fail_count, new_locked_until)


def _verify_active_password(password: str) -> None:
    global _VERIFY_FAILURES, _VERIFY_LOCKED_UNTIL

    now = time.monotonic()
    if now < _VERIFY_LOCKED_UNTIL:
        wait = _VERIFY_LOCKED_UNTIL - now
        raise PermissionError(
            f"Too many incorrect password attempts. Try again in {wait:.1f}s."
        )

    if not isinstance(password, str) or not password:
        _VERIFY_FAILURES += 1
        raise ValueError("Incorrect password")

    candidate_key = None
    try:
        candidate_key, _ = derive_key(password, ACTIVE_VAULT_KDF)
        if ACTIVE_VAULT_KEY is None or not hmac.compare_digest(
            bytes(candidate_key), bytes(ACTIVE_VAULT_KEY)
        ):
            _VERIFY_FAILURES += 1
            if _VERIFY_FAILURES >= MAX_VERIFY_ATTEMPTS:
                delay = min(
                    BASE_LOCKOUT_SECONDS
                    * (2 ** (_VERIFY_FAILURES - MAX_VERIFY_ATTEMPTS)),
                    MAX_LOCKOUT_SECONDS,
                )
                _VERIFY_LOCKED_UNTIL = time.monotonic() + delay
            raise ValueError("Incorrect password")
        _VERIFY_FAILURES = 0
        _VERIFY_LOCKED_UNTIL = 0.0
    finally:
        zero_bytearray(candidate_key)


def init_vault(name: str, password: str) -> None:
    validate_vault_name(name)
    validate_password_strength(
        password, label="Master password", min_length=MASTER_MIN_LENGTH
    )

    _ensure_vault_dir()
    path = _vault_path(name)
    if os.path.exists(path):
        raise FileExistsError("Vault already exists")

    lock_fd = _acquire_lock(name)
    try:
        if os.path.exists(path):
            raise FileExistsError("Vault already exists")

        data = {"version": FORMAT_VERSION, "revision": 1, "credentials": []}
        key_buf, kdf_spec = derive_key(password)
        try:
            encrypted = encrypt_with_key(data, key_buf, kdf_spec)
        finally:
            zero_bytearray(key_buf)

        _atomic_write(path, encrypted)
    finally:
        _release_lock(lock_fd)


def open_vault(name: str, password: str) -> None:
    global ACTIVE_VAULT_NAME
    global ACTIVE_VAULT_DATA
    global ACTIVE_VAULT_KEY
    global ACTIVE_VAULT_KDF
    global ACTIVE_VAULT_DIRTY
    global ACTIVE_VAULT_LOCK_FD
    global ACTIVE_VAULT_FILE_HASH
    global ACTIVE_VAULT_NEEDS_MIGRATION

    validate_vault_name(name)

    if is_open():
        if ACTIVE_VAULT_DIRTY:
            raise RuntimeError(
                f"Vault '{ACTIVE_VAULT_NAME}' has unsaved changes. Save or close it first."
            )
        raise RuntimeError(
            f"Vault '{ACTIVE_VAULT_NAME}' is already open. Close it before opening another."
        )

    attempt_id, fail_count = _check_open_rate_limit(name)

    path = _vault_path(name)
    if not os.path.exists(path):
        raise FileNotFoundError("Vault does not exist")

    if os.path.getsize(path) > MAX_VAULT_BYTES:
        raise ValueError("Vault file exceeds maximum allowed size")

    lock_fd = _acquire_lock(name)
    key_buf = None
    try:
        with open(path, "rb") as file:
            encrypted = file.read()

        try:
            raw_data, key_buf, kdf_spec, is_legacy = decrypt_with_header(
                encrypted, password
            )
        except ValueError as e:
            _record_open_failure(attempt_id, fail_count)
            raise ValueError("Incorrect password or corrupted vault file") from e

        try:
            data = validate_vault_data(raw_data, is_legacy_v1=is_legacy)
        except ValueError:
            zero_bytearray(key_buf)
            key_buf = None
            raise

        _OPEN_FAILURES.pop(attempt_id, None)

        ACTIVE_VAULT_NAME = name
        ACTIVE_VAULT_DATA = data
        ACTIVE_VAULT_KEY = key_buf
        ACTIVE_VAULT_KDF = kdf_spec
        ACTIVE_VAULT_DIRTY = False
        ACTIVE_VAULT_LOCK_FD = lock_fd
        ACTIVE_VAULT_FILE_HASH = _sha256_hex(encrypted)
        ACTIVE_VAULT_NEEDS_MIGRATION = is_legacy or needs_kdf_migration(kdf_spec)
        lock_fd = None
    finally:
        if lock_fd is not None:
            _release_lock(lock_fd)


def save_active_vault(password: str | None = None) -> None:
    global ACTIVE_VAULT_KEY
    global ACTIVE_VAULT_KDF
    global ACTIVE_VAULT_DIRTY
    global ACTIVE_VAULT_FILE_HASH
    global ACTIVE_VAULT_NEEDS_MIGRATION

    if not is_open():
        raise RuntimeError("No vault is open")

    if password is not None:
        _verify_active_password(password)
        new_key, new_kdf = derive_key(password)
        zero_bytearray(ACTIVE_VAULT_KEY)
        ACTIVE_VAULT_KEY = new_key
        ACTIVE_VAULT_KDF = new_kdf

    path = _vault_path(ACTIVE_VAULT_NAME)
    if os.path.exists(path):
        with open(path, "rb") as file:
            current_hash = _sha256_hex(file.read())
        if ACTIVE_VAULT_FILE_HASH is not None and not hmac.compare_digest(
            current_hash, ACTIVE_VAULT_FILE_HASH
        ):
            raise RuntimeError(
                "Vault file was modified externally; aborting save to prevent data loss"
            )

    validated = validate_vault_data(ACTIVE_VAULT_DATA)
    old_revision = validated["revision"]
    validated["revision"] = old_revision + 1

    try:
        encrypted = encrypt_with_key(validated, ACTIVE_VAULT_KEY, ACTIVE_VAULT_KDF)
        _atomic_write(path, encrypted)
    except Exception:
        validated["revision"] = old_revision
        raise

    ACTIVE_VAULT_DATA["revision"] = validated["revision"]
    ACTIVE_VAULT_FILE_HASH = _sha256_hex(encrypted)
    ACTIVE_VAULT_DIRTY = False
    ACTIVE_VAULT_NEEDS_MIGRATION = False


def close_vault(password: str | None = None, discard: bool = False) -> None:
    if not is_open():
        raise RuntimeError("No vault is open")

    if discard:
        _clear_active_state()
        return

    if password is not None:
        _verify_active_password(password)
        if ACTIVE_VAULT_DIRTY or ACTIVE_VAULT_NEEDS_MIGRATION:
            save_active_vault(password=password)
    elif ACTIVE_VAULT_DIRTY:
        raise ValueError(
            "Vault has unsaved changes; provide password to save or discard explicitly"
        )

    _clear_active_state()


def delete_vault(name: str, password: str) -> None:
    validate_vault_name(name)

    if is_open() and ACTIVE_VAULT_NAME == name:
        raise RuntimeError(f"Vault '{name}' is currently open. Close it before deleting.")

    attempt_id, fail_count = _check_open_rate_limit(name)

    path = _vault_path(name)
    if not os.path.exists(path):
        raise FileNotFoundError("Vault does not exist")

    if os.path.getsize(path) > MAX_VAULT_BYTES:
        raise ValueError("Vault file exceeds maximum allowed size")

    lock_fd = _acquire_lock(name)
    key_buf = None
    try:
        with open(path, "rb") as file:
            encrypted = file.read()

        try:
            _, key_buf, _, _ = decrypt_with_header(encrypted, password)
        except ValueError as e:
            _record_open_failure(attempt_id, fail_count)
            raise ValueError("Incorrect password or corrupted vault file") from e
        finally:
            zero_bytearray(key_buf)

        _OPEN_FAILURES.pop(attempt_id, None)
        os.remove(path)
    finally:
        _release_lock(lock_fd)

    try:
        os.remove(_lock_path(name))
    except OSError:
        pass


def find_credential(service: str, username: str) -> dict | None:
    if not is_open():
        raise RuntimeError("No vault is open")

    for cred in ACTIVE_VAULT_DATA["credentials"]:
        if cred["service"] == service and cred["username"] == username:
            return cred
    return None


def add_credential(
    service: str,
    username: str,
    mode: str,
    password: str | None = None,
    length: int = 16,
) -> None:
    global ACTIVE_VAULT_DIRTY

    if not is_open():
        raise RuntimeError("No vault is open")

    service = _validate_credential_text(service, "service")
    username = _validate_credential_text(username, "username")

    if find_credential(service, username):
        raise ValueError("Credential already exists")

    if mode not in ("generated", "custom"):
        raise ValueError("Invalid mode")

    if mode == "custom":
        validate_password_strength(
            password, label="Custom password", min_length=CUSTOM_MIN_LENGTH
        )
        cred = {
            "service": service,
            "username": username,
            "mode": "custom",
            "password": password,
        }
    else:
        if (
            isinstance(length, bool)
            or not isinstance(length, int)
            or not (MIN_PASSWORD_LENGTH <= length <= MAX_PASSWORD_LENGTH)
        ):
            raise ValueError(
                f"Password length must be between {MIN_PASSWORD_LENGTH} and {MAX_PASSWORD_LENGTH}"
            )
        salt = generate_salt(16)
        cred = {
            "service": service,
            "username": username,
            "mode": "generated",
            "salt": base64.urlsafe_b64encode(salt).decode("ascii"),
            "length": length,
            "kdf": "argon2id-v2",
        }

    ACTIVE_VAULT_DATA["credentials"].append(cred)
    ACTIVE_VAULT_DIRTY = True


def list_creds() -> list[tuple[str, str]]:
    if not is_open():
        raise RuntimeError("No vault is open")

    return [
        (cred["service"], cred["username"]) for cred in ACTIVE_VAULT_DATA["credentials"]
    ]


def list_vaults() -> list[str]:
    if not os.path.exists(VAULT_DIR) or os.path.islink(VAULT_DIR):
        print(f"\n{theme.AMBER}No vaults found.{Style.RESET_ALL}\n")
        return []

    vaults: list[str] = []
    for filename in sorted(os.listdir(VAULT_DIR)):
        if filename.endswith(".enc"):
            candidate_path = os.path.join(VAULT_DIR, filename)
            if os.path.islink(candidate_path) or not os.path.isfile(candidate_path):
                continue
            vault_name = filename[:-4]
            try:
                validate_vault_name(vault_name)
            except ValueError:
                continue
            vaults.append(vault_name)

    if vaults:
        print(f"\n{theme.SAGE}Available vaults:{Style.RESET_ALL}")
        for vault_name in vaults:
            print(
                f"  {theme.CLAY}●{Style.RESET_ALL} {theme.AMBER}{vault_name}{Style.RESET_ALL}"
            )
        print()
    else:
        print(f"\n{theme.AMBER}No vaults found.{Style.RESET_ALL}\n")

    return vaults


def get_password(service: str, username: str, master_password: str) -> str:
    if not is_open():
        raise RuntimeError("No vault is open")

    _verify_active_password(master_password)

    clean_service = _validate_credential_text(service, "service")
    clean_username = _validate_credential_text(username, "username")

    cred = find_credential(clean_service, clean_username)
    if not cred:
        raise ValueError("Credential not found")

    if cred["mode"] == "generated":
        salt = base64.urlsafe_b64decode(cred["salt"].encode("ascii"))
        return generate_password(
            master_password,
            cred["service"],
            cred["username"],
            length=cred.get("length", 16),
            salt=salt,
        )

    return cred["password"]
