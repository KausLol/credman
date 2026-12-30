import base64
import json
import os
import stat
import struct
import subprocess

import pyperclip
import pytest
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

import core.vault as vault
import project
from core.crypto import (
    DEFAULT_ARGON2_PARAMS,
    MAGIC_V2,
    decrypt,
    decrypt_with_header,
    encrypt,
    needs_kdf_migration,
)
from core.password_gen import generate_password, generate_random_password, generate_salt
from core.vault import (
    add_credential,
    close_vault,
    delete_vault,
    get_active_vault,
    get_password,
    has_unsaved_changes,
    init_vault,
    is_open,
    list_creds,
    open_vault,
    save_active_vault,
    validate_password_strength,
    validate_vault_name,
    vault_exists,
)

MASTER_PASS = "StrongMaster!123"
MASTER_PASS_2 = "AnotherStrong!456"
CUSTOM_PASS = "CustomPass!1"


@pytest.fixture(autouse=True)
def isolated_vault_env(tmp_path, monkeypatch):
    vault_dir = tmp_path / "vaults"
    monkeypatch.setattr(vault, "VAULT_DIR", str(vault_dir))
    vault._clear_active_state()
    vault._OPEN_FAILURES.clear()
    yield vault_dir
    vault._clear_active_state()
    vault._OPEN_FAILURES.clear()


def test_command_basic():
    assert project.command([]) is True
    assert project.command(["help"]) is True
    assert project.command(["invalid"]) is True


def test_exit_cmd():
    assert project.exit_cmd() is False


def test_repl_quoted_args_with_spaces(monkeypatch):
    init_vault("space_vault", MASTER_PASS)
    open_vault("space_vault", MASTER_PASS)

    commands_iter = iter(
        [
            'add "Google Workspace" "jane doe" custom',
            "list",
            "exit",
        ]
    )
    getpass_iter = iter([CUSTOM_PASS, CUSTOM_PASS, MASTER_PASS])

    monkeypatch.setattr("builtins.input", lambda _prompt="": next(commands_iter))
    monkeypatch.setattr("getpass.getpass", lambda _prompt="": next(getpass_iter))

    project.repl()

    assert not is_open()
    open_vault("space_vault", MASTER_PASS)
    assert list_creds() == [("Google Workspace", "jane doe")]
    assert get_password("Google Workspace", "jane doe", MASTER_PASS) == CUSTOM_PASS


def test_repl_unclosed_quote_does_not_crash(monkeypatch, capsys):
    commands_iter = iter(['add "unclosed quote', "exit"])
    monkeypatch.setattr("builtins.input", lambda _prompt="": next(commands_iter))

    project.repl()
    assert "Invalid input syntax" in capsys.readouterr().out


def test_repl_eof_saves_or_exits_cleanly(monkeypatch):
    init_vault("eof_vault", MASTER_PASS)
    open_vault("eof_vault", MASTER_PASS)
    add_credential("github", "user", "generated")

    def raise_eof(_prompt=""):
        raise EOFError

    monkeypatch.setattr("builtins.input", raise_eof)
    project.repl()
    assert not is_open()


def test_generate_password_deterministic_and_complex():
    salt = generate_salt(16)
    pwd = generate_password(MASTER_PASS, "github", "user", 16, salt=salt)
    pwd2 = generate_password(MASTER_PASS, "github", "user", 16, salt=salt)
    assert len(pwd) == 16
    assert pwd == pwd2
    assert any(c.isupper() for c in pwd)
    assert any(c.islower() for c in pwd)
    assert any(c.isdigit() for c in pwd)
    assert any(not c.isalnum() for c in pwd)


def test_generate_password_no_concatenation_ambiguity():
    salt = generate_salt(16)
    p1 = generate_password(MASTER_PASS, "ab", "c", 16, salt=salt)
    p2 = generate_password(MASTER_PASS, "a", "bc", 16, salt=salt)
    assert p1 != p2


def test_generate_password_independent_salts_differ():
    s1 = generate_salt(16)
    s2 = generate_salt(16)
    assert s1 != s2
    assert generate_password(MASTER_PASS, "github", "user", 16, salt=s1) != generate_password(
        MASTER_PASS, "github", "user", 16, salt=s2
    )


def test_generate_random_password():
    p1 = generate_random_password(20)
    p2 = generate_random_password(20)
    assert len(p1) == 20 and len(p2) == 20
    assert p1 != p2


def test_encrypt_decrypt_roundtrip_and_v2_header():
    data = {"test": "value"}
    encrypted = encrypt(data, MASTER_PASS)
    assert isinstance(encrypted, bytes)
    assert encrypted.startswith(MAGIC_V2)

    header_len = struct.unpack(">I", encrypted[len(MAGIC_V2) : len(MAGIC_V2) + 4])[0]
    header = json.loads(encrypted[len(MAGIC_V2) + 4 : len(MAGIC_V2) + 4 + header_len])
    assert header["v"] == 2
    assert header["kdf"] == "argon2id"
    assert header["kdf_params"] == DEFAULT_ARGON2_PARAMS
    assert header["cipher"] == "aes-256-gcm"

    with pytest.raises(ValueError):
        decrypt(encrypted, "WrongPass!999")

    assert decrypt(encrypted, MASTER_PASS) == data


def test_tampered_header_kdf_metadata_fails_aad():
    data = {"version": 2, "revision": 1, "credentials": []}
    encrypted = encrypt(data, MASTER_PASS)
    tampered = bytearray(encrypted)
    tampered[-1] ^= 0xFF
    with pytest.raises(ValueError):
        decrypt(bytes(tampered), MASTER_PASS)


def test_tampered_kdf_header_iterations_rejected():
    data = {"version": 2, "revision": 1, "credentials": []}
    encrypted = encrypt(data, MASTER_PASS)
    header_len = struct.unpack(">I", encrypted[len(MAGIC_V2) : len(MAGIC_V2) + 4])[0]
    header = json.loads(encrypted[len(MAGIC_V2) + 4 : len(MAGIC_V2) + 4 + header_len])
    header["kdf_params"]["iterations"] = 2
    new_header_bytes = json.dumps(
        header, separators=(",", ":"), sort_keys=True, allow_nan=False
    ).encode("utf-8")
    rebuilt = (
        MAGIC_V2
        + struct.pack(">I", len(new_header_bytes))
        + new_header_bytes
        + encrypted[len(MAGIC_V2) + 4 + header_len :]
    )
    with pytest.raises(ValueError):
        decrypt(rebuilt, MASTER_PASS)


def test_legacy_v1_migration():
    salt = os.urandom(16)
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=480000)
    key = base64.urlsafe_b64encode(kdf.derive(MASTER_PASS.encode()))
    legacy_payload = json.dumps(
        {
            "credentials": [
                {
                    "service": "legacy",
                    "username": "alice",
                    "mode": "custom",
                    "password": CUSTOM_PASS,
                }
            ]
        }
    ).encode()
    legacy_token = salt + Fernet(key).encrypt(legacy_payload)

    vault_dir = os.path.abspath(vault.VAULT_DIR)
    os.makedirs(vault_dir, exist_ok=True)
    legacy_path = os.path.join(vault_dir, "legacy_v1.enc")
    with open(legacy_path, "wb") as f:
        f.write(legacy_token)

    open_vault("legacy_v1", MASTER_PASS)
    assert vault.ACTIVE_VAULT_NEEDS_MIGRATION is True
    assert list_creds() == [("legacy", "alice")]
    close_vault(MASTER_PASS)

    with open(legacy_path, "rb") as f:
        migrated_bytes = f.read()
    assert migrated_bytes.startswith(MAGIC_V2)
    _, _, kdf_spec, is_legacy = decrypt_with_header(migrated_bytes, MASTER_PASS)
    assert is_legacy is False
    assert not needs_kdf_migration(kdf_spec)


def test_vault_name_path_traversal_rejected():
    bad_names = [
        "../evil",
        "../../somewhere",
        "a/b",
        "a\\b",
        "vault.enc",
        "",
        ".",
        "..",
        "CON",
        "nul",
        "COM1",
        "bad name",
    ]
    for bad in bad_names:
        with pytest.raises(ValueError):
            validate_vault_name(bad)
        with pytest.raises(ValueError):
            init_vault(bad, MASTER_PASS)
        with pytest.raises(ValueError):
            open_vault(bad, MASTER_PASS)
        with pytest.raises(ValueError):
            delete_vault(bad, MASTER_PASS)


def test_unsaved_vault_cannot_be_silently_overwritten():
    init_vault("v1", MASTER_PASS)
    init_vault("v2", MASTER_PASS_2)

    open_vault("v1", MASTER_PASS)
    add_credential("github", "alice", "generated")
    assert has_unsaved_changes() is True

    with pytest.raises(RuntimeError, match="unsaved changes"):
        open_vault("v2", MASTER_PASS_2)

    assert get_active_vault() == "v1"
    close_vault(MASTER_PASS)
    open_vault("v2", MASTER_PASS_2)
    assert get_active_vault() == "v2"
    close_vault()


def test_plaintext_master_password_not_stored_and_keys_zeroed():
    init_vault("mem_vault", MASTER_PASS)
    open_vault("mem_vault", MASTER_PASS)

    assert not hasattr(vault, "ACTIVE_VAULT_PASSWORD")
    key_ref = vault.ACTIVE_VAULT_KEY
    assert isinstance(key_ref, bytearray)
    assert any(b != 0 for b in key_ref)

    close_vault()
    assert vault.ACTIVE_VAULT_KEY is None
    assert all(b == 0 for b in key_ref)


def test_atomic_write_preserves_existing_vault_on_failure(monkeypatch):
    init_vault("atomic_vault", MASTER_PASS)
    open_vault("atomic_vault", MASTER_PASS)
    add_credential("svc1", "u1", "custom", CUSTOM_PASS)
    save_active_vault(MASTER_PASS)

    vault_file = os.path.join(vault.VAULT_DIR, "atomic_vault.enc")
    with open(vault_file, "rb") as f:
        before_bytes = f.read()

    add_credential("svc2", "u2", "custom", CUSTOM_PASS)

    def fail_replace(_src, _dst):
        raise OSError("Simulated replace failure")

    monkeypatch.setattr(os, "replace", fail_replace)
    with pytest.raises(OSError, match="Simulated"):
        save_active_vault(MASTER_PASS)

    with open(vault_file, "rb") as f:
        after_bytes = f.read()
    assert before_bytes == after_bytes
    close_vault(discard=True)


def test_open_rate_limit_enforced():
    init_vault("ratelimit_vault", MASTER_PASS)

    for _ in range(vault.MAX_OPEN_ATTEMPTS):
        with pytest.raises(ValueError, match="Incorrect password"):
            open_vault("ratelimit_vault", "WrongPassword!1")

    with pytest.raises(PermissionError, match="Too many failed attempts"):
        open_vault("ratelimit_vault", MASTER_PASS)


def test_concurrent_lock_and_external_modification_detection():
    init_vault("lock_vault", MASTER_PASS)
    open_vault("lock_vault", MASTER_PASS)

    with pytest.raises(RuntimeError, match="locked"):
        vault._acquire_lock("lock_vault")

    add_credential("svc", "u", "custom", CUSTOM_PASS)
    vault.ACTIVE_VAULT_FILE_HASH = "0" * 64
    with pytest.raises(RuntimeError, match="modified externally"):
        save_active_vault(MASTER_PASS)

    close_vault(discard=True)


def test_password_strength_validation():
    for weak in ["short", "alllowercase1!", "ALLUPPERCASE1!", "NoDigitsHere!", "NoSymbol12345"]:
        with pytest.raises(ValueError):
            validate_password_strength(weak, min_length=12)

    init_vault("strength_vault", MASTER_PASS)
    open_vault("strength_vault", MASTER_PASS)

    with pytest.raises(ValueError):
        add_credential("svc", "user", "custom", "weak")

    add_credential("svc", "user", "custom", CUSTOM_PASS)
    close_vault(MASTER_PASS)


def test_malformed_vault_schema_rejected():
    init_vault("schema_vault", MASTER_PASS)
    vault_file = os.path.join(vault.VAULT_DIR, "schema_vault.enc")

    bad_payloads = [
        {"version": 99, "revision": 1, "credentials": []},
        {"version": 2, "revision": 0, "credentials": []},
        {"version": 2, "revision": 1, "credentials": "not-a-list"},
        {
            "version": 2,
            "revision": 1,
            "credentials": [{"service": "a", "username": "b", "mode": "generated"}],
        },
        {
            "version": 2,
            "revision": 1,
            "credentials": [
                {"service": "a", "username": "b", "mode": "custom", "password": ""},
            ],
        },
    ]

    for bad in bad_payloads:
        with open(vault_file, "wb") as f:
            f.write(encrypt(bad, MASTER_PASS))
        vault._OPEN_FAILURES.clear()
        with pytest.raises(ValueError):
            open_vault("schema_vault", MASTER_PASS)


def test_file_permissions_restricted():
    init_vault("perm_vault", MASTER_PASS)
    vault_file = os.path.join(vault.VAULT_DIR, "perm_vault.enc")
    if os.name == "nt":
        out = subprocess.check_output(["icacls", vault_file], text=True)
        lines = [ln.strip() for ln in out.splitlines() if ":" in ln and "Successfully" not in ln]
        assert len(lines) == 1
        assert "(F)" in lines[0]
    else:
        mode = stat.S_IMODE(os.stat(vault_file).st_mode)
        assert mode == 0o600


def test_show_uses_clipboard_by_default_and_reveal_explicitly(monkeypatch, capsys):
    init_vault("show_vault", MASTER_PASS)
    open_vault("show_vault", MASTER_PASS)
    add_credential("github", "alice", "custom", CUSTOM_PASS)

    copied = {}

    def fake_copy(text):
        copied["value"] = text

    def fake_paste():
        return copied.get("value", "")

    monkeypatch.setattr(pyperclip, "copy", fake_copy)
    monkeypatch.setattr(pyperclip, "paste", fake_paste)
    monkeypatch.setattr("getpass.getpass", lambda _p="": MASTER_PASS)

    project.show_cmd("github", "alice", reveal=False)
    out = capsys.readouterr().out
    assert CUSTOM_PASS not in out
    assert "copied to clipboard" in out
    assert copied["value"] == CUSTOM_PASS

    project._clear_clipboard_now()
    assert copied["value"] == ""

    project.show_cmd("github", "alice", reveal=True)
    assert CUSTOM_PASS in capsys.readouterr().out

    close_vault(MASTER_PASS)


def test_generated_credential_roundtrip_and_cross_vault_isolation():
    init_vault("gen_a", MASTER_PASS)
    open_vault("gen_a", MASTER_PASS)
    add_credential("github", "alice", "generated")
    pwd_a_before = get_password("github", "alice", MASTER_PASS)
    close_vault(MASTER_PASS)

    open_vault("gen_a", MASTER_PASS)
    pwd_a_after = get_password("github", "alice", MASTER_PASS)
    assert pwd_a_before == pwd_a_after
    close_vault()

    init_vault("gen_b", MASTER_PASS)
    open_vault("gen_b", MASTER_PASS)
    add_credential("github", "alice", "generated")
    pwd_b = get_password("github", "alice", MASTER_PASS)
    close_vault(MASTER_PASS)

    assert pwd_a_after != pwd_b


def test_delete_vault_core_and_open_protection():
    init_vault("del_vault", MASTER_PASS)
    assert vault_exists("del_vault")

    open_vault("del_vault", MASTER_PASS)
    with pytest.raises(RuntimeError, match="currently open"):
        delete_vault("del_vault", MASTER_PASS)
    close_vault()

    with pytest.raises(ValueError, match="Incorrect password"):
        delete_vault("del_vault", "WrongPass!999")
    assert vault_exists("del_vault")

    delete_vault("del_vault", MASTER_PASS)
    assert not vault_exists("del_vault")


def test_delete_cmd_requires_exact_confirmation(monkeypatch, capsys):
    init_vault("cli_del", MASTER_PASS)

    monkeypatch.setattr("builtins.input", lambda _p="": "wrong confirmation")
    project.command(["delete", "cli_del"])
    assert "Deletion cancelled" in capsys.readouterr().out
    assert vault_exists("cli_del")

    monkeypatch.setattr("builtins.input", lambda _p="": "I want to delete cli_del")
    monkeypatch.setattr("getpass.getpass", lambda _p="": MASTER_PASS)
    project.command(["delete", "cli_del"])
    assert "deleted" in capsys.readouterr().out
    assert not vault_exists("cli_del")


def test_cli_exit_argument_exits_without_repl(monkeypatch):
    monkeypatch.setattr("sys.argv", ["project.py", "exit"])
    called = {"repl": False}
    monkeypatch.setattr(project, "repl", lambda: called.__setitem__("repl", True))
    project.main()
    assert called["repl"] is False


def test_default_vault_dir_is_absolute_and_respects_env(tmp_path, monkeypatch):
    monkeypatch.delenv("CREDMAN_VAULT_DIR", raising=False)
    default_dir = vault._default_vault_dir()
    assert os.path.isabs(default_dir)

    custom_dir = tmp_path / "custom_vaults"
    monkeypatch.setenv("CREDMAN_VAULT_DIR", str(custom_dir))
    assert vault._default_vault_dir() == os.path.abspath(str(custom_dir))
