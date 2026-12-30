import base64
import json
import os
import struct
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC


MAGIC_V2 = b"CMVAULT2"
FORMAT_VERSION = 2
MAX_HEADER_BYTES = 16384
MAX_VAULT_BYTES = 50 * 1024 * 1024

DEFAULT_KDF = "argon2id"
DEFAULT_ARGON2_PARAMS = {
    "iterations": 3,
    "memory_cost": 65536,
    "lanes": 4,
}
DEFAULT_PBKDF2_PARAMS = {
    "iterations": 600000,
}
LEGACY_PBKDF2_ITERATIONS = 480000

MIN_ARGON2_ITERATIONS = 2
MAX_ARGON2_ITERATIONS = 100
MIN_ARGON2_MEMORY_COST = 8192
MAX_ARGON2_MEMORY_COST = 1048576
MIN_ARGON2_LANES = 1
MAX_ARGON2_LANES = 16

MIN_PBKDF2_ITERATIONS = 100000
MAX_PBKDF2_ITERATIONS = 10000000

MIN_SALT_BYTES = 16
MAX_SALT_BYTES = 64
GCM_NONCE_BYTES = 12
KEY_BYTES = 32


def zero_bytearray(buf: bytearray | None) -> None:
    if isinstance(buf, bytearray):
        for idx in range(len(buf)):
            buf[idx] = 0


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"Unsupported JSON constant: {value}")


def _loads_strict(raw: bytes) -> dict:
    obj = json.loads(raw.decode("utf-8"), parse_constant=_reject_json_constant)
    if not isinstance(obj, dict):
        raise ValueError("Payload root must be a JSON object")
    return obj


def _dumps_canonical(data: dict) -> bytes:
    if not isinstance(data, dict):
        raise ValueError("Data must be a dictionary")
    return json.dumps(
        data,
        separators=(",", ":"),
        sort_keys=True,
        allow_nan=False,
    ).encode("utf-8")


def _b64encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii")


def _b64decode(text: object, field: str) -> bytes:
    if not isinstance(text, str) or not text:
        raise ValueError(f"Invalid {field} encoding")
    try:
        return base64.urlsafe_b64decode(text.encode("ascii"))
    except Exception as e:
        raise ValueError(f"Invalid {field} base64 data") from e


def _validate_kdf_spec(kdf_spec: dict) -> tuple[str, dict, bytes]:
    if not isinstance(kdf_spec, dict):
        raise ValueError("Invalid KDF metadata")

    kdf_name = kdf_spec.get("kdf")
    params = kdf_spec.get("kdf_params")
    salt_b64 = kdf_spec.get("salt")

    if not isinstance(params, dict):
        raise ValueError("Invalid KDF parameters")

    salt = _b64decode(salt_b64, "salt")
    if not (MIN_SALT_BYTES <= len(salt) <= MAX_SALT_BYTES):
        raise ValueError("Invalid KDF salt length")

    if kdf_name == "argon2id":
        iterations = params.get("iterations")
        memory_cost = params.get("memory_cost")
        lanes = params.get("lanes")
        for val in (iterations, memory_cost, lanes):
            if isinstance(val, bool) or not isinstance(val, int):
                raise ValueError("Invalid Argon2id parameters")
        if not (MIN_ARGON2_ITERATIONS <= iterations <= MAX_ARGON2_ITERATIONS):
            raise ValueError("Argon2id iterations out of allowed range")
        if not (MIN_ARGON2_MEMORY_COST <= memory_cost <= MAX_ARGON2_MEMORY_COST):
            raise ValueError("Argon2id memory_cost out of allowed range")
        if not (MIN_ARGON2_LANES <= lanes <= MAX_ARGON2_LANES):
            raise ValueError("Argon2id lanes out of allowed range")
        clean_params = {
            "iterations": iterations,
            "memory_cost": memory_cost,
            "lanes": lanes,
        }
        return kdf_name, clean_params, salt

    if kdf_name == "pbkdf2-sha256":
        iterations = params.get("iterations")
        if isinstance(iterations, bool) or not isinstance(iterations, int):
            raise ValueError("Invalid PBKDF2 parameters")
        if not (MIN_PBKDF2_ITERATIONS <= iterations <= MAX_PBKDF2_ITERATIONS):
            raise ValueError("PBKDF2 iterations out of allowed range")
        return kdf_name, {"iterations": iterations}, salt

    raise ValueError(f"Unsupported KDF algorithm: {kdf_name}")


def build_default_kdf_spec(salt: bytes | None = None) -> dict:
    if salt is None:
        salt = os.urandom(16)
    elif not (MIN_SALT_BYTES <= len(salt) <= MAX_SALT_BYTES):
        raise ValueError("Invalid salt length")

    return {
        "kdf": DEFAULT_KDF,
        "kdf_params": dict(DEFAULT_ARGON2_PARAMS),
        "salt": _b64encode(salt),
    }


def needs_kdf_migration(kdf_spec: dict) -> bool:
    try:
        kdf_name, params, _ = _validate_kdf_spec(kdf_spec)
    except ValueError:
        return True

    if kdf_name != DEFAULT_KDF:
        return True

    return (
        params["iterations"] < DEFAULT_ARGON2_PARAMS["iterations"]
        or params["memory_cost"] < DEFAULT_ARGON2_PARAMS["memory_cost"]
        or params["lanes"] < DEFAULT_ARGON2_PARAMS["lanes"]
    )


def derive_key(password: str, kdf_spec: dict | None = None) -> tuple[bytearray, dict]:
    if not isinstance(password, str) or not password:
        raise ValueError("Password must be a non-empty string")

    if kdf_spec is None:
        kdf_spec = build_default_kdf_spec()

    kdf_name, params, salt = _validate_kdf_spec(kdf_spec)
    password_bytes = bytearray(password.encode("utf-8"))

    try:
        if kdf_name == "argon2id":
            kdf = Argon2id(
                salt=salt,
                length=KEY_BYTES,
                iterations=params["iterations"],
                lanes=params["lanes"],
                memory_cost=params["memory_cost"],
            )
            raw_key = kdf.derive(bytes(password_bytes))
        else:
            kdf = PBKDF2HMAC(
                algorithm=hashes.SHA256(),
                length=KEY_BYTES,
                salt=salt,
                iterations=params["iterations"],
            )
            raw_key = kdf.derive(bytes(password_bytes))

        key_buf = bytearray(raw_key)
        normalized_spec = {
            "kdf": kdf_name,
            "kdf_params": params,
            "salt": _b64encode(salt),
        }
        return key_buf, normalized_spec
    finally:
        zero_bytearray(password_bytes)


def encrypt_with_key(data: dict, key: bytes | bytearray, kdf_spec: dict) -> bytes:
    if not isinstance(key, (bytes, bytearray)) or len(key) != KEY_BYTES:
        raise ValueError("Encryption key must be 32 bytes")

    kdf_name, params, salt = _validate_kdf_spec(kdf_spec)
    nonce = os.urandom(GCM_NONCE_BYTES)

    header = {
        "v": FORMAT_VERSION,
        "kdf": kdf_name,
        "kdf_params": params,
        "salt": _b64encode(salt),
        "cipher": "aes-256-gcm",
        "nonce": _b64encode(nonce),
    }
    header_bytes = _dumps_canonical(header)
    if len(header_bytes) > MAX_HEADER_BYTES:
        raise ValueError("Vault header exceeds maximum size")

    prefix = MAGIC_V2 + struct.pack(">I", len(header_bytes)) + header_bytes
    plaintext = bytearray(_dumps_canonical(data))
    try:
        aesgcm = AESGCM(bytes(key))
        ciphertext = aesgcm.encrypt(nonce, bytes(plaintext), prefix)
        return prefix + ciphertext
    finally:
        zero_bytearray(plaintext)


def encrypt(data: dict, password: str) -> bytes:
    key_buf, kdf_spec = derive_key(password)
    try:
        return encrypt_with_key(data, key_buf, kdf_spec)
    finally:
        zero_bytearray(key_buf)


def _decrypt_legacy_v1(token: bytes, password: str) -> tuple[dict, bytearray, dict, bool]:
    if len(token) < 73 or token[16:17] != b"g":
        raise ValueError("Corrupted or incompatible vault format")

    salt = token[:16]
    encrypted_data = token[16:]
    password_bytes = bytearray(password.encode("utf-8"))

    try:
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=KEY_BYTES,
            salt=salt,
            iterations=LEGACY_PBKDF2_ITERATIONS,
        )
        fernet_key = base64.urlsafe_b64encode(kdf.derive(bytes(password_bytes)))
        decrypted = Fernet(fernet_key).decrypt(encrypted_data)
        data = _loads_strict(decrypted)
    except (InvalidToken, ValueError, UnicodeDecodeError) as e:
        raise ValueError(
            "Failed to decrypt: incorrect password or corrupted vault"
        ) from e
    finally:
        zero_bytearray(password_bytes)

    key_buf, kdf_spec = derive_key(password)
    return data, key_buf, kdf_spec, True


def decrypt_with_header(
    token: bytes, password: str
) -> tuple[dict, bytearray, dict, bool]:
    if not isinstance(token, (bytes, bytearray, memoryview)):
        raise ValueError("Encrypted payload must be bytes")
    token_bytes = bytes(token)
    if len(token_bytes) > MAX_VAULT_BYTES:
        raise ValueError("Vault file exceeds maximum allowed size")

    if not isinstance(password, str) or not password:
        raise ValueError("Password must be a non-empty string")

    if not token_bytes.startswith(MAGIC_V2):
        return _decrypt_legacy_v1(token_bytes, password)

    min_v2_len = len(MAGIC_V2) + 4 + 2 + 16
    if len(token_bytes) < min_v2_len:
        raise ValueError("Corrupted or truncated vault file")

    header_len = struct.unpack(">I", token_bytes[len(MAGIC_V2) : len(MAGIC_V2) + 4])[0]
    if header_len == 0 or header_len > MAX_HEADER_BYTES:
        raise ValueError("Corrupted vault header length")

    header_end = len(MAGIC_V2) + 4 + header_len
    if len(token_bytes) < header_end + 16:
        raise ValueError("Corrupted or truncated vault payload")

    aad = token_bytes[:header_end]
    header_bytes = token_bytes[len(MAGIC_V2) + 4 : header_end]
    ciphertext = token_bytes[header_end:]

    try:
        header = _loads_strict(header_bytes)
    except Exception as e:
        raise ValueError("Corrupted vault header JSON") from e

    if header.get("v") != FORMAT_VERSION:
        raise ValueError(f"Unsupported vault format version: {header.get('v')}")
    if header.get("cipher") != "aes-256-gcm":
        raise ValueError(f"Unsupported cipher: {header.get('cipher')}")

    nonce = _b64decode(header.get("nonce"), "nonce")
    if len(nonce) != GCM_NONCE_BYTES:
        raise ValueError("Invalid GCM nonce length")

    kdf_spec_input = {
        "kdf": header.get("kdf"),
        "kdf_params": header.get("kdf_params"),
        "salt": header.get("salt"),
    }
    key_buf, kdf_spec = derive_key(password, kdf_spec_input)

    plaintext_buf = None
    try:
        aesgcm = AESGCM(bytes(key_buf))
        plaintext_raw = aesgcm.decrypt(nonce, ciphertext, aad)
        plaintext_buf = bytearray(plaintext_raw)
        data = _loads_strict(bytes(plaintext_buf))
        return data, key_buf, kdf_spec, False
    except Exception as e:
        zero_bytearray(key_buf)
        raise ValueError(
            "Failed to decrypt: incorrect password or corrupted vault"
        ) from e
    finally:
        if plaintext_buf is not None:
            zero_bytearray(plaintext_buf)


def decrypt(token: bytes, password: str) -> dict:
    data, key_buf, _, _ = decrypt_with_header(token, password)
    zero_bytearray(key_buf)
    return data
