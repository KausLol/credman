import hashlib
import hmac
import secrets
import string
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from core.crypto import zero_bytearray


DEFAULT_PWGEN_SALT = hashlib.sha256(b"credman-pwgen-v2-default-salt").digest()[:16]
DOMAIN_TAG = b"credman-pwgen-v2"

UPPERCASE = string.ascii_uppercase
LOWERCASE = string.ascii_lowercase
DIGITS = string.digits
SYMBOLS = "!@#$%^&*()-_=+[]{}|;:,.<>?"
ALL_CHARS = UPPERCASE + LOWERCASE + DIGITS + SYMBOLS

MIN_PASSWORD_LENGTH = 8
MAX_PASSWORD_LENGTH = 128


def generate_salt(num_bytes: int = 16) -> bytes:
    if num_bytes < 16:
        raise ValueError("Salt must be at least 16 bytes")
    return secrets.token_bytes(num_bytes)


def _encode_field(value: str) -> bytes:
    raw = value.encode("utf-8")
    return len(raw).to_bytes(4, "big") + raw


class _HmacByteStream:
    def __init__(self, key: bytes | bytearray) -> None:
        self._key = bytes(key)
        self._counter = 0
        self._buffer = b""
        self._offset = 0

    def _next_byte(self) -> int:
        if self._offset >= len(self._buffer):
            msg = DOMAIN_TAG + b"-stream" + self._counter.to_bytes(8, "big")
            self._buffer = hmac.new(self._key, msg, hashlib.sha256).digest()
            self._counter += 1
            self._offset = 0
        b = self._buffer[self._offset]
        self._offset += 1
        return b

    def randbelow(self, upper: int) -> int:
        if upper <= 0 or upper > 256:
            raise ValueError("upper must be in 1..256")
        if upper == 1:
            return 0
        limit = (256 // upper) * upper
        while True:
            b = self._next_byte()
            if b < limit:
                return b % upper


def generate_password(
    master_password: str,
    service: str,
    username: str,
    length: int = 16,
    salt: bytes | None = None,
) -> str:
    if not isinstance(master_password, str) or not master_password:
        raise ValueError("Master password must be a non-empty string")
    if not isinstance(service, str) or not service.strip():
        raise ValueError("Service name must be a non-empty string")
    if not isinstance(username, str) or not username.strip():
        raise ValueError("Username must be a non-empty string")
    if (
        isinstance(length, bool)
        or not isinstance(length, int)
        or not (MIN_PASSWORD_LENGTH <= length <= MAX_PASSWORD_LENGTH)
    ):
        raise ValueError(
            f"Password length must be between {MIN_PASSWORD_LENGTH} and {MAX_PASSWORD_LENGTH}"
        )

    if salt is None:
        eff_salt = DEFAULT_PWGEN_SALT
    else:
        if not isinstance(salt, (bytes, bytearray)) or len(salt) < 16:
            raise ValueError("Salt must be at least 16 bytes")
        eff_salt = bytes(salt)

    context = (
        DOMAIN_TAG
        + _encode_field(service)
        + _encode_field(username)
        + length.to_bytes(4, "big")
    )

    pw_bytes = bytearray(master_password.encode("utf-8"))
    key_buf = None
    try:
        kdf = Argon2id(
            salt=eff_salt,
            length=32,
            iterations=3,
            lanes=4,
            memory_cost=65536,
            ad=context,
        )
        key_buf = bytearray(kdf.derive(bytes(pw_bytes)))
        stream = _HmacByteStream(key_buf)

        password_chars = [
            UPPERCASE[stream.randbelow(len(UPPERCASE))],
            LOWERCASE[stream.randbelow(len(LOWERCASE))],
            DIGITS[stream.randbelow(len(DIGITS))],
            SYMBOLS[stream.randbelow(len(SYMBOLS))],
        ]

        for _ in range(length - 4):
            password_chars.append(ALL_CHARS[stream.randbelow(len(ALL_CHARS))])

        for i in range(len(password_chars) - 1, 0, -1):
            j = stream.randbelow(i + 1)
            password_chars[i], password_chars[j] = password_chars[j], password_chars[i]

        return "".join(password_chars)
    finally:
        zero_bytearray(pw_bytes)
        zero_bytearray(key_buf)


def generate_random_password(length: int = 16) -> str:
    if (
        isinstance(length, bool)
        or not isinstance(length, int)
        or not (MIN_PASSWORD_LENGTH <= length <= MAX_PASSWORD_LENGTH)
    ):
        raise ValueError(
            f"Password length must be between {MIN_PASSWORD_LENGTH} and {MAX_PASSWORD_LENGTH}"
        )

    password_chars = [
        secrets.choice(UPPERCASE),
        secrets.choice(LOWERCASE),
        secrets.choice(DIGITS),
        secrets.choice(SYMBOLS),
    ]
    for _ in range(length - 4):
        password_chars.append(secrets.choice(ALL_CHARS))

    for i in range(len(password_chars) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        password_chars[i], password_chars[j] = password_chars[j], password_chars[i]

    return "".join(password_chars)
