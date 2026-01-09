import json
import hashlib
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend
import base64
import os


# derive encryption key using pbkdf2 with 480k iterations
def get_key(password: str, salt: bytes = None) -> tuple[bytes, bytes]:
    if salt is None:
        salt = os.urandom(16)

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=480000,
        backend=default_backend(),
    )

    key = base64.urlsafe_b64encode(kdf.derive(password.encode()))
    return key, salt


# encrypt data and prepend salt to output
def encrypt(data: dict, password: str) -> bytes:
    key, salt = get_key(password)
    f = Fernet(key)

    json_data = json.dumps(data).encode()
    encrypted = f.encrypt(json_data)

    return salt + encrypted


# decrypt data by extracting salt from token
def decrypt(token: bytes, password: str) -> dict:
    salt = token[:16]
    encrypted_data = token[16:]

    key, _ = get_key(password, salt)
    f = Fernet(key)

    try:
        decrypted = f.decrypt(encrypted_data)
        return json.loads(decrypted.decode())
    except Exception as e:
        raise ValueError(
            "Failed to decrypt: incorrect password or corrupted vault"
        ) from e
