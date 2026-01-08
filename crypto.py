import json
import hashlib
from cryptography.fernet import Fernet
import base64


def get_key(password: str) -> bytes:
    hash = hashlib.sha256(password.encode()).digest()
    return base64.urlsafe_b64encode(hash)


def encrypt(data: dict, password: str) -> bytes:
    key = get_key(password)
    f = Fernet(key)

    json_data = json.dumps(data).encode()
    return f.encrypt(json_data)


def decrypt(token: bytes, password: str) -> dict:
    key = get_key(password)
    f = Fernet(key)

    decrypted = f.decrypt(token)
    return json.loads(decrypted.decode())

