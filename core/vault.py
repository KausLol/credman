import os
from core.crypto import encrypt, decrypt

VAULT_FILE = "vault.enc"


def init_vault(password: str) -> None:
    data = {"services": []}
    encrypted = encrypt(data, password)

    with open(VAULT_FILE, "wb") as file:
        file.write(encrypted)


def load_vault(password: str) -> dict:
    if not os.path.exists(VAULT_FILE):
        raise FileNotFoundError("Vault does not exist")
    
    with open(VAULT_FILE, "rb") as file:
        encrypted = file.read()

    return decrypt(encrypted, password)


def save_vault(data: dict, password: str) -> None:
    encrypted = encrypt(data, password)

    with open(VAULT_FILE, "wb") as file:
        file.write(encrypted)


def add_service(data: dict, service: str) -> None:
    if service in data["services"]:
        raise ValueError("Service already exists")

    data["services"].append(service)
