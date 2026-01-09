import os
from core.crypto import encrypt, decrypt
from core.password_gen import generate_password


VAULT_DIR = "vaults"

ACTIVE_VAULT_NAME = None
ACTIVE_VAULT_DATA = None


def _vault_path(name: str) -> str:
    return os.path.join(VAULT_DIR, f"{name}.enc")


def get_active_vault() -> str:
    return ACTIVE_VAULT_NAME


def init_vault(name: str, password: str) -> None:
    os.makedirs(VAULT_DIR, exist_ok = True)

    path = _vault_path(name)
    if os.path.exists(path):
        raise FileExistsError("Vault already exists")

    data = {"credentials": []}
    encrypted = encrypt(data, password)

    with open(path, "wb") as file:
        file.write(encrypted)


def open_vault(name: str, password: str) -> None:
    global ACTIVE_VAULT_NAME, ACTIVE_VAULT_DATA

    path = _vault_path(name)
    if not os.path.exists(path):
        raise FileNotFoundError("Vault does not exist")

    with open(path, "rb") as file:
        encrypted = file.read()

    data = decrypt(encrypted, password)

    ACTIVE_VAULT_NAME = name
    ACTIVE_VAULT_DATA = data


def is_open() -> bool:
    return ACTIVE_VAULT_DATA is not None


def save_active_vault(password: str) -> None:
    if not is_open():
        raise RuntimeError("No vault is open")

    path = _vault_path(ACTIVE_VAULT_NAME)
    encrypted = encrypt(ACTIVE_VAULT_DATA, password)

    with open(path, "wb") as file:
        file.write(encrypted)


def close_vault(password: str) -> None:
    global ACTIVE_VAULT_NAME, ACTIVE_VAULT_DATA

    save_active_vault(password)

    ACTIVE_VAULT_NAME = None
    ACTIVE_VAULT_DATA = None


def find_credential(service: str, username: str) -> dict | None:
    for cred in ACTIVE_VAULT_DATA["credentials"]:
        if cred["service"] == service and cred["username"] == username:
            return cred
        
    return None


def add_credential(service, username, mode, password = None) -> None:
    if not is_open():
        raise RuntimeError("No vault is open")
    
    if find_credential(service, username):
        raise ValueError("Credential already exists")
    
    if mode not in ("generated", "custom"):
        raise ValueError("Invalid mode")

    cred = {
        "service": service,
        "username": username,
        "mode": mode
    }

    if mode == "custom":
        if not password:
            raise ValueError("Custom password required")
        
        cred["password"] = password

    ACTIVE_VAULT_DATA["credentials"].append(cred)


def list_creds():
    if not is_open():
        raise RuntimeError("No vault is open")
    
    return [
        (cred["service"], cred["username"])
        for cred in  ACTIVE_VAULT_DATA["credentials"]
    ]


def list_vaults() -> list[str]:
    if not os.path.exists(VAULT_DIR):
        return []

    vaults = []

    for filename in os.listdir(VAULT_DIR):
        if filename.endswith(".enc"):
            vault_name = filename[:-4]  # remove ".enc"
            vaults.append(vault_name)

    return vaults


def get_password(service, username, master_password) -> str:
    if not is_open():
        raise RuntimeError("No vault is open")
    
    cred = find_credential(service, username)

    if not cred:
        raise ValueError("Credential not found")
    
    if cred["mode"] == "generated":
        return generate_password(master_password, service, username)
    
    return cred["password"]
