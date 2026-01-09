import os
import stat
from colorama import Fore, Style
from core.crypto import encrypt, decrypt
from core.password_gen import generate_password


VAULT_DIR = "vaults"

ACTIVE_VAULT_NAME = None
ACTIVE_VAULT_DATA = None
ACTIVE_VAULT_PASSWORD = None


def _vault_path(name: str) -> str:
    return os.path.join(VAULT_DIR, f"{name}.enc")


def get_active_vault() -> str:
    return ACTIVE_VAULT_NAME


# create a new encrypted vault with secure file permissions
def init_vault(name: str, password: str) -> None:
    os.makedirs(VAULT_DIR, exist_ok=True)

    path = _vault_path(name)
    if os.path.exists(path):
        raise FileExistsError("Vault already exists")

    data = {"credentials": []}
    encrypted = encrypt(data, password)

    with open(path, "wb") as file:
        file.write(encrypted)

    os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)


# open and decrypt an existing vault
def open_vault(name: str, password: str) -> None:
    global ACTIVE_VAULT_NAME, ACTIVE_VAULT_DATA, ACTIVE_VAULT_PASSWORD

    path = _vault_path(name)
    if not os.path.exists(path):
        raise FileNotFoundError("Vault does not exist")

    with open(path, "rb") as file:
        encrypted = file.read()

    try:
        data = decrypt(encrypted, password)
    except ValueError as e:
        raise ValueError("Incorrect password or corrupted vault file") from e

    ACTIVE_VAULT_NAME = name
    ACTIVE_VAULT_DATA = data
    ACTIVE_VAULT_PASSWORD = password


def is_open() -> bool:
    return ACTIVE_VAULT_DATA is not None


# encrypt and save the active vault with secure permissions
def save_active_vault() -> None:
    if not is_open():
        raise RuntimeError("No vault is open")

    path = _vault_path(ACTIVE_VAULT_NAME)
    encrypted = encrypt(ACTIVE_VAULT_DATA, ACTIVE_VAULT_PASSWORD)

    with open(path, "wb") as file:
        file.write(encrypted)

    os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)


# save and close the active vault
def close_vault(password: str) -> None:
    global ACTIVE_VAULT_NAME, ACTIVE_VAULT_DATA, ACTIVE_VAULT_PASSWORD

    if not is_open():
        raise RuntimeError("No vault is open")

    if password != ACTIVE_VAULT_PASSWORD:
        raise ValueError("Incorrect password")

    save_active_vault()

    ACTIVE_VAULT_NAME = None
    ACTIVE_VAULT_DATA = None
    ACTIVE_VAULT_PASSWORD = None


# find a credential by service and username
def find_credential(service: str, username: str) -> dict | None:
    for cred in ACTIVE_VAULT_DATA["credentials"]:
        if cred["service"] == service and cred["username"] == username:
            return cred

    return None


# add a new credential with input validation
def add_credential(service, username, mode, password=None) -> None:
    if not is_open():
        raise RuntimeError("No vault is open")

    if not service or not service.strip():
        raise ValueError("Service name cannot be empty")

    if not username or not username.strip():
        raise ValueError("Username cannot be empty")

    service = service.strip()
    username = username.strip()

    if find_credential(service, username):
        raise ValueError("Credential already exists")

    if mode not in ("generated", "custom"):
        raise ValueError("Invalid mode")

    cred = {"service": service, "username": username, "mode": mode}

    if mode == "custom":
        if not password:
            raise ValueError("Custom password required")

        cred["password"] = password

    ACTIVE_VAULT_DATA["credentials"].append(cred)


# return list of all credentials in active vault
def list_creds():
    if not is_open():
        raise RuntimeError("No vault is open")

    return [
        (cred["service"], cred["username"]) for cred in ACTIVE_VAULT_DATA["credentials"]
    ]


# list and display all available vaults
def list_vaults() -> list[str]:
    if not os.path.exists(VAULT_DIR):
        print(f"\n{Fore.YELLOW}No vaults found.{Style.RESET_ALL}\n")
        return []

    vaults = []

    for filename in os.listdir(VAULT_DIR):
        if filename.endswith(".enc"):
            vault_name = filename[:-4]
            vaults.append(vault_name)

    if vaults:
        print(f"\n{Fore.GREEN}Available vaults:{Style.RESET_ALL}")
        for vault in vaults:
            print(f"  {Fore.MAGENTA}●{Style.RESET_ALL} {Fore.CYAN}{vault}{Style.RESET_ALL}")
        print()
    else:
        print(f"\n{Fore.YELLOW}No vaults found.{Style.RESET_ALL}\n")

    return vaults


# retrieve password for a credential
def get_password(service, username, master_password) -> str:
    if not is_open():
        raise RuntimeError("No vault is open")

    if master_password != ACTIVE_VAULT_PASSWORD:
        raise ValueError("Incorrect vault password")

    cred = find_credential(service, username)

    if not cred:
        raise ValueError("Credential not found")

    if cred["mode"] == "generated":
        return generate_password(master_password, service, username)

    return cred["password"]
