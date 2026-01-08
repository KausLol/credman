import sys
import getpass

from core.vault import init_vault, load_vault, save_vault, add_service
from core.password_gen import generate_password


def main():
    if len(sys.argv) < 2:
        print("Usage: python project.py <command>")
        sys.exit(1)

    command = sys.argv[1]

    if command == "init":
        init()

    elif command == "add":
        add()

    elif command == "list":
        list()

    elif command == "generate":
        generate()

    else:
        print("Invalid command")
        sys.exit(1)


def init():
    password = getpass.getpass("Create master password: ")
    password_check = getpass.getpass("Re-type master password: ")

    if password != password_check:
        print("Passwords do not match")
        sys.exit(1)

    init_vault(password)
    print("Vault created successfully")


def add():
    if len(sys.argv) < 3:
        print("Usage: python project.py add <service>")
        sys.exit(1)
        
    service = sys.argv[2]
    password = getpass.getpass("Master password: ")

    vault = load_vault(password)
    add_service(vault, service)
    save_vault(vault, password)

    print(f"Service '{service}' added successfully")


def list():
    password = getpass.getpass("Master password: ")

    vault = load_vault(password)

    for service in vault["services"]:
        print(service)


def generate():
    if len(sys.argv) < 3:
        print("Usage: python project.py generate <service>")
        sys.exit(1)

    service = sys.argv[2]
    password = getpass.getpass("Master password: ")

    vault = load_vault(password)

    if service not in vault["services"]:
        print("Service not found")
        sys.exit(1)
        
    pwd = generate_password(password, service)
    print(f"Password for '{service}': {pwd}")


if __name__ == "__main__":
    main()
