import sys
import getpass

from core.password_gen import generate_password
from core.vault import (
    init_vault,
    open_vault,
    add_credential,
    list_creds,
    get_password,
    is_open,
    close_vault
)


def main():
    if len(sys.argv) > 1:
        command(sys.argv[1:])
    else:
        repl()


def repl():
    print("CredMan Interactive Shell")

    while True:
        try:
            line = input("\ncredman> ").strip()
            parts = line.split()

            if not command(parts):
                break

        except KeyboardInterrupt:
            print("\nUse 'exit' to quit")


def command(parts) -> bool:
    if not parts:
        return True
    
    cmd = parts[0]

    if cmd == "init":
        if len(parts) != 2:
            print("Usage: init <vault_name>")
            return True
        
        init(parts[1])
    
    elif cmd == "open":
        if len(parts) != 2:
            print("Usage: open <vault_name>")
            return True
        
        open(parts[1])

    elif cmd == "add":
        if len(parts) != 4:
            print("Usage: add <service> <username> generated|custom")
            return True
        
        add(parts[1], parts[2], parts[3])

    elif cmd == "list":
        list()

    elif cmd == "show":
        if len(parts) != 3:
            print("Usage: show <service> <username>")
            return True
        
        show(parts[1], parts[2])

    elif cmd == "exit":
        return exit()

    elif cmd == "help":
        help()

    else:
        print("Invalid command. Type 'help'")

    return True


def init(name):
    password = getpass.getpass("Create vault password: ")
    password_check = getpass.getpass("Re-type password: ")

    if password != password_check:
        print("Passwords do not match")
        return True

    try:
        init_vault(name, password)
        print(f"Vault '{name}' created successfully")

    except FileExistsError:
        print("Vault already exists")


def open(name):
    password = getpass.getpass("Vault password: ")

    try:
        open_vault(name, password)
        print(f"Vault '{name}' opened")
    except Exception:
        print("Failed to open vault")


def add(service, username, mode):
    if mode == "custom":
        password = getpass.getpass("Enter custom password: ")
        password_check = getpass.getpass("Re-type password: ")

        if password != password_check:
            print("Passwords do not match")
            return True
        
        try:
            add_credential(service, username, mode, password)
            print("Credential added")

        except Exception as e:
            print(e)


def list():
    try:
        creds = list_creds()
        for service, user in creds:
            print(f"{service} ({user})")

    except Exception as e:
        print(e)


def show(service, username):
    master = getpass.getpass("Master password: ")

    try:
        pwd = get_password(service, username, master)

        print(f"Password: {pwd}")

    except Exception as e:
        print(e)


def exit():
    if is_open():
        pwd = getpass.getpass("Vault password to save: ")
        close_vault(pwd)

    print("Goodbye.")
    return False


def help():
    print("""
Available Commands:
init <vault>
open <vault>
add <service> <username> generated|custom
list
show <service> <username>
exit
""")


if __name__ == "__main__":
    main()
