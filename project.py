import sys
import getpass

from art import tprint
from core.vault import (
    init_vault,
    open_vault,
    add_credential,
    list_creds,
    get_password,
    is_open,
    close_vault,
    get_active_vault,
    list_vaults
)


def main():
    if len(sys.argv) > 1:
        command(sys.argv[1:])
    else:
        repl()


def repl():
    print("\n")
    tprint("credman ", font = "doom")
    print("credman Interactive Shell (v1.0.0)\n")

    while True:
        try:
            vault_name = get_active_vault()
            if vault_name != None:
                line = input(f"\ncredman ({vault_name})> ").strip()
            else:
                line = input(f"\ncredman> ").strip()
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
        
        open_cmd(parts[1])

    elif cmd == "add":
        if len(parts) != 4:
            print("Usage: add <service> <username> generated|custom")
            return True
        
        add(parts[1], parts[2], parts[3])

    elif cmd == "list":
        list_cmd()

    elif cmd == "vaults":
        list_vaults()

    elif cmd == "show":
        if len(parts) != 3:
            print("Usage: show <service> <username>")
            return True
        
        show(parts[1], parts[2])

    elif cmd == "exit":
        return exit_cmd()

    elif cmd == "help":
        help_cmd()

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


def open_cmd(name):
    password = getpass.getpass("Vault password: ")

    try:
        open_vault(name, password)
        print(f"Vault '{name}' opened")
    except Exception as e:
        print(e)


def add(service, username, mode):
    password = None

    if mode == "custom":
        password = getpass.getpass("Enter custom password: ")
        password_check = getpass.getpass("Re-type password: ")

        if password != password_check:
            print("Passwords do not match")
            return

    try:
        add_credential(service, username, mode, password)
        print("Credential added")

    except Exception as e:
        print(e)


def list_cmd():
    try:
        creds = list_creds()
        if creds:
            for service, user in creds:
                print(f"{service} ({user})")
        else:
            print(f"No services exist. Add new services with 'add'")

    except Exception as e:
        print(e)


def show(service, username):
    master = getpass.getpass("Vault password: ")

    try:
        pwd = get_password(service, username, master)

        print(f"Password: {pwd}")

    except Exception as e:
        print(e)


def exit_cmd():
    if is_open():
        pwd = getpass.getpass("Vault password to save: ")
        close_vault(pwd)

    print("\nGoodbye.\n")
    return False


def help_cmd():
    print("""
Available Commands:\n
init <vault>                              : Create a new vault
open <vault>                              : Open an existing vault
add <service> <username> generated|custom : Add a new service
vaults                                    : display existing vaults
list                                      : display existing services
show <service> <username>                 : display password for a service
exit                                      : exit credman shell
""")


if __name__ == "__main__":
    main()
