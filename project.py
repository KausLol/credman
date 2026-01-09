import sys
import getpass

from colorama import init, Fore, Style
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
    list_vaults,
)

init(autoreset=True)


def main():
    if len(sys.argv) > 1:
        command(sys.argv[1:])
    
    repl()


def repl():
    print(f"\n{Fore.MAGENTA}", end="")
    tprint("credman ", font="doom")
    print(f"{Style.RESET_ALL}{Fore.GREEN}credman Interactive Shell {Fore.YELLOW}(v1.0.0){Style.RESET_ALL}\n")

    while True:
        try:
            vault_name = get_active_vault()
            if vault_name != None:
                line = input(f"\n{Fore.CYAN}credman {Fore.MAGENTA}({vault_name}){Fore.CYAN}> {Style.RESET_ALL}").strip()
            else:
                line = input(f"\n{Fore.CYAN}credman> {Style.RESET_ALL}").strip()
            parts = line.split()

            if not command(parts):
                break

        except KeyboardInterrupt:
            print(f"\n{Fore.YELLOW}Use 'exit' to quit{Style.RESET_ALL}")


def command(parts) -> bool:
    if not parts:
        return True

    cmd = parts[0]

    if cmd == "init":
        if len(parts) != 2:
            print(f"{Fore.YELLOW}Usage: init <vault_name>{Style.RESET_ALL}")
            return True

        init(parts[1])

    elif cmd == "open":
        if len(parts) != 2:
            print(f"{Fore.YELLOW}Usage: open <vault_name>{Style.RESET_ALL}")
            return True

        open_cmd(parts[1])

    elif cmd == "add":
        if len(parts) != 4:
            print(f"{Fore.YELLOW}Usage: add <service> <username> generated|custom{Style.RESET_ALL}")
            return True

        add(parts[1], parts[2], parts[3])

    elif cmd == "list":
        list_cmd()

    elif cmd == "vaults":
        list_vaults()

    elif cmd == "show":
        if len(parts) != 3:
            print(f"{Fore.YELLOW}Usage: show <service> <username>{Style.RESET_ALL}")
            return True

        show(parts[1], parts[2])

    elif cmd == "exit":
        return exit_cmd()

    elif cmd == "help":
        help_cmd()

    else:
        print(f"{Fore.RED}Invalid command. Type 'help'{Style.RESET_ALL}")

    return True


# create a new vault with password validation
def init(name):
    password = getpass.getpass("Create vault password: ")
    password_check = getpass.getpass("Re-type password: ")

    if password != password_check:
        print(f"{Fore.RED}✗ Passwords do not match{Style.RESET_ALL}")
        return

    if len(password) < 8:
        print(f"{Fore.RED}✗ Password must be at least 8 characters long{Style.RESET_ALL}")
        return

    if not any(c.isdigit() for c in password):
        print(f"{Fore.RED}✗ Password must contain at least one digit{Style.RESET_ALL}")
        return

    if not any(c.isalpha() for c in password):
        print(f"{Fore.RED}✗ Password must contain at least one letter{Style.RESET_ALL}")
        return

    try:
        init_vault(name, password)
        print(f"{Fore.GREEN}✓ Vault {Fore.MAGENTA}'{name}'{Fore.GREEN} created successfully{Style.RESET_ALL}")

    except FileExistsError:
        print(f"{Fore.RED}✗ Vault already exists{Style.RESET_ALL}")


# open an existing vault
def open_cmd(name):
    password = getpass.getpass("Vault password: ")

    try:
        open_vault(name, password)
        print(f"{Fore.GREEN}✓ Vault {Fore.MAGENTA}'{name}'{Fore.GREEN} opened{Style.RESET_ALL}")
    except Exception as e:
        print(f"{Fore.RED}✗ {e}{Style.RESET_ALL}")


# add a new credential to the active vault
def add(service, username, mode):
    password = None

    if mode == "custom":
        password = getpass.getpass("Enter custom password: ")
        password_check = getpass.getpass("Re-type password: ")

        if password != password_check:
            print(f"{Fore.RED}✗ Passwords do not match{Style.RESET_ALL}")
            return

    try:
        add_credential(service, username, mode, password)
        print(f"{Fore.GREEN}✓ Credential {Fore.MAGENTA}{service}{Fore.GREEN} added{Style.RESET_ALL}")

    except Exception as e:
        print(f"{Fore.RED}✗ {e}{Style.RESET_ALL}")


# list all credentials in the active vault
def list_cmd():
    try:
        creds = list_creds()
        if creds:
            print(f"\n{Fore.GREEN}Stored credentials:{Style.RESET_ALL}")
            for service, user in creds:
                print(f"  {Fore.MAGENTA}●{Style.RESET_ALL} {Fore.CYAN}{service}{Style.RESET_ALL} {Fore.YELLOW}({user}){Style.RESET_ALL}")
            print()
        else:
            print(f"{Fore.YELLOW}No credentials stored. Add new services with 'add'{Style.RESET_ALL}")

    except Exception as e:
        print(f"{Fore.RED}✗ {e}{Style.RESET_ALL}")


# display password for a specific credential
def show(service, username):
    master = getpass.getpass("Vault password: ")

    try:
        pwd = get_password(service, username, master)
        print(f"\n{Fore.GREEN}Password for {Fore.MAGENTA}{service}{Fore.GREEN}:{Style.RESET_ALL} {Fore.CYAN}{pwd}{Style.RESET_ALL}\n")

    except Exception as e:
        print(f"{Fore.RED}✗ {e}{Style.RESET_ALL}")


# save vault and exit with retry mechanism
def exit_cmd():
    if is_open():
        max_attempts = 3
        for attempt in range(max_attempts):
            pwd = getpass.getpass("Vault password to save: ")
            try:
                close_vault(pwd)
                break
            except ValueError as e:
                if attempt < max_attempts - 1:
                    print(f"{Fore.RED}✗ Error: {e}{Style.RESET_ALL}")
                    print(f"{Fore.YELLOW}Attempts remaining: {max_attempts - attempt - 1}{Style.RESET_ALL}")
                else:
                    print(f"\n{Fore.RED}✗ Failed to save vault after multiple attempts.{Style.RESET_ALL}")
                    response = input("Exit without saving? (yes/no): ").strip().lower()
                    if response != "yes":
                        return True
            except Exception as e:
                print(f"{Fore.RED}✗ Error saving vault: {e}{Style.RESET_ALL}")
                response = input("Exit without saving? (yes/no): ").strip().lower()
                if response != "yes":
                    return True

    print(f"\n{Fore.MAGENTA}Goodbye.{Style.RESET_ALL}\n")
    return False


def help_cmd():
    print(f"""
{Fore.GREEN}Available Commands:{Style.RESET_ALL}

{Fore.MAGENTA}init{Style.RESET_ALL} <vault>                              : Create a new vault
{Fore.MAGENTA}open{Style.RESET_ALL} <vault>                              : Open an existing vault
{Fore.MAGENTA}add{Style.RESET_ALL} <service> <username> generated|custom : Add a new service
{Fore.MAGENTA}vaults{Style.RESET_ALL}                                    : Display existing vaults
{Fore.MAGENTA}list{Style.RESET_ALL}                                      : Display existing services
{Fore.MAGENTA}show{Style.RESET_ALL} <service> <username>                 : Display password for a service
{Fore.MAGENTA}exit{Style.RESET_ALL}                                      : Exit credman shell
""")


if __name__ == "__main__":
    main()
