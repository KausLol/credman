import atexit
import getpass
import hmac
import shlex
import sys
import threading

import pyperclip
from art import text2art
from colorama import Style, init as colorama_init

from core import theme
from core.vault import (
    CUSTOM_MIN_LENGTH,
    MASTER_MIN_LENGTH,
    MAX_OPEN_ATTEMPTS,
    add_credential,
    close_vault,
    delete_vault,
    get_active_vault,
    get_password,
    has_unsaved_changes,
    init_vault,
    is_open,
    list_creds,
    list_vaults,
    open_vault,
    save_active_vault,
    validate_password_strength,
    validate_vault_name,
    vault_exists,
)

colorama_init(autoreset=True)

CLIPBOARD_CLEAR_SECONDS = 20

_CLIPBOARD_LOCK = threading.Lock()
_CLIPBOARD_TIMER: threading.Timer | None = None
_LAST_COPIED_SECRET: str | None = None


def _clear_clipboard_if_unchanged(expected_secret: str) -> None:
    global _CLIPBOARD_TIMER, _LAST_COPIED_SECRET
    with _CLIPBOARD_LOCK:
        try:
            current = pyperclip.paste()
            if isinstance(current, str) and hmac.compare_digest(
                current.encode("utf-8"), expected_secret.encode("utf-8")
            ):
                pyperclip.copy("")
        except pyperclip.PyperclipException:
            pass
        finally:
            if _LAST_COPIED_SECRET == expected_secret:
                _LAST_COPIED_SECRET = None
            _CLIPBOARD_TIMER = None


def _clear_clipboard_now() -> None:
    global _CLIPBOARD_TIMER
    secret_to_clear = None
    with _CLIPBOARD_LOCK:
        if _CLIPBOARD_TIMER is not None:
            _CLIPBOARD_TIMER.cancel()
            _CLIPBOARD_TIMER = None
        secret_to_clear = _LAST_COPIED_SECRET
    if secret_to_clear is not None:
        _clear_clipboard_if_unchanged(secret_to_clear)


atexit.register(_clear_clipboard_now)


def _copy_secret_with_timeout(secret: str, timeout: int = CLIPBOARD_CLEAR_SECONDS) -> None:
    global _CLIPBOARD_TIMER, _LAST_COPIED_SECRET
    with _CLIPBOARD_LOCK:
        if _CLIPBOARD_TIMER is not None:
            _CLIPBOARD_TIMER.cancel()
            _CLIPBOARD_TIMER = None
        pyperclip.copy(secret)
        _LAST_COPIED_SECRET = secret
        timer = threading.Timer(timeout, _clear_clipboard_if_unchanged, args=(secret,))
        timer.daemon = True
        timer.start()
        _CLIPBOARD_TIMER = timer


def main() -> None:
    if len(sys.argv) > 1:
        if not command(sys.argv[1:]):
            return

    repl()


def _print_banner() -> None:
    art_lines = [
        line.rstrip()
        for line in text2art("credman", font="doom").splitlines()
        if line.strip()
    ]
    width = max(len(line) for line in art_lines)

    print()
    for idx, line in enumerate(art_lines):
        color = theme.BANNER[idx % len(theme.BANNER)]
        print(f"  {color}{line}{Style.RESET_ALL}")
    print(f"  {theme.MUTED}{'-' * width}{Style.RESET_ALL}")
    print(
        f"  {theme.AMBER}credman{Style.RESET_ALL} {theme.CREAM}v2.0.0{Style.RESET_ALL} "
        f"{theme.STONE}| Local CLI Password Manager | Type 'help' for commands{Style.RESET_ALL}\n"
    )


def repl() -> None:
    _print_banner()

    while True:
        try:
            vault_name = get_active_vault()
            if vault_name is not None:
                dirty_marker = "*" if has_unsaved_changes() else ""
                prompt = (
                    f"\n{theme.AMBER}credman {theme.CLAY}({vault_name}{dirty_marker}){theme.AMBER}> "
                    f"{Style.RESET_ALL}"
                )
            else:
                prompt = f"\n{theme.AMBER}credman> {Style.RESET_ALL}"

            line = input(prompt).strip()
            if not line:
                continue

            try:
                parts = shlex.split(line)
            except ValueError as e:
                print(f"{theme.ERROR}✗ Invalid input syntax: {e}{Style.RESET_ALL}")
                continue

            if not command(parts):
                break

        except KeyboardInterrupt:
            print(f"\n{theme.AMBER}Use 'exit' to quit{Style.RESET_ALL}")
        except EOFError:
            print()
            if not exit_cmd(eof_fallback=True):
                break


def command(parts: list[str]) -> bool:
    if not parts:
        return True

    cmd = parts[0]

    if cmd == "init":
        if len(parts) != 2:
            print(f"{theme.AMBER}Usage: init <vault_name>{Style.RESET_ALL}")
            return True
        init_cmd(parts[1])

    elif cmd == "open":
        if len(parts) != 2:
            print(f"{theme.AMBER}Usage: open <vault_name>{Style.RESET_ALL}")
            return True
        open_cmd(parts[1])

    elif cmd == "add":
        if len(parts) != 4:
            print(
                f"{theme.AMBER}Usage: add <service> <username> generated|custom{Style.RESET_ALL}"
            )
            return True
        add_cmd(parts[1], parts[2], parts[3])

    elif cmd == "list":
        if len(parts) != 1:
            print(f"{theme.AMBER}Usage: list{Style.RESET_ALL}")
            return True
        list_cmd()

    elif cmd == "vaults":
        if len(parts) != 1:
            print(f"{theme.AMBER}Usage: vaults{Style.RESET_ALL}")
            return True
        list_vaults()

    elif cmd == "show":
        reveal = False
        args = parts[1:]
        if len(args) == 3 and args[2] in ("--reveal", "-r"):
            reveal = True
            args = args[:2]
        elif len(args) != 2:
            print(
                f"{theme.AMBER}Usage: show <service> <username> [--reveal]{Style.RESET_ALL}"
            )
            return True
        show_cmd(args[0], args[1], reveal=reveal)

    elif cmd == "save":
        if len(parts) != 1:
            print(f"{theme.AMBER}Usage: save{Style.RESET_ALL}")
            return True
        save_cmd()

    elif cmd == "close":
        if len(parts) != 1:
            print(f"{theme.AMBER}Usage: close{Style.RESET_ALL}")
            return True
        close_cmd()

    elif cmd == "delete":
        if len(parts) != 2:
            print(f"{theme.AMBER}Usage: delete <vault_name>{Style.RESET_ALL}")
            return True
        delete_cmd(parts[1])

    elif cmd == "exit":
        return exit_cmd()

    elif cmd == "help":
        help_cmd()

    else:
        print(f"{theme.ERROR}Invalid command. Type 'help'{Style.RESET_ALL}")

    return True


def init_cmd(name: str) -> None:
    try:
        validate_vault_name(name)
    except ValueError as e:
        print(f"{theme.ERROR}✗ {e}{Style.RESET_ALL}")
        return

    password = getpass.getpass("Create vault password: ")
    password_check = getpass.getpass("Re-type password: ")

    if password != password_check:
        print(f"{theme.ERROR}✗ Passwords do not match{Style.RESET_ALL}")
        return

    try:
        validate_password_strength(
            password, label="Master password", min_length=MASTER_MIN_LENGTH
        )
        init_vault(name, password)
        print(
            f"{theme.SAGE}✓ Vault {theme.CLAY}'{name}'{theme.SAGE} created successfully{Style.RESET_ALL}"
        )
    except (FileExistsError, ValueError, OSError) as e:
        print(f"{theme.ERROR}✗ {e}{Style.RESET_ALL}")


def open_cmd(name: str) -> None:
    try:
        validate_vault_name(name)
    except ValueError as e:
        print(f"{theme.ERROR}✗ {e}{Style.RESET_ALL}")
        return

    if is_open():
        active = get_active_vault()
        print(
            f"{theme.ERROR}✗ Vault '{active}' is already open. Use 'close' before opening '{name}'.{Style.RESET_ALL}"
        )
        return

    for attempt in range(MAX_OPEN_ATTEMPTS):
        password = getpass.getpass("Vault password: ")
        try:
            open_vault(name, password)
            print(
                f"{theme.SAGE}✓ Vault {theme.CLAY}'{name}'{theme.SAGE} opened{Style.RESET_ALL}"
            )
            return
        except (FileNotFoundError, PermissionError, RuntimeError, OSError) as e:
            print(f"{theme.ERROR}✗ {e}{Style.RESET_ALL}")
            return
        except ValueError as e:
            remaining = MAX_OPEN_ATTEMPTS - attempt - 1
            print(f"{theme.ERROR}✗ {e}{Style.RESET_ALL}")
            if remaining > 0 and "Incorrect password" in str(e):
                print(f"{theme.AMBER}Attempts remaining: {remaining}{Style.RESET_ALL}")
            else:
                return


def add_cmd(service: str, username: str, mode: str) -> None:
    if not is_open():
        print(f"{theme.ERROR}✗ No vault is open{Style.RESET_ALL}")
        return

    if mode not in ("generated", "custom"):
        print(f"{theme.ERROR}✗ Invalid mode. Use 'generated' or 'custom'{Style.RESET_ALL}")
        return

    password = None
    if mode == "custom":
        password = getpass.getpass("Enter custom password: ")
        password_check = getpass.getpass("Re-type password: ")

        if password != password_check:
            print(f"{theme.ERROR}✗ Passwords do not match{Style.RESET_ALL}")
            return

        try:
            validate_password_strength(
                password, label="Custom password", min_length=CUSTOM_MIN_LENGTH
            )
        except ValueError as e:
            print(f"{theme.ERROR}✗ {e}{Style.RESET_ALL}")
            return

    try:
        add_credential(service, username, mode, password)
        print(
            f"{theme.SAGE}✓ Credential {theme.CLAY}'{service}'{theme.SAGE} added{Style.RESET_ALL}"
        )
    except Exception as e:
        print(f"{theme.ERROR}✗ {e}{Style.RESET_ALL}")


def list_cmd() -> None:
    try:
        creds = list_creds()
        if creds:
            print(f"\n{theme.SAGE}Stored credentials:{Style.RESET_ALL}")
            for service, user in creds:
                print(
                    f"  {theme.CLAY}●{Style.RESET_ALL} {theme.AMBER}{service}{Style.RESET_ALL} {theme.STONE}({user}){Style.RESET_ALL}"
                )
            print()
        else:
            print(
                f"{theme.AMBER}No credentials stored. Add new services with 'add'{Style.RESET_ALL}"
            )
    except Exception as e:
        print(f"{theme.ERROR}✗ {e}{Style.RESET_ALL}")


def show_cmd(service: str, username: str, reveal: bool = False) -> None:
    if not is_open():
        print(f"{theme.ERROR}✗ No vault is open{Style.RESET_ALL}")
        return

    master = getpass.getpass("Vault password: ")

    try:
        pwd = get_password(service, username, master)
    except Exception as e:
        print(f"{theme.ERROR}✗ {e}{Style.RESET_ALL}")
        return

    if reveal:
        print(
            f"\n{theme.AMBER}⚠ Revealing password in terminal (may remain in scrollback):{Style.RESET_ALL}"
        )
        print(
            f"{theme.SAGE}Password for {theme.CLAY}{service}{theme.SAGE}:{Style.RESET_ALL} {theme.AMBER}{pwd}{Style.RESET_ALL}\n"
        )
        return

    try:
        _copy_secret_with_timeout(pwd, timeout=CLIPBOARD_CLEAR_SECONDS)
        print(
            f"{theme.SAGE}✓ Password for {theme.CLAY}'{service}'{theme.SAGE} copied to clipboard "
            f"(auto-clears in {CLIPBOARD_CLEAR_SECONDS}s). Use '--reveal' to print.{Style.RESET_ALL}"
        )
    except pyperclip.PyperclipException:
        print(
            f"{theme.AMBER}⚠ Clipboard unavailable in this environment. "
            f"Run with '--reveal' if you explicitly want to display the password.{Style.RESET_ALL}"
        )


def save_cmd() -> None:
    if not is_open():
        print(f"{theme.ERROR}✗ No vault is open{Style.RESET_ALL}")
        return

    for attempt in range(MAX_OPEN_ATTEMPTS):
        pwd = getpass.getpass("Vault password to save: ")
        try:
            save_active_vault(pwd)
            print(f"{theme.SAGE}✓ Vault saved successfully{Style.RESET_ALL}")
            return
        except ValueError as e:
            remaining = MAX_OPEN_ATTEMPTS - attempt - 1
            print(f"{theme.ERROR}✗ {e}{Style.RESET_ALL}")
            if remaining > 0:
                print(f"{theme.AMBER}Attempts remaining: {remaining}{Style.RESET_ALL}")
        except Exception as e:
            print(f"{theme.ERROR}✗ Error saving vault: {e}{Style.RESET_ALL}")
            return


def _save_or_confirm_discard(eof_fallback: bool = False) -> bool:
    if not is_open():
        return True

    if not has_unsaved_changes():
        close_vault()
        return True

    if eof_fallback:
        print(
            f"{theme.ERROR}✗ Input stream closed with unsaved changes; discarding unsaved edits to close safely.{Style.RESET_ALL}"
        )
        close_vault(discard=True)
        return True

    for attempt in range(MAX_OPEN_ATTEMPTS):
        pwd = getpass.getpass("Vault password to save: ")
        try:
            close_vault(pwd)
            print(f"{theme.SAGE}✓ Vault saved and closed{Style.RESET_ALL}")
            return True
        except ValueError as e:
            if attempt < MAX_OPEN_ATTEMPTS - 1:
                print(f"{theme.ERROR}✗ Error: {e}{Style.RESET_ALL}")
                print(
                    f"{theme.AMBER}Attempts remaining: {MAX_OPEN_ATTEMPTS - attempt - 1}{Style.RESET_ALL}"
                )
            else:
                print(
                    f"\n{theme.ERROR}✗ Failed to save vault after multiple attempts.{Style.RESET_ALL}"
                )
        except Exception as e:
            print(f"{theme.ERROR}✗ Error saving vault: {e}{Style.RESET_ALL}")
            break

    try:
        response = input("Discard unsaved changes and continue? (yes/no): ").strip().lower()
    except EOFError:
        close_vault(discard=True)
        return True

    if response == "yes":
        close_vault(discard=True)
        return True
    return False


def close_cmd() -> None:
    if not is_open():
        print(f"{theme.ERROR}✗ No vault is open{Style.RESET_ALL}")
        return

    was_dirty = has_unsaved_changes()
    if _save_or_confirm_discard():
        if not was_dirty:
            print(f"{theme.SAGE}✓ Vault closed{Style.RESET_ALL}")


def delete_cmd(name: str) -> None:
    try:
        validate_vault_name(name)
        exists = vault_exists(name)
    except (ValueError, OSError) as e:
        print(f"{theme.ERROR}✗ {e}{Style.RESET_ALL}")
        return

    if is_open() and get_active_vault() == name:
        print(
            f"{theme.ERROR}✗ Vault '{name}' is currently open. Use 'close' before deleting.{Style.RESET_ALL}"
        )
        return

    if not exists:
        print(f"{theme.ERROR}✗ Vault does not exist{Style.RESET_ALL}")
        return

    expected = f"I want to delete {name}"
    print(f"{theme.AMBER}This will permanently delete vault '{name}' and all its credentials.{Style.RESET_ALL}")
    try:
        confirmation = input(f"Type '{expected}' to confirm: ").strip()
    except EOFError:
        print(f"{theme.AMBER}Deletion cancelled.{Style.RESET_ALL}")
        return

    if confirmation != expected:
        print(f"{theme.AMBER}Confirmation did not match. Deletion cancelled.{Style.RESET_ALL}")
        return

    password = getpass.getpass("Vault password: ")
    try:
        delete_vault(name, password)
        print(f"{theme.SAGE}✓ Vault {theme.CLAY}'{name}'{theme.SAGE} deleted{Style.RESET_ALL}")
    except (FileNotFoundError, PermissionError, RuntimeError, ValueError, OSError) as e:
        print(f"{theme.ERROR}✗ {e}{Style.RESET_ALL}")


def exit_cmd(eof_fallback: bool = False) -> bool:
    _clear_clipboard_now()

    if is_open():
        if not _save_or_confirm_discard(eof_fallback=eof_fallback):
            return True

    print(f"\n{theme.CLAY}Goodbye.{Style.RESET_ALL}\n")
    return False


def help_cmd() -> None:
    print(f"""
{theme.SAGE}Available Commands:{Style.RESET_ALL}

{theme.CLAY}init{Style.RESET_ALL} <vault>                                   : Create a new vault
{theme.CLAY}open{Style.RESET_ALL} <vault>                                   : Open an existing vault
{theme.CLAY}add{Style.RESET_ALL} <service> <username> generated|custom      : Add a new service (quote values with spaces)
{theme.CLAY}vaults{Style.RESET_ALL}                                         : Display existing vaults
{theme.CLAY}list{Style.RESET_ALL}                                           : Display existing services
{theme.CLAY}show{Style.RESET_ALL} <service> <username> [--reveal]           : Copy password to clipboard (or reveal)
{theme.CLAY}save{Style.RESET_ALL}                                           : Save changes to the active vault
{theme.CLAY}close{Style.RESET_ALL}                                          : Close the active vault
{theme.CLAY}delete{Style.RESET_ALL} <vault>                                 : Permanently delete a vault
{theme.CLAY}exit{Style.RESET_ALL}                                           : Exit credman shell
""")


if __name__ == "__main__":
    main()
