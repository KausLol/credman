# credman

![credman logo](logo.png)

A local CLI password manager written in Python, originally built by me as a final project for Harvard University's CS50P course. Credentials are stored in encrypted vault files on your machine, with support for both custom passwords and deterministic passwords derived from your master password.

#### For project details and installation instructions, visit the [credman page](https://credman.kauslol.workers.dev).
#### Video Demo (v1.0.0): <https://youtu.be/w-btcqu1w8k>

## Changelog (v2.0.0)

#### Added
- Windows `PATH` launcher (`credman.cmd`) and `pyproject.toml` console script (`credman`).
- Per-user default vault directory (`%LOCALAPPDATA%\credman\vaults` / `~/.local/share/credman/vaults`) with `CREDMAN_VAULT_DIR` override.
- `delete <vault>` command requiring exact phrase confirmation and password check.
- `save` and `close` commands, plus `--reveal` flag for `show`.

#### Changed
- Updated the CLI banner and repository logo (`logo.png`) with a cream-to-clay gradient and amber highlights.
- `show` now copies passwords to the clipboard (20s auto-clear) instead of printing to terminal by default.
- Replaced `random.Random` password generation with `Argon2id`, length-prefixed inputs, per-credential salts, and an `HMAC-SHA256` stream.

#### Security
- Removed plaintext master password storage from active vault state and zeroed key buffers on close.
- Enforced strict vault name validation and realpath checks against path traversal and symlink abuse.
- Implemented atomic vault writes (`NamedTemporaryFile` + `fsync` + `os.replace`) and unsaved-vault switch protection.
- Added exclusive file locks and revision/hash checks to prevent concurrent overwrites.
- Added rate-limited cooldowns on repeated failed unlock, verification, and deletion attempts.
- Enforced password strength rules for both master and custom credential passwords.
- Applied owner-only NTFS DACLs on Windows (`SetNamedSecurityInfoW`) alongside `0600`/`0700` on POSIX.
- Added strict schema validation on decrypted vault payloads.

## Installation

### 1. Clone and install dependencies

```bash
git clone <repo-url>
cd credman
python -m venv venv
# Activate the virtual environment, then:
pip install -r requirements.txt
```

### 2. Run `credman` from any terminal (Windows)

**Option A - Add the repository folder to `PATH` (recommended):**

1. Copy the full path to your `credman` folder (for example, `C:\Tools\credman`).
2. Open **Edit the system environment variables** -> **Environment Variables** -> **User variables** -> `Path` -> **Edit** -> **New**, and paste the folder path.
3. Open a new terminal anywhere and run `credman`. (`credman.cmd` automatically uses the local `venv` if present, or your system Python.)


**Option B - Install as a CLI package with `pip`:**

```bash
pip install -e .
```

If installed inside a virtual environment, add `<repo>\venv\Scripts` to `PATH` (or install globally / via `pipx install .`) so `credman` is available from any folder.


## CLI Usage

Start the interactive CLI shell:

```bash
credman
```

Or pass a command directly from the terminal before entering the shell:

```bash
credman vaults
credman init personal
credman open personal
```

(You can also run `python project.py` directly from the repo folder.)

### Commands

| Command | Description |
| --- | --- |
| `init <vault>` | Create a new vault (master password: 12+ chars with upper, lower, digit, symbol) |
| `open <vault>` | Open an existing vault |
| `add <service> <username> generated\|custom` | Add a credential (quote values containing spaces; custom passwords require 8+ chars) |
| `vaults` | List available vaults |
| `list` | List credentials in the open vault |
| `show <service> <username> [--reveal]` | Copy password to clipboard (clears after 20s), or print with `--reveal` |
| `save` | Save changes to the open vault |
| `close` | Save and close the open vault |
| `delete <vault>` | Permanently delete a vault after confirmation and password check |
| `help` | Show available commands |
| `exit` | Save/close the open vault and quit |

## Security Notes

- **Encryption**: Vaults use Argon2id (`64 MiB`, 3 iterations, 4 lanes) and AES-256-GCM with versioned, authenticated headers. Legacy v1 Fernet vaults are upgraded on save.
- **Generated passwords**: Derived using Argon2id and HMAC-SHA256 with a per-credential random salt stored in the vault.
- **Storage & Locking**: Saves are written atomically via temp files and `os.replace`, with exclusive file locks and revision checks to prevent concurrent overwrites.
- **File Permissions**: Owner-only permissions (`0600`/`0700` on POSIX; owner-only DACLs on Windows).
- **Brute-force protection**: Repeated failed unlock/delete password attempts trigger a temporary cooldown.

## Tests

```bash
pytest
```

## License

This project is licensed under the [MIT License](LICENSE).
