# Changelog

All notable changes to this project are documented in this file.

## [3.0.0] - 2026-12-31

### Added
- Windows `PATH` launcher (`credman.cmd`) and `pyproject.toml` console script (`credman`).
- Per-user default vault directory (`%LOCALAPPDATA%\credman\vaults` / `~/.local/share/credman/vaults`) with `CREDMAN_VAULT_DIR` override.
- `delete <vault>` command requiring exact phrase confirmation and password verification.
- `save` and `close` commands, plus `--reveal` flag for `show`.
- Quoted argument parsing with `shlex` to support spaces in service names and usernames.
- `MIT` license (`LICENSE`).

### Changed
- Updated startup CLI banner with magenta-to-cyan palette, divider, and subtitle; added repo logo (`logo.png`).
- `show` now copies passwords to the clipboard (20s auto-clear) instead of printing to terminal by default.
- Replaced hardcoded KDF settings with versioned `CMVAULT2` headers (`Argon2id` + `AES-256-GCM`), auto-migrating legacy v1 vaults on save.
- Replaced `random.Random` password generation with `Argon2id`, length-prefixed inputs, per-credential salts, and an `HMAC-SHA256` stream.

### Security
- Removed plaintext master password storage from active vault state and zeroed key buffers on close.
- Enforced strict vault name validation and realpath checks to prevent path traversal and symlink abuse.
- Implemented atomic vault writes (`NamedTemporaryFile` + `fsync` + `os.replace`) and unsaved-change protection before switching vaults.
- Added exclusive file locks and revision/hash checks to prevent concurrent overwrites.
- Added rate-limited cooldowns on repeated failed unlock, verification, and deletion attempts.
- Enforced password strength rules on both master and custom credential passwords.
- Applied owner-only NTFS DACLs on Windows (`SetNamedSecurityInfoW`) alongside `0600`/`0700` on POSIX.
- Added strict schema validation on decrypted vault payloads.
