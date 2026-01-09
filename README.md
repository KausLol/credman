# credman - Secure Credentials Manager
#### Video Demo: <https://youtu.be/w-btcqu1w8k>

## Introduction

credman is a command-line password manager built with Python that helps you securely store and manage your passwords across different services. Instead of remembering dozens of passwords or writing them down insecurely, credman encrypts all your credentials in password-protected vaults. It supports both custom passwords and deterministically generated passwords, giving you flexibility in how you manage your credentials.

## Why credman?

I built credman because I was tired of browser-based password managers that sync to the cloud and worry about data breaches. With credman, your passwords stay on your machine, encrypted with industry-standard cryptography. The deterministic password generation feature is particularly interesting, as it generates the same password every time for a given service using your master password, so you don't even need to store the actual password in some cases.

## Features

- **Secure Encryption**: Uses PBKDF2-HMAC-SHA256 with 480,000 iterations (OWASP 2023 standard) and Fernet symmetric encryption
- **Multiple Vaults**: Create separate vaults for different contexts (work, personal, etc.)
- **Two Password Modes**: 
  - Generated passwords: Deterministic, strong passwords created from your master password
  - Custom passwords: Store your own passwords securely
- **Password Validation**: Enforces strong master passwords with minimum requirements
- **Colorful Interface**: Pleasant terminal UI with cyan accents and color-coded messages
- **Interactive Shell**: REPL mode for convenient credential management
- **Secure File Permissions**: Vault files automatically set to 600 (owner read/write only)

## Project Structure

```
PasswordManager/
├── project.py              # Main application and CLI interface
├── requirements.txt        # Python dependencies
├── test_project.py         # Unit tests
├── README.md              # This file
├── core/                  # Core functionality modules
│   ├── __init__.py
│   ├── crypto.py          # Encryption/decryption functions
│   ├── password_gen.py    # Password generation algorithm
│   └── vault.py           # Vault management and credential storage
└── vaults/                # Encrypted vault files (.enc)
```

### File Descriptions

**project.py** - This is the heart of the application. It contains all the command-line interface logic, including the REPL (Read-Eval-Print Loop) for interactive use and command parsing for direct execution. The file handles user input, calls appropriate functions from the core modules, and manages the colorful output using colorama. I made the decision to keep all UI logic here rather than spreading it across modules to make the interface consistent and easier to modify.

**core/crypto.py** - Handles all cryptographic operations. Initially, I was using simple SHA-256 hashing for key derivation, but after researching password security best practices, I switched to PBKDF2 with 480,000 iterations. This module also manages salt generation and prepends it to encrypted data. The encrypt/decrypt functions work with JSON serialization to store vault data structures.

**core/password_gen.py** - Implements deterministic password generation. This was one of the trickier design choices. I wanted passwords that were reproducible (same inputs = same password) but also cryptographically strong. The solution uses the master password + service + username as a seed for Python's random module, ensuring determinism while still generating passwords with all character types (uppercase, lowercase, digits, symbols). Early versions just truncated SHA-256 hashes, which only gave hexadecimal characters, which was way too weak.

**core/vault.py** - Manages vault operations and credential storage. This module maintains global state for the currently open vault, which some might argue isn't ideal for a larger application, but for a CLI tool, it keeps the code simple and straightforward. It includes functions for creating vaults, opening them, adding credentials, and retrieving passwords. I added input validation here to prevent empty service names or usernames, which was a bug I discovered during testing.

**requirements.txt** - Lists all Python package dependencies. The main ones are cryptography (for Fernet encryption and PBKDF2), colorama (for terminal colors), and art (for the ASCII banner). I kept dependencies minimal to avoid bloat.

## Design Decisions

**Password Storage**: One major decision was whether to store generated passwords or regenerate them each time. I chose regeneration because it means the vault file is smaller and there's less sensitive data at rest. The trade-off is that you need your master password to get your service passwords, but that's true either way.

**REPL vs Command-Only**: Initially, the tool only worked in REPL mode OR command mode, not both. I changed it so command-line arguments execute first, then drop you into REPL. This gives the best of both worlds, quick one-off commands when needed, but the convenience of staying in the shell for multiple operations.

**Password Validation**: I debated how strict to make password requirements. I settled on minimum 8 characters with at least one letter and one digit. Not the strictest possible, but enough to prevent truly weak passwords while not being annoying.

**File Permissions**: Setting vault files to mode 600 (owner-only read/write) was a late addition but important for security. Even though the files are encrypted, there's no reason other users should be able to read them.

**Color Scheme**: The multi-color UI was a deliberate choice to make the terminal experience more pleasant.

## Usage

### Interactive Mode (REPL)

Simply run the program without arguments:
```bash
python project.py
```

This opens the interactive shell where you can execute commands.

### Command-Line Mode

Execute commands directly and then enter REPL:
```bash
python project.py vaults              # List all vaults
python project.py init myvault        # Create a new vault
python project.py open myvault        # Open a vault
python project.py show github user    # Show a password
```

### Available Commands

- `init <vault>` - Create a new vault with a master password
- `open <vault>` - Open an existing vault
- `add <service> <username> generated|custom` - Add a new credential
- `vaults` - List all available vaults
- `list` - Show all credentials in the open vault
- `show <service> <username>` - Display password for a service
- `help` - Show command help
- `exit` - Close vault and exit


## Security Considerations

- Master passwords are never stored, only used for encryption/decryption
- Vault files use PBKDF2 key derivation with 480,000 iterations
- All vault files have restricted permissions (600)
- Passwords are validated for minimum strength requirements
- Incorrect password attempts are limited during exit to prevent data loss

## Future Enhancements

Some features I'd like to add in the future:
- Ability to delete or update credentials
- Additional features like storing and encrypting files, notes, API Keys
- Export/import vault data (encrypted)
- Password strength indicator for custom passwords
- Auto-copy passwords to clipboard
- Vault backup and restore
