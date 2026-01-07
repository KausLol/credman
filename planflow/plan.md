# Advanced Credential & Security Manager - CS50P Implementation Plan

## Overview
A CLI-based security manager using **file-based storage** (no databases). Perfect for CS50P final project - focuses on Python fundamentals, file I/O, encryption, and clean code structure.

---

## Recommended Technology Stack

### Primary Language
**Python 3.10+**

### Core Libraries (CS50P Friendly)

#### Must Have
- **cryptography** - Encryption/decryption (Fernet)
- **argon2-cffi** - Secure password hashing
- **secrets** (built-in) - Cryptographically secure random generation
- **json** (built-in) - Data storage format
- **hashlib** (built-in) - SHA-256 hashing
- **getpass** (built-in) - Secure password input

#### Nice to Have
- **click** or **argparse** (built-in) - CLI framework
- **colorama** - Cross-platform colored terminal output (simpler than Rich)
- **requests** - Breach API checking (optional)
- **pytest** - Testing framework

---

## Project Structure (File-Based)

```
credential-manager/
│
├── project.py                     # Main entry point (required by CS50P)
├── test_project.py               # Tests (required by CS50P)
├── requirements.txt              # Dependencies
├── README.md                     # Documentation
│
├── core/
│   ├── __init__.py
│   ├── crypto.py                 # Encryption/decryption
│   ├── key_derivation.py         # Master key management
│   └── password_generator.py     # Deterministic password generation
│
├── vault/
│   ├── __init__.py
│   ├── vault_manager.py          # Main vault operations
│   ├── file_handler.py           # File read/write operations
│   └── decoy_vault.py            # Decoy vault (optional)
│
├── security/
│   ├── __init__.py
│   ├── breach_monitor.py         # Breach checking
│   ├── password_health.py        # Password strength analysis
│   └── session_tracker.py        # Access logging
│
└── data/                          # Created at runtime
    ├── vault.enc                 # Main encrypted vault file
    ├── decoy.enc                 # Decoy vault file (optional)
    ├── config.json               # User preferences
    └── session.log               # Access logs (plaintext)
```

---

## File Storage Strategy

### No Database - Use Encrypted JSON Files

#### Main Vault File (vault.enc)
```python
# After decryption, contains:
{
    "version": "1.0",
    "created_at": "2024-01-08T12:00:00",
    "services": [
        {
            "id": "uuid-1",
            "name": "github.com",
            "rules": {
                "length": 20,
                "uppercase": true,
                "lowercase": true,
                "numbers": true,
                "symbols": true
            },
            "created_at": "2024-01-08T12:00:00",
            "last_accessed": "2024-01-08T12:05:00",
            "health_score": 95,
            "password_age_days": 30
        }
    ],
    "notes": [
        {
            "id": "uuid-2",
            "title": "Recovery Codes",
            "content": "code1, code2, code3",
            "created_at": "2024-01-08T12:00:00"
        }
    ],
    "api_keys": [
        {
            "id": "uuid-3",
            "name": "OpenAI API",
            "key": "sk-...",
            "environment": "production",
            "expiry_date": "2024-12-31",
            "created_at": "2024-01-08T12:00:00"
        }
    ]
}
```

#### Configuration File (config.json) - Plaintext
```json
{
    "vault_path": "./data/vault.enc",
    "auto_lock_minutes": 15,
    "password_defaults": {
        "length": 20,
        "uppercase": true,
        "lowercase": true,
        "numbers": true,
        "symbols": true
    },
    "breach_check_enabled": true,
    "session_logging": true
}
```

#### Session Log (session.log) - Plaintext
```
2024-01-08 12:00:00 | UNLOCK | Vault unlocked
2024-01-08 12:05:00 | ACCESS | Service: github.com
2024-01-08 12:10:00 | GENERATE | Service: github.com
2024-01-08 12:15:00 | LOCK | Vault locked
```

---

## Implementation Phases

### Phase 1: Foundation (Week 1-2)
**Goal:** Basic file I/O and encryption

#### Tasks
1. **Project Setup**
   - Create project structure
   - Install dependencies
   - Set up virtual environment

2. **Core Cryptography (crypto.py)**
   ```python
   Functions needed:
   - derive_key(master_password, salt) -> bytes
   - encrypt_data(data, key) -> bytes
   - decrypt_data(encrypted_data, key) -> data
   - generate_salt() -> bytes
   ```

3. **File Handler (file_handler.py)**
   ```python
   Functions needed:
   - load_vault(path, password) -> dict
   - save_vault(path, data, password) -> None
   - create_new_vault(path, password) -> dict
   ```

4. **Basic CLI (project.py)**
   ```python
   Commands to implement:
   - init: Create new vault
   - unlock: Decrypt and load vault into memory
   - lock: Clear memory and exit
   ```

#### Implementation Hints
- Use **Fernet** from cryptography library (symmetric encryption)
- Salt must be stored alongside encrypted data (not secret)
- Structure: `salt (32 bytes) + encrypted_json`
- Master password is hashed with Argon2, never stored
- Load entire vault into memory when unlocked (dict)

---

### Phase 2: Password Generator (Week 2-3)
**Goal:** Deterministic password generation (memory-based)

#### Tasks
1. **Password Generator (password_generator.py)**
   ```python
   Functions needed:
   - generate_password(master_secret, service_name, rules) -> str
   - apply_rules(raw_bytes, rules) -> str
   - calculate_entropy(password) -> float
   ```

2. **Service Management**
   ```python
   Functions needed:
   - add_service(vault_data, service_name, rules) -> None
   - get_service(vault_data, service_name) -> dict
   - list_services(vault_data) -> list
   - delete_service(vault_data, service_name) -> None
   ```

3. **CLI Commands**
   ```bash
   python project.py add github.com --length 20
   python project.py generate github.com
   python project.py list
   python project.py delete github.com
   ```

#### Implementation Hints
**Deterministic Generation Algorithm:**
```python
1. Combine master_password + service_name
2. Use PBKDF2/Argon2 to derive a service-specific key
3. Convert bytes to password characters based on rules
4. Same input = same password (no randomness!)
```

**Key Insight:** Passwords are computed on-the-fly, NEVER stored in vault file. Vault only stores service names and rules.

**Character Set Mapping:**
```python
# Convert bytes to password characters
uppercase = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
lowercase = "abcdefghijklmnopqrstuvwxyz"
numbers = "0123456789"
symbols = "!@#$%^&*"

# Use modulo to select characters from bytes
```

---

### Phase 3: Security Features (Week 3-4)
**Goal:** Password health and breach checking

#### Tasks
1. **Password Health (password_health.py)**
   ```python
   Functions needed:
   - check_password_reuse(vault_data, master_secret) -> list
   - calculate_health_score(password, age_days) -> int
   - check_password_strength(password) -> dict
   - get_password_age(service) -> int
   ```

2. **Breach Monitor (breach_monitor.py)**
   ```python
   Functions needed:
   - check_breach_hibp(password_hash) -> bool
   - hash_password_sha1(password) -> str
   - scan_all_passwords(vault_data, master_secret) -> dict
   ```

3. **Session Tracker (session_tracker.py)**
   ```python
   Functions needed:
   - log_event(event_type, details) -> None
   - get_recent_activity() -> list
   - update_last_accessed(vault_data, service_name) -> None
   ```

4. **CLI Commands**
   ```bash
   python project.py health-report
   python project.py check-breaches
   python project.py history
   ```

#### Implementation Hints
**Health Score Formula:**
```python
score = 100
- (password_age_days / 10)  # Decay over time
- (0 if strong else 20)     # Strength penalty
- (30 if reused else 0)     # Reuse penalty
- (50 if breached else 0)   # Breach penalty
```

**Breach Checking (HIBP k-anonymity):**
```python
1. Hash password with SHA-1
2. Send first 5 characters to HIBP API
3. Receive list of hash suffixes
4. Check locally if your hash suffix is in the list
5. Never send full password!
```

**Time-Based Decay:**
```python
# Color coding based on age
0-90 days: GREEN (healthy)
91-180 days: YELLOW (aging)
181+ days: RED (critical)
```

---

### Phase 4: Extended Features (Week 4-5)
**Goal:** Notes, API keys, and file encryption

#### Tasks
1. **Encrypted Notes**
   ```python
   Functions needed:
   - add_note(vault_data, title, content) -> None
   - get_note(vault_data, title) -> dict
   - list_notes(vault_data) -> list
   - delete_note(vault_data, title) -> None
   ```

2. **API Key Manager**
   ```python
   Functions needed:
   - add_api_key(vault_data, name, key, env, expiry) -> None
   - list_api_keys(vault_data) -> list
   - check_expiring_keys(vault_data) -> list
   ```

3. **File Encryption Tool**
   ```python
   Functions needed:
   - encrypt_file(filepath, password) -> None
   - decrypt_file(filepath, password) -> None
   - secure_delete(filepath) -> None
   ```

4. **CLI Commands**
   ```bash
   python project.py note add "Recovery Codes"
   python project.py note show "Recovery Codes"
   python project.py api add OpenAI --env prod --expiry 2024-12-31
   python project.py encrypt myfile.txt
   python project.py decrypt myfile.txt.enc
   ```

#### Implementation Hints
**File Encryption:**
```python
1. Read file in chunks (don't load entire file)
2. Encrypt with Fernet
3. Write to new file with .enc extension
4. Original structure: salt + encrypted_content
```

**API Key Expiry Warnings:**
```python
# Check on vault unlock
today = datetime.now()
for key in api_keys:
    days_until_expiry = (key.expiry - today).days
    if days_until_expiry < 30:
        print(f"WARNING: {key.name} expires in {days_until_expiry} days")
```

---

### Phase 5: Decoy Vault (Week 5-6) [OPTIONAL]
**Goal:** Plausible deniability

#### Tasks
1. **Multi-Password Support**
   ```python
   Functions needed:
   - create_decoy_vault(password) -> None
   - detect_vault_type(password) -> str  # "real" or "decoy"
   - populate_decoy_data() -> dict
   ```

2. **Decoy Content**
   ```python
   # Generate fake but realistic services
   fake_services = [
       "gmail.com",
       "facebook.com",
       "linkedin.com",
       "amazon.com"
   ]
   ```

#### Implementation Hints
**Key Derivation Strategy:**
```python
# Different passwords = different vaults
real_password → derives key1 → decrypts vault.enc
decoy_password → derives key2 → decrypts decoy.enc

# Both files exist, different passwords open different files
# No way to tell which is which from outside
```

**Vault Selection:**
```python
def load_vault(password):
    # Try both vault files
    try:
        data = decrypt(vault.enc, password)
        if data: return data  # Real vault
    except:
        pass
    
    try:
        data = decrypt(decoy.enc, password)
        if data: return data  # Decoy vault
    except:
        pass
    
    return None  # Wrong password
```

---

### Phase 6: Polish & Testing (Week 6-7)
**Goal:** CS50P submission ready

#### Tasks
1. **User Interface Improvements**
   - Colored output (colorama)
   - Input validation
   - Error messages
   - Help text for all commands

2. **Test Suite (test_project.py)**
   ```python
   Tests needed:
   - test_password_generation_deterministic()
   - test_encryption_decryption()
   - test_vault_operations()
   - test_password_health_scoring()
   - test_file_encryption()
   ```

3. **Documentation**
   - README.md with usage examples
   - Video demonstration (CS50P requirement)
   - Code comments and docstrings

#### Implementation Hints
**Required CS50P Components:**
```
✓ project.py - Main program
✓ test_project.py - At least 3 test functions
✓ requirements.txt - All dependencies
✓ README.md - Detailed explanation
✓ Video demo - Upload to YouTube
```

**Testing Strategy:**
```python
# Test password determinism
def test_password_generation():
    pwd1 = generate_password("master", "github", rules)
    pwd2 = generate_password("master", "github", rules)
    assert pwd1 == pwd2  # Must be identical!

# Test encryption round-trip
def test_encryption():
    data = {"test": "data"}
    encrypted = encrypt_data(data, key)
    decrypted = decrypt_data(encrypted, key)
    assert data == decrypted
```

---

## CLI Command Reference

### Vault Management
```bash
python project.py init                    # Create new vault
python project.py status                  # Check vault status
```

### Password Operations (Session-based)
```bash
# Start session
python project.py session start

# Within session
add github.com                            # Add service
generate github.com                       # Generate & show password
list                                      # List all services
info github.com                           # Show service details
delete github.com                         # Remove service
update github.com --length 25             # Update rules

# End session
exit                                      # Lock vault and exit
```

### Security Commands
```bash
python project.py health-report           # Security overview
python project.py check-breaches          # Check all passwords
python project.py history                 # Show access log
```

### Notes & API Keys
```bash
python project.py note add                # Interactive note creation
python project.py note list               # List all notes
python project.py note show "Title"       # Display note

python project.py api add                 # Interactive API key creation
python project.py api list                # List all API keys
```

### File Encryption
```bash
python project.py encrypt file.txt        # Encrypt file
python project.py decrypt file.txt.enc    # Decrypt file
```

---

## File Storage Details

### Vault File Structure (vault.enc)
```
[32 bytes: salt]
[encrypted JSON data]
```

### Encryption Process
```python
1. Generate random salt (32 bytes)
2. Derive key from password + salt using Argon2
3. Encrypt JSON data with Fernet(key)
4. Write: salt + encrypted_data to file
```

### Decryption Process
```python
1. Read file
2. Extract first 32 bytes (salt)
3. Extract remaining bytes (encrypted_data)
4. Derive key from password + salt
5. Decrypt with Fernet(key)
6. Parse JSON → return dict
```

---

## Security Best Practices

### Critical Rules for CS50P Project
1. **Never Store Master Password**
   - Only store derived keys temporarily in memory
   - Clear variables after use: `del password`

2. **Use Proper Libraries**
   - Don't implement your own crypto
   - Use `cryptography` (Fernet) for encryption
   - Use `argon2-cffi` for password hashing

3. **Input Validation**
   - Validate all user input
   - Handle file not found errors
   - Catch decryption errors (wrong password)

4. **Memory Safety**
   - Load vault into memory when unlocked
   - Save to file when modified
   - Clear memory dict when locked

5. **File Permissions**
   ```python
   import os
   os.chmod("vault.enc", 0o600)  # Only owner can read/write
   ```

---

## CS50P-Specific Requirements

### project.py Structure
```python
#!/usr/bin/env python3
"""
Advanced Credential & Security Manager
CS50P Final Project
"""

import sys
from core.crypto import derive_key, encrypt_data, decrypt_data
from vault.vault_manager import VaultManager

def main():
    """Main entry point"""
    if len(sys.argv) < 2:
        print("Usage: python project.py <command>")
        sys.exit(1)
    
    command = sys.argv[1]
    
    if command == "init":
        init_vault()
    elif command == "session":
        start_session()
    # ... more commands
    else:
        print(f"Unknown command: {command}")
        sys.exit(1)

def init_vault():
    """Initialize new vault"""
    # Implementation here
    pass

def start_session():
    """Start interactive session"""
    # Implementation here
    pass

# More functions...

if __name__ == "__main__":
    main()
```

### test_project.py Structure
```python
#!/usr/bin/env python3
"""
Tests for Credential Manager
"""

import pytest
from project import init_vault, generate_password
from core.crypto import encrypt_data, decrypt_data

def test_password_generation_deterministic():
    """Test that same inputs produce same password"""
    pwd1 = generate_password("master123", "github", {})
    pwd2 = generate_password("master123", "github", {})
    assert pwd1 == pwd2

def test_encryption_round_trip():
    """Test encryption and decryption"""
    data = {"test": "data"}
    key = b"test_key_32_bytes_long_exactly!!"
    encrypted = encrypt_data(data, key)
    decrypted = decrypt_data(encrypted, key)
    assert data == decrypted

def test_different_passwords_different_output():
    """Test different inputs produce different passwords"""
    pwd1 = generate_password("master123", "github", {})
    pwd2 = generate_password("master456", "github", {})
    assert pwd1 != pwd2

# More tests...
```

### requirements.txt
```
cryptography>=41.0.0
argon2-cffi>=23.0.0
colorama>=0.4.6
click>=8.1.0
pytest>=7.4.0
requests>=2.31.0
```

---

## Development Workflow

### Step-by-Step Implementation

#### Week 1: Core Crypto
1. Create project structure
2. Implement `crypto.py` (encryption/decryption)
3. Implement `file_handler.py` (file operations)
4. Test encryption round-trip
5. Create basic `project.py` with init command

#### Week 2: Password Generator
1. Implement `password_generator.py`
2. Add service management functions
3. Create add/generate/list commands
4. Test deterministic generation
5. Write first 3 pytest tests

#### Week 3: Security Features
1. Implement health scoring
2. Add breach checking (optional)
3. Create session logging
4. Add health-report command
5. Add color-coded output

#### Week 4: Extended Features
1. Add notes functionality
2. Add API key management
3. Implement file encryption
4. Test all features
5. Fix bugs

#### Week 5-6: Polish & Documentation
1. Clean up code
2. Add comments and docstrings
3. Write comprehensive README
4. Record video demo
5. Submit to CS50P

---

## Simplified Scope (If Needed)

### Minimum Viable Project (MVP)
If time is limited, focus on:
- ✅ Vault initialization & unlocking
- ✅ Deterministic password generation
- ✅ Add/list/generate services
- ✅ Basic file encryption
- ✅ File-based storage (JSON)
- ✅ 3+ pytest tests

### Can Skip
- ❌ Breach checking
- ❌ Decoy vault
- ❌ API key management
- ❌ Advanced health scoring
- ❌ Session logging

---

## Common Pitfalls & Solutions

### Pitfall 1: Fernet Key Format
**Problem:** Fernet requires 32-byte URL-safe base64 key
**Solution:**
```python
from cryptography.fernet import Fernet
import base64

# Generate Fernet key from password
key = base64.urlsafe_b64encode(derived_key[:32])
f = Fernet(key)
```

### Pitfall 2: JSON Serialization
**Problem:** Can't serialize bytes to JSON
**Solution:**
```python
import base64

# Before saving
encrypted_bytes = encrypt(data)
json_safe = base64.b64encode(encrypted_bytes).decode()

# After loading
encrypted_bytes = base64.b64decode(json_safe)
data = decrypt(encrypted_bytes)
```

### Pitfall 3: Password in Memory
**Problem:** Password stays in memory
**Solution:**
```python
def use_password():
    password = getpass.getpass()
    try:
        # Use password
        key = derive_key(password, salt)
    finally:
        # Clear from memory
        del password
```

### Pitfall 4: File Already Exists
**Problem:** Overwriting existing vault
**Solution:**
```python
import os

def init_vault(path):
    if os.path.exists(path):
        response = input("Vault exists. Overwrite? (yes/no): ")
        if response.lower() != "yes":
            return
    # Create new vault
```

---

## Timeline Summary (CS50P Optimized)

| Week | Focus | Deliverable |
|------|-------|-------------|
| 1 | Core crypto + file I/O | Working encryption |
| 2 | Password generator | Generate/store passwords |
| 3 | Security features | Health scoring |
| 4 | Extended features | Notes + file encryption |
| 5 | Testing + documentation | Complete project |
| 6 | Video + submission | CS50P ready! |

---

## Final Checklist

### Code Requirements
- [ ] project.py with main() function
- [ ] At least 3 functions besides main()
- [ ] test_project.py with 3+ tests
- [ ] requirements.txt with dependencies
- [ ] Proper error handling
- [ ] Input validation

### Documentation Requirements
- [ ] README.md with clear explanation
- [ ] Usage examples
- [ ] Design choices explained
- [ ] Installation instructions

### CS50P Requirements
- [ ] Video demo (< 3 minutes)
- [ ] Uploaded to YouTube
- [ ] Link in README
- [ ] Code on GitHub

### Testing
- [ ] All tests pass
- [ ] Test deterministic password generation
- [ ] Test encryption/decryption
- [ ] Test vault operations

---

## Example README Structure

```markdown
# Advanced Credential & Security Manager
#### Video Demo: <URL HERE>
#### Description:

A command-line password manager that generates passwords deterministically
without storing them. Built for CS50P final project.

## Features
- Memory-based password generation (no storage!)
- Encrypted vault using Fernet encryption
- Password health monitoring
- File encryption tools
- Breach awareness (optional)

## Installation
...

## Usage
...

## Design Choices
...

## Testing
...
```

---

## Final Tips for CS50P Success

1. **Start Early** - This is a 5-6 week project
2. **Test Often** - Write tests as you code
3. **Keep It Simple** - Focus on core features first
4. **Document Everything** - Good comments = good grades
5. **Ask Questions** - Use CS50 Discord and forums
6. **Video Matters** - Practice your demo multiple times

Good luck with your CS50P final project! 🎓🔐