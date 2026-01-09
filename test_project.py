import pytest
import os
from project import command, exit_cmd, list_cmd
from core.vault import init_vault, open_vault, close_vault, get_active_vault
from core.password_gen import generate_password
from core.crypto import encrypt, decrypt


def test_command():
    result = command([])
    assert result == True
    
    result = command(["help"])
    assert result == True
    
    result = command(["invalid"])
    assert result == True


def test_exit_cmd():
    result = exit_cmd()
    assert result == False


def test_list_cmd():
    vault_path = "vaults/test_list.enc"
    
    if os.path.exists(vault_path):
        os.remove(vault_path)
    
    init_vault("test_list", "pass123")
    open_vault("test_list", "pass123")
    
    list_cmd()
    
    close_vault("pass123")
    os.remove(vault_path)
    assert True


def test_generate_password():
    pwd = generate_password("master123", "github", "user", 16)
    assert len(pwd) == 16
    
    pwd2 = generate_password("master123", "github", "user", 16)
    assert pwd == pwd2
    
    assert any(c.isupper() for c in pwd)
    assert any(c.islower() for c in pwd)
    assert any(c.isdigit() for c in pwd)


def test_encrypt():
    data = {"test": "value"}
    encrypted = encrypt(data, "testpass123")
    assert isinstance(encrypted, bytes)
    assert len(encrypted) > 16


def test_decrypt():
    data = {"credentials": []}
    encrypted = encrypt(data, "correctpass")
    
    with pytest.raises(ValueError):
        decrypt(encrypted, "wrongpass")
    
    result = decrypt(encrypted, "correctpass")
    assert result == data
