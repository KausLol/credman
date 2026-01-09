import hashlib
import secrets
import string


# generate deterministic password from master password, service, and username
def generate_password(master_password, service, username, length: int = 16) -> str:
    combined = master_password + service + username
    seed_hash = hashlib.sha256(combined.encode()).digest()

    seed_int = int.from_bytes(seed_hash[:8], byteorder="big")

    uppercase = string.ascii_uppercase
    lowercase = string.ascii_lowercase
    digits = string.digits
    symbols = "!@#$%^&*()-_=+[]{}|;:,.<>?"

    all_chars = uppercase + lowercase + digits + symbols

    import random

    rng = random.Random(seed_int)

    password_chars = [
        rng.choice(uppercase),
        rng.choice(lowercase),
        rng.choice(digits),
        rng.choice(symbols),
    ]

    for _ in range(length - 4):
        password_chars.append(rng.choice(all_chars))

    rng.shuffle(password_chars)

    return "".join(password_chars)
