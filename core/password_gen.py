import hashlib


def generate_password(master_password, service, username, length: int = 12) -> str:
    combined = master_password + service + username

    hash_bytes = hashlib.sha256(combined.encode()).hexdigest()
    return hash_bytes[:length]
