from crypto import encrypt, decrypt

data = {"services": ["github"]}
enc = encrypt(data, "mypassword")

print(enc)
print(decrypt(enc, "mypassword"))
