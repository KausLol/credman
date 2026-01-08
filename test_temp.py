from vault import init_vault, load_vault, add_service, save_vault

init_vault("password123")

vault = load_vault("password123")
print(vault)

add_service(vault, "github")
save_vault(vault, "password123")

vault2 = load_vault("password")
print(vault2)
