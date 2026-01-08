from core.vault import *

init_vault("personal", "master")
open_vault("personal", "master")

add_credential("github", "kaus", "generated")
add_credential("gmail", "kaus.s", "custom", "EmailPass123")

print(list_creds())
print(get_password("github", "kaus", "master"))
print(get_password("gmail", "kaus.s", "master"))

close_vault("master")
