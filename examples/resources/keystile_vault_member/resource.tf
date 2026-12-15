resource "keystile_vault_member" "alice_main" {
  vault = keystile_vault.main.name
  user  = data.keystile_user.alice.email
  role  = "member"
}
