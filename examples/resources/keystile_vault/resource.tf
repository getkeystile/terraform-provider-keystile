resource "keystile_vault" "main" {
  name = "main"
  # Terraform manages the services, so agents do not propose them.
  proposals_enabled = false
}
