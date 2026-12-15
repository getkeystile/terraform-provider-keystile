resource "keystile_service" "github" {
  vault = keystile_vault.main.name
  name  = "github"
  host  = "api.github.com"
  auth  = { type = "bearer", token = keystile_credential.github.key }
}

# The agent sends __example_key__ in X-Api-Key, and the proxy replaces it with
# the value of the credential EXAMPLE_KEY.
resource "keystile_service" "example" {
  vault = keystile_vault.main.name
  name  = "example"
  host  = "api.example.com"
  auth  = { type = "none" }
  substitutions = [
    { key = "EXAMPLE_KEY", placeholder = "__example_key__" },
  ]
  substitution_headers = ["X-Api-Key"]
}
