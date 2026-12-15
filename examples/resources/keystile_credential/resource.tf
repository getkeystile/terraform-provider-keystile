variable "github_token" {
  type      = string
  sensitive = true
}

resource "keystile_credential" "github" {
  vault    = keystile_vault.main.name
  key      = "GITHUB_TOKEN"
  value_wo = var.github_token # write-only: kept out of the state
}

variable "google_client_secret" {
  type      = string
  sensitive = true
}

variable "google_refresh_token" {
  type      = string
  sensitive = true
}

# An OAuth credential: keystile refreshes the access token before it expires.
# Give a new refresh token with a new refresh_token_wo_version.
resource "keystile_credential" "google" {
  vault = keystile_vault.main.name
  key   = "GOOGLE_TOKEN"
  oauth {
    token_url                = "https://oauth2.googleapis.com/token"
    client_id                = "1234.apps.googleusercontent.com"
    token_auth               = "post"
    client_secret_wo         = var.google_client_secret
    refresh_token_wo         = var.google_refresh_token
    refresh_token_wo_version = 1
  }
}
