terraform {
  required_providers {
    keystile = {
      source = "getkeystile/keystile"
    }
  }
}

# endpoint and token default to KEYSTILE_ENDPOINT and KEYSTILE_TOKEN.
provider "keystile" {
  endpoint = "http://127.0.0.1:14321"
}
