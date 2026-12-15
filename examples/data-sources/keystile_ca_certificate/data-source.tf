# For the machines that run agents to trust the proxy's certificates.
data "keystile_ca_certificate" "ca" {}

output "ca_pem" {
  value = data.keystile_ca_certificate.ca.pem
}
