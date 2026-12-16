terraform {
  required_providers {
    unifidrive = {
      source = "henriquebastos/unifidrive"
    }
  }
}

# Recommended: provide connection settings via environment variables.
#
# For read-only v2 inventory (system, storage pools, identities):
#   UNIFIDRIVE_URL=https://192.0.2.10
#   UNIFIDRIVE_API_KEY=...
#   UNIFIDRIVE_CA_CERT_FILE=/path/to/unifi-ca.pem
#
# For Drive v1 data sources and resources (shared drives, NFS clients):
#   UNIFIDRIVE_URL=https://192.0.2.10
#   UNIFIDRIVE_USERNAME=terraform
#   UNIFIDRIVE_PASSWORD=...
#   UNIFIDRIVE_CA_CERT_FILE=/path/to/unifi-ca.pem
provider "unifidrive" {}

# Read-only API key configuration (works for unifidrive_system,
# unifidrive_storage_pools, unifidrive_identities, unifidrive_user, and
# unifidrive_group).
provider "unifidrive" {
  alias        = "readonly"
  url          = "https://192.0.2.10"
  api_key      = var.unifidrive_api_key
  ca_cert_file = "${path.module}/unifi-ca.pem"
}

# Explicit local session configuration. Never hardcode credentials in .tf files.
provider "unifidrive" {
  alias        = "explicit"
  url          = "https://192.0.2.10"
  username     = "terraform"
  password     = var.unifidrive_password
  ca_cert_file = "${path.module}/unifi-ca.pem"
}

variable "unifidrive_api_key" {
  type      = string
  sensitive = true
}

variable "unifidrive_password" {
  type      = string
  sensitive = true
}
