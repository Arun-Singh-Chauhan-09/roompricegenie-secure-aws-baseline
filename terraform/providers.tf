provider "aws" {
  region = var.aws_region

  # Every resource is tagged so ownership and data classification are traceable
  # (ISO 27001 A.5.9 inventory of assets, A.5.12 classification).
  default_tags {
    tags = {
      Project            = var.project
      Environment        = var.environment
      Owner              = "platform-security"
      DataClassification = "internal"
      ManagedBy          = "terraform"
    }
  }
}

# Credentials come from the environment (CLOUDFLARE_API_TOKEN), never from code.
provider "cloudflare" {}

# Credentials come from DD_API_KEY / DD_APP_KEY, never from code.
provider "datadog" {
  api_url = var.datadog_api_url
}
