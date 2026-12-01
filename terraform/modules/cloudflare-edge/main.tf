# Cloudflare edge in front of the pricing API: proxied DNS, strict TLS,
# WAF custom rules and rate limiting.
# ISO 27001: A.8.20 network security, A.8.21 security of network services,
# A.8.24 cryptography (TLS).

terraform {
  required_providers {
    cloudflare = {
      source = "cloudflare/cloudflare"
    }
  }
}

resource "cloudflare_record" "api" {
  zone_id = var.zone_id
  name    = var.api_hostname
  type    = "CNAME"
  content = var.api_origin
  proxied = true # hides the origin, enables WAF and DDoS protection
  ttl     = 1    # automatic when proxied
  comment = "Pricing API - managed by Terraform"
}

resource "cloudflare_zone_settings_override" "tls" {
  zone_id = var.zone_id

  settings {
    ssl                      = "strict" # Full (strict): validate the origin certificate
    min_tls_version          = "1.2"
    tls_1_3                  = "on"
    always_use_https         = "on"
    automatic_https_rewrites = "on"
    opportunistic_encryption = "on"
    security_level           = "medium"
    browser_check            = "on"

    security_header {
      enabled            = true
      max_age            = 31536000
      include_subdomains = true
      preload            = true
      nosniff            = true
    }
  }
}

resource "cloudflare_ruleset" "waf_custom" {
  zone_id     = var.zone_id
  name        = "pricing-api-custom-waf"
  description = "Custom WAF rules for the pricing API"
  kind        = "zone"
  phase       = "http_request_firewall_custom"

  rules {
    action      = "block"
    description = "Block requests to admin and internal paths from the internet"
    expression  = "starts_with(http.request.uri.path, \"/admin\") or starts_with(http.request.uri.path, \"/internal\")"
    enabled     = true
  }

  rules {
    action      = "block"
    description = "Only allow methods the API uses"
    expression  = "not http.request.method in {\"GET\" \"POST\" \"OPTIONS\"}"
    enabled     = true
  }

  rules {
    action      = "managed_challenge"
    description = "Challenge clients that send no User-Agent (scripted scanners)"
    expression  = "http.user_agent eq \"\""
    enabled     = true
  }
}

resource "cloudflare_ruleset" "rate_limit" {
  zone_id     = var.zone_id
  name        = "pricing-api-rate-limit"
  description = "Per-IP rate limit for the pricing API"
  kind        = "zone"
  phase       = "http_ratelimit"

  rules {
    action      = "block"
    description = "Max ${var.requests_per_minute} requests per minute per IP on /v1/"
    expression  = "starts_with(http.request.uri.path, \"/v1/\")"
    enabled     = true

    ratelimit {
      characteristics     = ["cf.colo.id", "ip.src"]
      period              = 60
      requests_per_period = var.requests_per_minute
      mitigation_timeout  = 600
    }
  }
}
