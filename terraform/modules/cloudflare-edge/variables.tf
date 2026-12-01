variable "zone_id" {
  description = "Cloudflare zone ID."
  type        = string
}

variable "api_hostname" {
  description = "Record name for the API."
  type        = string
}

variable "api_origin" {
  description = "Origin hostname (e.g. ALB DNS name)."
  type        = string
}

variable "requests_per_minute" {
  description = "Per-IP request limit on /v1/ endpoints."
  type        = number
  default     = 300
}
