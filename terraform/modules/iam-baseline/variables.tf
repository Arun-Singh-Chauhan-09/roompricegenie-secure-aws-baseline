variable "name" {
  description = "Name prefix."
  type        = string
}

variable "partition" {
  description = "AWS partition."
  type        = string
}

variable "github_repository" {
  description = "owner/repo allowed to assume the CI role."
  type        = string

  validation {
    condition     = can(regex("^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$", var.github_repository))
    error_message = "github_repository must look like owner/repo."
  }
}
