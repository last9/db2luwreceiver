terraform {
  required_version = ">= 1.3.0"

  required_providers {
    last9 = {
      source  = "last9/last9"
      version = ">= 0.4.0, < 1.0.0"
    }
  }
}

provider "last9" {
  api_base_url         = var.api_base_url
  org                  = var.org
  refresh_token        = var.refresh_token
  delete_refresh_token = var.delete_refresh_token
}

variable "api_base_url" {
  type        = string
  description = "Last9 API base URL (e.g. https://app.last9.io)."
}

variable "org" {
  type        = string
  description = "Last9 organization slug."
}

variable "refresh_token" {
  type        = string
  description = "Last9 refresh token (keep in terraform.tfvars, never commit)."
  sensitive   = true
}

variable "delete_refresh_token" {
  type        = string
  description = "Optional delete-capable refresh token for destroys."
  default     = ""
  sensitive   = true
}

variable "region" {
  type        = string
  description = "Last9 region slug for dashboards."
}
