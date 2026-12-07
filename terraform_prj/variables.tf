variable "subscription_id" {
  description = "Target Azure subscription id"
  type        = string
}

variable "env" {
  description = "Environment name (dev, test, prod)"
  type        = string
  default     = "dev"
  validation {
    condition     = contains(["dev", "test", "prod"], var.env)
    error_message = "env must be dev, test or prod."
  }
}

variable "location" {
  description = "Azure region"
  type        = string
  default     = "westeurope"
}

variable "tags" {
  description = "Tags applied to every resource"
  type        = map(string)
  default = {
    product = "rgsec"
    owner   = "rgplus-security"
  }
}
