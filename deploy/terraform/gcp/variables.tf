variable "project_id" {
  description = "GCP project to create the cluster in."
  type        = string
}

variable "admin_cidr" {
  description = "Only this address range may reach SSH (22) and the Kubernetes API (6443), e.g. your IP as \"203.0.113.4/32\"."
  type        = string
  validation {
    condition     = can(cidrhost(var.admin_cidr, 0)) && var.admin_cidr != "0.0.0.0/0"
    error_message = "admin_cidr must be a CIDR range and not 0.0.0.0/0: the demo workloads are deliberately vulnerable."
  }
}

variable "region" {
  type    = string
  default = "us-central1"
}

variable "zone" {
  description = "Both VMs go in this one zone, so traffic between them is free."
  type        = string
  default     = "us-central1-a"
}

variable "name_prefix" {
  type    = string
  default = "shield"
}

variable "machine_type" {
  description = "2 vCPU / 8 GB: room for k3s + shield + Trivy + the ACME shop + Online Boutique. e2-medium (4 GB) is enough without Online Boutique."
  type        = string
  default     = "e2-standard-2"
}

variable "disk_size_gb" {
  type    = number
  default = 30
}

variable "ssh_user" {
  type    = string
  default = "shield"
}

variable "ssh_public_key_path" {
  type    = string
  default = "~/.ssh/id_ed25519.pub"
}

variable "k3s_channel" {
  description = "k3s release channel (stable, latest, or a minor such as v1.31)."
  type        = string
  default     = "stable"
}

variable "billing_account_id" {
  description = "Optional. Set it (e.g. 012345-6789AB-CDEF01) to create a monthly budget alert."
  type        = string
  default     = ""
}

variable "budget_usd" {
  description = "Monthly budget; alerts at 50%, 90% and 100% go to the billing account's admins."
  type        = number
  default     = 80
}
