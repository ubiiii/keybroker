variable "project_id" {
  description = "GCP project to deploy into."
  type        = string
}

variable "region" {
  description = "Region for Cloud Run and Secret Manager replicas."
  type        = string
  default     = "us-central1"
}

variable "name" {
  description = "Base name for resources."
  type        = string
  default     = "keybroker"

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{2,18}$", var.name))
    error_message = "name must be 3-19 chars of lowercase letters, digits and hyphens (it prefixes IDs with length limits)."
  }
}

variable "image" {
  description = "Container image, pinned by digest (…@sha256:…). Tags are rejected so a deploy is reproducible."
  type        = string

  validation {
    condition     = can(regex("@sha256:[0-9a-f]{64}$", var.image))
    error_message = "image must be pinned by digest (ending in @sha256:<64 hex>)."
  }
}

variable "config_file" {
  description = "Path to the keybroker config YAML (policy + trusted issuers). Not secret, but versioned in Secret Manager so it can change without rebuilding the image."
  type        = string
}

variable "github_repository" {
  description = "owner/repo allowed to deploy keybroker via Workload Identity Federation."
  type        = string

  validation {
    condition     = can(regex("^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$", var.github_repository))
    error_message = "github_repository must look like owner/repo."
  }
}

variable "github_repository_owner_id" {
  description = "Numeric GitHub owner ID. Matching on the immutable ID (not the name) prevents a renamed or re-registered org from inheriting trust."
  type        = string

  validation {
    condition     = can(regex("^[0-9]+$", var.github_repository_owner_id))
    error_message = "github_repository_owner_id must be numeric."
  }
}

variable "deploy_ref" {
  description = "Only workflows running on this ref may impersonate the deployer service account."
  type        = string
  default     = "refs/heads/main"
}

variable "allow_unauthenticated" {
  description = "Grant roles/run.invoker to allUsers. keybroker authenticates callers itself (OIDC), so this is a valid choice for callers outside GCP such as GitHub-hosted runners; leaving it false adds Cloud Run IAM as a second gate."
  type        = bool
  default     = false
}

variable "max_instances" {
  description = "Upper bound on Cloud Run instances. The replay cache is per instance, so values above 1 weaken replay protection unless a shared store is added (see README)."
  type        = number
  default     = 1

  validation {
    condition     = var.max_instances >= 1 && var.max_instances <= 10
    error_message = "max_instances must be between 1 and 10."
  }
}

variable "deletion_protection" {
  description = "Protect the Cloud Run service from accidental deletion."
  type        = bool
  default     = true
}
