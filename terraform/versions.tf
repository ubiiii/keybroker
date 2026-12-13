terraform {
  required_version = ">= 1.6"

  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 8.0"
    }
  }

  # No backend is configured here on purpose. For real use, add a GCS backend
  # in a bucket with uniform access, versioning and CMEK, readable only by the
  # deployer. Terraform state for this module holds no secret key material
  # (see main.tf), but it does hold the config secret version.
}

provider "google" {
  project = var.project_id
  region  = var.region
}
