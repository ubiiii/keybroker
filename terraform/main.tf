locals {
  apis = [
    "run.googleapis.com",
    "secretmanager.googleapis.com",
    "iam.googleapis.com",
    "iamcredentials.googleapis.com",
    "sts.googleapis.com",
  ]
}

resource "google_project_service" "apis" {
  for_each           = toset(local.apis)
  service            = each.value
  disable_on_destroy = false
}

# ---------------------------------------------------------------------------
# Runtime identity: a dedicated service account with NO project-level roles.
# Its only permission is reading its own two secrets (below).
# ---------------------------------------------------------------------------
resource "google_service_account" "runtime" {
  account_id   = "${var.name}-run"
  display_name = "keybroker runtime"
  description  = "Runs the keybroker Cloud Run service. Least privilege: secret access only."
  depends_on   = [google_project_service.apis]
}

# ---------------------------------------------------------------------------
# Signing key. Terraform creates the secret *container* only. The key material
# is added out of band so it never appears in Terraform state or plan output:
#
#   keybroker genkey -out key.pem -pub key.pub.pem
#   gcloud secrets versions add <name>-signing-key --data-file=key.pem
#   shred -u key.pem
# ---------------------------------------------------------------------------
resource "google_secret_manager_secret" "signing_key" {
  secret_id = "${var.name}-signing-key"

  replication {
    user_managed {
      replicas {
        location = var.region
      }
    }
  }

  labels     = { app = var.name, kind = "signing-key" }
  depends_on = [google_project_service.apis]
}

resource "google_secret_manager_secret_iam_member" "runtime_reads_signing_key" {
  secret_id = google_secret_manager_secret.signing_key.id
  role      = "roles/secretmanager.secretAccessor"
  member    = google_service_account.runtime.member
}

# Config (policy + trusted issuers). Not secret, but Secret Manager gives
# versioning, IAM and audit logs for changes to who-gets-what policy.
resource "google_secret_manager_secret" "config" {
  secret_id = "${var.name}-config"

  replication {
    user_managed {
      replicas {
        location = var.region
      }
    }
  }

  labels     = { app = var.name, kind = "config" }
  depends_on = [google_project_service.apis]
}

resource "google_secret_manager_secret_version" "config" {
  secret      = google_secret_manager_secret.config.id
  secret_data = file(var.config_file)
}

resource "google_secret_manager_secret_iam_member" "runtime_reads_config" {
  secret_id = google_secret_manager_secret.config.id
  role      = "roles/secretmanager.secretAccessor"
  member    = google_service_account.runtime.member
}
