# ---------------------------------------------------------------------------
# Workload Identity Federation for GitHub Actions.
#
# Lets one repository's workflow on one ref deploy new keybroker revisions
# without any long-lived service-account key: the GitHub OIDC token is
# exchanged at sts.googleapis.com for a short-lived Google token. This is the
# same pattern keybroker itself implements for its own downstream services.
# ---------------------------------------------------------------------------
resource "google_iam_workload_identity_pool" "github" {
  workload_identity_pool_id = "${var.name}-github"
  display_name              = "GitHub Actions"
  description               = "OIDC federation for GitHub Actions deploying ${var.name}"
  depends_on                = [google_project_service.apis]
}

resource "google_iam_workload_identity_pool_provider" "github" {
  workload_identity_pool_id          = google_iam_workload_identity_pool.github.workload_identity_pool_id
  workload_identity_pool_provider_id = "github-oidc"
  display_name                       = "GitHub OIDC"

  attribute_mapping = {
    "google.subject"                = "assertion.sub"
    "attribute.repository"          = "assertion.repository"
    "attribute.repository_owner_id" = "assertion.repository_owner_id"
    "attribute.ref"                 = "assertion.ref"
    "attribute.repository_ref"      = "assertion.repository + '@' + assertion.ref"
  }

  # Without a condition, ANY GitHub repository could obtain a federated token
  # from this pool. Restrict to the owner (by immutable ID) and repository.
  attribute_condition = <<-EOT
    assertion.repository_owner_id == "${var.github_repository_owner_id}" &&
    assertion.repository == "${var.github_repository}"
  EOT

  oidc {
    issuer_uri = "https://token.actions.githubusercontent.com"
  }
}

# Deployer identity used by CI. It can update this one service and act as the
# runtime service account when doing so; nothing else.
resource "google_service_account" "deployer" {
  account_id   = "${var.name}-deploy"
  display_name = "keybroker deployer (GitHub Actions via WIF)"
  depends_on   = [google_project_service.apis]
}

resource "google_service_account_iam_member" "github_impersonates_deployer" {
  service_account_id = google_service_account.deployer.name
  role               = "roles/iam.workloadIdentityUser"
  member             = "principalSet://iam.googleapis.com/${google_iam_workload_identity_pool.github.name}/attribute.repository_ref/${var.github_repository}@${var.deploy_ref}"
}

resource "google_cloud_run_v2_service_iam_member" "deployer_develops_service" {
  name     = google_cloud_run_v2_service.keybroker.name
  location = google_cloud_run_v2_service.keybroker.location
  role     = "roles/run.developer"
  member   = google_service_account.deployer.member
}

resource "google_service_account_iam_member" "deployer_acts_as_runtime" {
  service_account_id = google_service_account.runtime.name
  role               = "roles/iam.serviceAccountUser"
  member             = google_service_account.deployer.member
}
