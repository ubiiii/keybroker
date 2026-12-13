output "service_url" {
  description = "Public URL of the Cloud Run service. Set broker.issuer in the config to this value."
  value       = google_cloud_run_v2_service.keybroker.uri
}

output "jwks_url" {
  description = "JWKS endpoint for downstream verifiers."
  value       = "${google_cloud_run_v2_service.keybroker.uri}/.well-known/jwks.json"
}

output "runtime_service_account" {
  value = google_service_account.runtime.email
}

output "deployer_service_account" {
  value = google_service_account.deployer.email
}

output "workload_identity_provider" {
  description = "Value for google-github-actions/auth 'workload_identity_provider'."
  value       = google_iam_workload_identity_pool_provider.github.name
}

output "signing_key_secret" {
  description = "Add the signing key as a version of this secret (out of band, never through Terraform)."
  value       = google_secret_manager_secret.signing_key.secret_id
}
