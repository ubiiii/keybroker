resource "google_cloud_run_v2_service" "keybroker" {
  name                = var.name
  location            = var.region
  ingress             = "INGRESS_TRAFFIC_ALL" # GitHub-hosted runners call from the internet
  deletion_protection = var.deletion_protection

  template {
    service_account                  = google_service_account.runtime.email
    timeout                          = "15s"
    max_instance_request_concurrency = 80
    execution_environment            = "EXECUTION_ENVIRONMENT_GEN2"

    scaling {
      min_instance_count = 0
      max_instance_count = var.max_instances
    }

    containers {
      image = var.image
      args = [
        "-config", "/etc/keybroker/config.yaml",
        "-signing-key", "/secrets/signing-key/key.pem",
      ]

      ports {
        container_port = 8080
      }

      resources {
        limits = {
          cpu    = "1"
          memory = "256Mi"
        }
        cpu_idle = true
      }

      volume_mounts {
        name       = "signing-key"
        mount_path = "/secrets/signing-key"
      }
      volume_mounts {
        name       = "config"
        mount_path = "/etc/keybroker"
      }

      startup_probe {
        http_get {
          path = "/healthz"
        }
        period_seconds    = 2
        failure_threshold = 5
      }
      liveness_probe {
        http_get {
          path = "/healthz"
        }
        period_seconds = 30
      }
    }

    volumes {
      name = "signing-key"
      secret {
        secret       = google_secret_manager_secret.signing_key.secret_id
        default_mode = 256 # 0400
        items {
          version = "latest"
          path    = "key.pem"
        }
      }
    }
    volumes {
      name = "config"
      secret {
        secret       = google_secret_manager_secret.config.secret_id
        default_mode = 292 # 0444
        items {
          version = google_secret_manager_secret_version.config.version
          path    = "config.yaml"
        }
      }
    }
  }

  depends_on = [
    google_secret_manager_secret_iam_member.runtime_reads_signing_key,
    google_secret_manager_secret_iam_member.runtime_reads_config,
  ]
}

resource "google_cloud_run_v2_service_iam_member" "public_invoker" {
  count    = var.allow_unauthenticated ? 1 : 0
  name     = google_cloud_run_v2_service.keybroker.name
  location = google_cloud_run_v2_service.keybroker.location
  role     = "roles/run.invoker"
  member   = "allUsers"
}
