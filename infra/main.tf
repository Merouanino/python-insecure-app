# infra/main.tf : CONFIGURATION DURCIE (TP DevSecOps, partie 10)
# Hébergement de python-insecure-app sur Google Cloud, sécurisé par défaut.
# Chaque checkov:skip porte : l'ID exact, une justification vérifiable, un relecteur et une date.

terraform {
  required_version = ">= 1.5.0"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 6.50"
    }
  }
}

provider "google" {
  project = "esiea-python-insecure-app"
  region  = "europe-west1"
}

# -----------------------------------------------------------------------------
# 0. IMAGE DE L'APPLICATION : référencée par digest uniquement
# La validation refuse tout tag (:latest, :1.2) dès le terraform plan.
# -----------------------------------------------------------------------------
variable "app_image" {
  description = "Image de python-insecure-app (Dockerfile.hardened), référencée par digest @sha256:"
  type        = string

  validation {
    condition     = can(regex("@sha256:[a-f0-9]{64}$", var.app_image))
    error_message = "L'image doit être référencée par digest (@sha256:...), jamais par un tag."
  }
}

# -----------------------------------------------------------------------------
# 1. RÉSEAU DÉDIÉ (au lieu du VPC "default" et de ses règles préexistantes)
# -----------------------------------------------------------------------------
resource "google_compute_network" "app" {
  name                    = "python-app-vpc"
  auto_create_subnetworks = false
}

resource "google_compute_subnetwork" "app" {
  name                     = "python-app-subnet"
  ip_cidr_range            = "10.10.0.0/24"
  region                   = "europe-west1"
  network                  = google_compute_network.app.id
  private_ip_google_access = true

  log_config {
    aggregation_interval = "INTERVAL_10_MIN"
    flow_sampling        = 0.5
    metadata             = "INCLUDE_ALL_METADATA"
  }
}

# Accès privé aux services Google : nécessaire pour une base Cloud SQL sans IP publique
resource "google_compute_global_address" "sql_private_range" {
  name          = "python-app-sql-range"
  purpose       = "VPC_PEERING"
  address_type  = "INTERNAL"
  prefix_length = 16
  network       = google_compute_network.app.id
}

resource "google_service_networking_connection" "sql" {
  network                 = google_compute_network.app.id
  service                 = "servicenetworking.googleapis.com"
  reserved_peering_ranges = [google_compute_global_address.sql_private_range.name]
}

# -----------------------------------------------------------------------------
# 2. PARE-FEU : SSH uniquement depuis Google IAP, et seulement vers les VM étiquetées
# -----------------------------------------------------------------------------
resource "google_compute_firewall" "allow_ssh_iap" {
  name      = "python-app-allow-ssh-iap"
  network   = google_compute_network.app.name
  direction = "INGRESS"

  allow {
    protocol = "tcp"
    ports    = ["22"]
  }

  # Plage officielle de Google Identity-Aware Proxy (TCP forwarding)
  source_ranges = ["35.235.240.0/20"]
  target_tags   = ["iap-ssh"]

  log_config {
    metadata = "INCLUDE_ALL_METADATA"
  }
}

# -----------------------------------------------------------------------------
# 3. COMPTE DE SERVICE DÉDIÉ (moindre privilège)
# -----------------------------------------------------------------------------
resource "google_service_account" "app" {
  account_id   = "python-app-sa"
  display_name = "python-insecure-app (Cloud Run)"
}

# -----------------------------------------------------------------------------
# 4. STOCKAGE : bucket applicatif privé, versionné, journalisé
# -----------------------------------------------------------------------------
# Même exception que CKV_GCP_62 ci-dessous, déclarée pour Semgrep qui ne lit pas les checkov:skip
# nosemgrep: terraform.gcp.security.gcp-cloud-storage-logging.gcp-cloud-storage-logging
resource "google_storage_bucket" "access_logs" {
  # checkov:skip=CKV_GCP_62:Bucket de destination des journaux d'accès : journaliser ses propres accès créerait une boucle. Ses accès sont tracés par Cloud Audit Logs (Data Access). Revu par Merouane, 2026-12-11
  name                        = "esiea-python-insecure-app-access-logs"
  location                    = "EU"
  force_destroy               = false
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"

  versioning {
    enabled = true
  }
}

# Avec l'accès uniforme, le service de journalisation GCS doit recevoir un rôle IAM explicite
resource "google_storage_bucket_iam_member" "access_logs_writer" {
  bucket = google_storage_bucket.access_logs.name
  role   = "roles/storage.objectCreator"
  member = "group:cloud-storage-analytics@google.com"
}

resource "google_storage_bucket" "app_uploads" {
  name                        = "esiea-python-insecure-app-uploads"
  location                    = "EU"
  force_destroy               = false
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"

  versioning {
    enabled = true
  }

  logging {
    log_bucket = google_storage_bucket.access_logs.name
  }
}

# Lecture seule, pour le seul compte de service de l'application
resource "google_storage_bucket_iam_member" "app_sa_access" {
  bucket = google_storage_bucket.app_uploads.name
  role   = "roles/storage.objectViewer"
  member = "serviceAccount:${google_service_account.app.email}"
}

# -----------------------------------------------------------------------------
# 5. BASE DE DONNÉES CLOUD SQL : privée, TLS obligatoire, sauvegardes, journalisation
# -----------------------------------------------------------------------------
resource "google_sql_database_instance" "app_db" {
  name                = "python-app-postgres-prod"
  database_version    = "POSTGRES_18"
  region              = "europe-west1"
  deletion_protection = true

  depends_on = [google_service_networking_connection.sql]

  settings {
    tier = "db-custom-1-3840"

    ip_configuration {
      ipv4_enabled    = false
      private_network = google_compute_network.app.id
      # TLS mutuel : seuls les clients munis d'un certificat valide se connectent.
      # L'application doit passer par le Cloud SQL Python Connector ou l'Auth Proxy,
      # qui fournissent ces certificats automatiquement.
      ssl_mode = "TRUSTED_CLIENT_CERTIFICATE_REQUIRED"
    }

    backup_configuration {
      enabled                        = true
      point_in_time_recovery_enabled = true
    }

    database_flags {
      name  = "log_checkpoints"
      value = "on"
    }
    database_flags {
      name  = "log_connections"
      value = "on"
    }
    database_flags {
      name  = "log_disconnections"
      value = "on"
    }
    database_flags {
      name  = "log_lock_waits"
      value = "on"
    }
    database_flags {
      name  = "log_hostname"
      value = "on"
    }
    database_flags {
      name  = "log_duration"
      value = "on"
    }
    database_flags {
      name  = "log_statement"
      value = "ddl"
    }
    database_flags {
      name  = "log_min_messages"
      value = "error"
    }
    database_flags {
      name  = "log_min_error_statement"
      value = "error"
    }
    database_flags {
      name  = "log_error_verbosity"
      value = "default"
    }
    database_flags {
      name  = "cloudsql.enable_pgaudit"
      value = "on"
    }
    database_flags {
      name  = "pgaudit.log"
      value = "ddl,role"
    }
  }
}

# -----------------------------------------------------------------------------
# 6. CLOUD RUN : image figée, compte dédié, trafic interne, sondes de santé
# -----------------------------------------------------------------------------
resource "google_cloud_run_v2_service" "app" {
  name                = "python-insecure-app"
  location            = "europe-west1"
  ingress             = "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER"
  deletion_protection = true

  template {
    service_account = google_service_account.app.email

    containers {
      image = var.app_image

      ports {
        container_port = 1337
      }

      # Ces sondes remplacent l'instruction HEALTHCHECK, ignorée par Cloud Run
      startup_probe {
        http_get {
          path = "/docs"
        }
      }

      liveness_probe {
        http_get {
          path = "/docs"
        }
      }
    }

    # Sortie vers le VPC : la base n'est joignable que sur son IP privée
    vpc_access {
      network_interfaces {
        network    = google_compute_network.app.id
        subnetwork = google_compute_subnetwork.app.id
      }
      egress = "PRIVATE_RANGES_ONLY"
    }
  }
}

# Aucun accès allUsers : le service n'est joignable qu'à travers le load balancer interne.
