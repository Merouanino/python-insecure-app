# infra/main.tf : CONFIGURATION VOLONTAIREMENT VULNÉRABLE (TP DevSecOps, partie 10)
# Hébergement de python-insecure-app sur Google Cloud.
# Analyse statique uniquement (Checkov) : aucun terraform apply n'est nécessaire.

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
# 1. BUCKET DE STOCKAGE POUR LES EXPORTS DE L'APPLICATION
# ERREUR 1 : accès uniforme au niveau du bucket désactivé (ACL objet par objet)
# ERREUR 2 : versioning désactivé (aucune protection contre la suppression ou le ransomware)
# ERREUR 3 : bucket lisible par tout Internet (allUsers)
# -----------------------------------------------------------------------------
resource "google_storage_bucket" "app_uploads" {
  name          = "esiea-python-insecure-app-uploads"
  location      = "EU"
  force_destroy = true

  uniform_bucket_level_access = false
}

resource "google_storage_bucket_iam_member" "public_access" {
  bucket = google_storage_bucket.app_uploads.name
  role   = "roles/storage.objectViewer"
  member = "allUsers"
}

# -----------------------------------------------------------------------------
# 2. RÈGLE DE PARE-FEU RÉSEAU (VPC)
# ERREUR 4 : SSH (22) ouvert à tout Internet, sur le réseau "default"
# -----------------------------------------------------------------------------
resource "google_compute_firewall" "allow_ssh_world" {
  name    = "python-app-allow-ssh"
  network = "default"

  allow {
    protocol = "tcp"
    ports    = ["22"]
  }

  source_ranges = ["0.0.0.0/0"]
}

# -----------------------------------------------------------------------------
# 3. BASE DE DONNÉES POSTGRESQL (CLOUD SQL)
# ERREUR 5 : IP publique ouverte à tout Internet, TLS non obligatoire, aucune sauvegarde
# (provider 6.x : ssl_mode remplace l'ancien attribut require_ssl, supprimé)
# -----------------------------------------------------------------------------
resource "google_sql_database_instance" "app_db" {
  name                = "python-app-postgres-prod"
  database_version    = "POSTGRES_15"
  region              = "europe-west1"
  deletion_protection = false

  settings {
    tier = "db-f1-micro"

    ip_configuration {
      ipv4_enabled = true
      ssl_mode     = "ALLOW_UNENCRYPTED_AND_ENCRYPTED"

      authorized_networks {
        name  = "all-internet"
        value = "0.0.0.0/0"
      }
    }

    backup_configuration {
      enabled = false
    }
  }
}

# -----------------------------------------------------------------------------
# 4. SERVICE CLOUD RUN (absent de l'énoncé : c'est là que tourne l'image de la partie 9)
# ERREUR 6 : image référencée par un tag mouvant (:latest), sans digest
# ERREUR 7 : service exposé à tout Internet et invocable sans authentification (allUsers)
# ERREUR 8 : aucun compte de service dédié (compte Compute par défaut, souvent trop privilégié)
# -----------------------------------------------------------------------------
resource "google_cloud_run_v2_service" "app" {
  name                = "python-insecure-app"
  location            = "europe-west1"
  ingress             = "INGRESS_TRAFFIC_ALL"
  deletion_protection = false

  template {
    containers {
      image = "europe-west1-docker.pkg.dev/esiea-python-insecure-app/apps/python-insecure-app:latest"
      ports {
        container_port = 1337
      }
    }
  }
}

resource "google_cloud_run_v2_service_iam_member" "public_invoker" {
  name     = google_cloud_run_v2_service.app.name
  location = google_cloud_run_v2_service.app.location
  role     = "roles/run.invoker"
  member   = "allUsers"
}
