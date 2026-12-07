# CTI-Bench v2: generator VM -> target VM over the VPC.
# Target traffic is mirrored to Google Cloud IDS (Palo Alto Networks threat engine).
# Cloud IDS costs ~1.5 USD/hour, so it is created only with -var enable_ids=true.

terraform {
  required_providers {
    google = { source = "hashicorp/google", version = ">= 5.0" }
  }
}

variable "project_id" { type = string }
variable "region" { default = "europe-west4" }
variable "zone" { default = "europe-west4-a" }
variable "enable_ids" {
  type    = bool
  default = false
}

provider "google" {
  project = var.project_id
  region  = var.region
  zone    = var.zone
}

resource "google_project_service" "apis" {
  for_each           = toset(["compute.googleapis.com", "ids.googleapis.com", "servicenetworking.googleapis.com", "iap.googleapis.com", "logging.googleapis.com", "storage.googleapis.com"])
  service            = each.key
  disable_on_destroy = false
}

resource "google_compute_network" "vpc" {
  name                    = "ctibench-vpc"
  auto_create_subnetworks = false
  depends_on              = [google_project_service.apis]
}

resource "google_compute_subnetwork" "subnet" {
  name          = "ctibench-subnet"
  ip_cidr_range = "10.10.0.0/24"
  network       = google_compute_network.vpc.id
}

# SSH only through the IAP tunnel; the VMs have no public IP.
resource "google_compute_firewall" "ssh_iap" {
  name          = "ctibench-ssh-from-iap"
  network       = google_compute_network.vpc.name
  source_ranges = ["35.235.240.0/20"]
  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
}

# Generator -> target web traffic inside the subnet only.
resource "google_compute_firewall" "internal_web" {
  name          = "ctibench-internal-web"
  network       = google_compute_network.vpc.name
  source_ranges = ["10.10.0.0/24"]
  allow {
    protocol = "tcp"
    ports    = ["80"]
  }
}

resource "google_compute_router" "router" {
  name    = "ctibench-router"
  network = google_compute_network.vpc.id
  region  = var.region
}

resource "google_compute_router_nat" "nat" {
  name                               = "ctibench-nat"
  router                             = google_compute_router.router.name
  region                             = var.region
  nat_ip_allocate_option             = "AUTO_ONLY"
  source_subnetwork_ip_ranges_to_nat = "ALL_SUBNETWORKS_ALL_IP_RANGES"
}

resource "google_storage_bucket" "results" {
  name                        = "${var.project_id}-ctibench"
  location                    = var.region
  force_destroy               = true
  uniform_bucket_level_access = true
}

locals {
  docker_install = "for i in 1 2 3 4 5 6; do curl -fsSL https://get.docker.com | sh && break; sleep 20; done"
}

# Target: Juice Shop on port 80, packet capture, later the offline Suricata runs.
resource "google_compute_instance" "target" {
  name         = "ctibench-target"
  machine_type = "e2-standard-4"
  boot_disk {
    initialize_params {
      image = "ubuntu-os-cloud/ubuntu-2204-lts"
      size  = 120
    }
  }
  network_interface {
    subnetwork = google_compute_subnetwork.subnet.id
    network_ip = "10.10.0.10"
  }
  service_account {
    scopes = ["cloud-platform"]
  }
  metadata_startup_script = "${local.docker_install}; apt-get install -y tcpdump unzip python3-yaml bc"
  depends_on              = [google_compute_router_nat.nat]
}

# Generator: tagging proxy, payload generator and nuclei.
resource "google_compute_instance" "generator" {
  name         = "ctibench-generator"
  machine_type = "e2-standard-2"
  boot_disk {
    initialize_params {
      image = "ubuntu-os-cloud/ubuntu-2204-lts"
      size  = 20
    }
  }
  network_interface {
    subnetwork = google_compute_subnetwork.subnet.id
    network_ip = "10.10.0.20"
  }
  service_account {
    scopes = ["cloud-platform"]
  }
  metadata_startup_script = <<-EOT
    apt-get update && apt-get install -y unzip python3
    for i in 1 2 3 4 5; do curl -fsSL -o /tmp/nuclei.zip https://github.com/projectdiscovery/nuclei/releases/download/v3.10.0/nuclei_3.10.0_linux_amd64.zip && break; sleep 15; done
    unzip -o /tmp/nuclei.zip nuclei -d /usr/local/bin && chmod +x /usr/local/bin/nuclei
  EOT
  depends_on = [google_compute_router_nat.nat]
}

# ---------------- Cloud IDS (only with enable_ids=true) ----------------
resource "google_compute_global_address" "ids_range" {
  count         = var.enable_ids ? 1 : 0
  name          = "ctibench-ids-range"
  purpose       = "VPC_PEERING"
  address_type  = "INTERNAL"
  prefix_length = 16
  network       = google_compute_network.vpc.id
}

resource "google_service_networking_connection" "psa" {
  count                   = var.enable_ids ? 1 : 0
  network                 = google_compute_network.vpc.id
  service                 = "servicenetworking.googleapis.com"
  reserved_peering_ranges = [google_compute_global_address.ids_range[0].name]
}

resource "google_cloud_ids_endpoint" "ids" {
  count      = var.enable_ids ? 1 : 0
  name       = "ctibench-ids"
  location   = var.zone
  network    = google_compute_network.vpc.id
  severity   = "INFORMATIONAL"
  depends_on = [google_service_networking_connection.psa]
}

resource "google_compute_packet_mirroring" "to_ids" {
  count  = var.enable_ids ? 1 : 0
  name   = "ctibench-mirror-target"
  region = var.region
  network {
    url = google_compute_network.vpc.id
  }
  collector_ilb {
    url = google_cloud_ids_endpoint.ids[0].endpoint_forwarding_rule
  }
  mirrored_resources {
    instances {
      url = google_compute_instance.target.id
    }
  }
  filter {
    direction = "BOTH"
  }
}

output "bucket" {
  value = "gs://${google_storage_bucket.results.name}"
}
output "ssh_target" {
  value = "gcloud compute ssh ctibench-target --zone ${var.zone} --tunnel-through-iap"
}
output "ssh_generator" {
  value = "gcloud compute ssh ctibench-generator --zone ${var.zone} --tunnel-through-iap"
}
