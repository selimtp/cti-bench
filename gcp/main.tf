variable "project_id" {
  type = string
}

variable "region" {
  default = "europe-west4"
}

provider "google" {
  project = var.project_id
  region  = var.region
  zone    = "${var.region}-a"
}

resource "google_compute_network" "vpc" {
  name                    = "ctibench-vpc"
  auto_create_subnetworks = false
}

resource "google_compute_subnetwork" "subnet" {
  name          = "ctibench-subnet"
  ip_cidr_range = "10.10.0.0/24"
  network       = google_compute_network.vpc.id
}

# SSH yalnizca Google IAP tuneli uzerinden gelir (35.235.240.0/20); VM'in genel IP'si yoktur.
resource "google_compute_firewall" "ssh_iap" {
  name          = "ctibench-ssh-from-iap"
  network       = google_compute_network.vpc.name
  direction     = "INGRESS"
  source_ranges = ["35.235.240.0/20"]

  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
}

# Genel IP olmadigi icin internet cikisi (docker kurulumu, imaj indirme) Cloud NAT ile saglanir.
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

resource "google_compute_instance" "lab" {
  name         = "ctibench-lab"
  machine_type = "e2-standard-2"

  boot_disk {
    initialize_params {
      image = "ubuntu-os-cloud/ubuntu-2204-lts"
      size  = 30
    }
  }

  network_interface {
    subnetwork = google_compute_subnetwork.subnet.id
  }

  metadata_startup_script = "for i in 1 2 3 4 5 6; do curl -fsSL https://get.docker.com | sh && break; sleep 20; done"

  depends_on = [google_compute_router_nat.nat]
}

output "ssh_command" {
  value = "gcloud compute ssh ctibench-lab --zone ${var.region}-a --tunnel-through-iap"
}
