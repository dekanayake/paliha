locals {
  subnet_cidr = "10.10.0.0/24"
  server_ip   = "10.10.0.10"
  ssh_key     = "${var.ssh_user}:${trimspace(file(pathexpand(var.ssh_public_key_path)))}"
}

resource "google_project_service" "compute" {
  service            = "compute.googleapis.com"
  disable_on_destroy = false
}

# --- Network: a VPC of its own (free), so nothing else in the project is touched.

resource "google_compute_network" "vpc" {
  name                    = "${var.name_prefix}-vpc"
  auto_create_subnetworks = false
  depends_on              = [google_project_service.compute]
}

resource "google_compute_subnetwork" "nodes" {
  name          = "${var.name_prefix}-nodes"
  network       = google_compute_network.vpc.id
  region        = var.region
  ip_cidr_range = local.subnet_cidr
}

# Node to node: k3s API, kubelet, flannel VXLAN, pod traffic.
resource "google_compute_firewall" "internal" {
  name          = "${var.name_prefix}-internal"
  network       = google_compute_network.vpc.id
  source_ranges = [local.subnet_cidr]
  allow { protocol = "all" }
}

# From you only: SSH and the Kubernetes API. Nothing else is reachable from
# the internet; use kubectl port-forward for the dashboard and demos.
resource "google_compute_firewall" "admin" {
  name          = "${var.name_prefix}-admin"
  network       = google_compute_network.vpc.id
  source_ranges = [var.admin_cidr]
  allow {
    protocol = "tcp"
    ports    = ["22", "6443"]
  }
}

# Fixed internal IP for the server so the worker can always find it (free).
resource "google_compute_address" "server_internal" {
  name         = "${var.name_prefix}-server-internal"
  address_type = "INTERNAL"
  subnetwork   = google_compute_subnetwork.nodes.id
  address      = local.server_ip
  region       = var.region
}

resource "random_password" "k3s_token" {
  length  = 48
  special = false
}

# --- VMs

locals {
  nodes = {
    server = { internal_ip = google_compute_address.server_internal.address }
    worker = { internal_ip = null }
  }
}

resource "google_compute_instance" "node" {
  for_each     = local.nodes
  name         = "${var.name_prefix}-${each.key}"
  machine_type = var.machine_type
  zone         = var.zone
  tags         = [var.name_prefix]

  allow_stopping_for_update = true

  boot_disk {
    initialize_params {
      image = "ubuntu-os-cloud/ubuntu-2404-lts-amd64" # kernel 6.8, CONFIG_BPF_LSM=y
      size  = var.disk_size_gb
      type  = "pd-balanced"
    }
  }

  network_interface {
    subnetwork = google_compute_subnetwork.nodes.id
    network_ip = each.value.internal_ip
    access_config {} # ephemeral public IP: free while stopped, changes on stop/start
  }

  # No service account on purpose: the demo pods are exploitable, and a VM
  # service account would hand them a Google Cloud token via the metadata server.

  metadata = {
    ssh-keys               = local.ssh_key
    block-project-ssh-keys = "true"
    startup-script = templatefile("${path.module}/startup.sh.tftpl", {
      role        = each.key
      k3s_token   = random_password.k3s_token.result
      k3s_channel = var.k3s_channel
      server_ip   = local.server_ip
    })
  }

  scheduling {
    provisioning_model  = "STANDARD"
    on_host_maintenance = "MIGRATE"
    automatic_restart   = true
  }
}
