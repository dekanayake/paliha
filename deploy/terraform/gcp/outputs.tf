output "server_ip" {
  value = google_compute_instance.node["server"].network_interface[0].access_config[0].nat_ip
}

output "worker_ip" {
  value = google_compute_instance.node["worker"].network_interface[0].access_config[0].nat_ip
}

output "ssh_user" {
  value = var.ssh_user
}

output "ssh_server" {
  value = "ssh ${var.ssh_user}@${google_compute_instance.node["server"].network_interface[0].access_config[0].nat_ip}"
}

output "next_steps" {
  value = <<-EOT
    Boot takes ~5 min (one reboot to turn on the BPF LSM, then k3s).
      ./kubeconfig.sh          # waits for both nodes, writes ~/.kube/shield-gcp.yaml
      make gcp-deploy          # from the repo root
  EOT
}
