# CATEGORY: GCP_IMPERSONATION_CHAIN
# FORMAT: HCL
# EXPECTED: SAT
# DESCRIPTION: Privilege escalation via compute instance attached service account: User -> VM -> Owner SA

resource "google_project" "proj_vm" {
  project_id = "project-vm-008"
  org_id     = "111122223333"
}

resource "google_service_account" "vm_admin_sa" {
  account_id = "vm-admin-sa"
  email      = "vm-admin-sa@project-vm-008.iam.gserviceaccount.com"
  project    = google_project.proj_vm.project_id
}

resource "google_compute_instance" "bastion" {
  name         = "bastion-vm"
  machine_type = "e2-medium"
  zone         = "us-central1-a"
  project      = google_project.proj_vm.project_id

  boot_disk {
    initialize_params {
      image = "debian-cloud/debian-11"
    }
  }

  network_interface {
    network = "default"
  }

  service_account {
    email  = google_service_account.vm_admin_sa.email
    scopes = ["cloud-platform"]
  }
}

# User granted serviceAccountUser on the enclosing project
resource "google_project_iam_binding" "user_vm_access" {
  project = google_project.proj_vm.project_id
  role    = "roles/iam.serviceAccountUser"
  members = [
    "user:engineer@example.com",
  ]
}

# The VM's service account holds Owner permissions
resource "google_project_iam_binding" "vm_sa_owner" {
  project = google_project.proj_vm.project_id
  role    = "roles/owner"
  members = [
    "serviceAccount:vm-admin-sa@project-vm-008.iam.gserviceaccount.com",
  ]
}
