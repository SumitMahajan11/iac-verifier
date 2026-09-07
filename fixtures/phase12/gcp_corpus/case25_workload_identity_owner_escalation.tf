# CATEGORY: GCP_WORKLOAD_IDENTITY
# FORMAT: HCL
# EXPECTED: SAT
# DESCRIPTION: GKE Workload Identity principal granted roles/iam.workloadIdentityUser to target service account with roles/owner

resource "google_project" "proj_wif_owner" {
  project_id = "project-wif-owner-025"
  org_id     = "111122223333"
}

resource "google_service_account" "sa_admin" {
  account_id = "sa-cluster-admin"
  email      = "sa-cluster-admin@project-wif-owner-025.iam.gserviceaccount.com"
  project    = google_project.proj_wif_owner.project_id
}

resource "google_service_account_iam_binding" "wif_binding" {
  service_account_id = google_service_account.sa_admin.name
  role               = "roles/iam.workloadIdentityUser"
  members = [
    "serviceAccount:project-wif-owner-025.svc.id.goog[production/cluster-admin-sa]",
  ]
}

resource "google_project_iam_binding" "admin_owner" {
  project = google_project.proj_wif_owner.project_id
  role    = "roles/owner"
  members = [
    "serviceAccount:sa-cluster-admin@project-wif-owner-025.iam.gserviceaccount.com",
  ]
}
