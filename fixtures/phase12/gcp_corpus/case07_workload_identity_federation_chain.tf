# CATEGORY: GCP_WORKLOAD_IDENTITY
# FORMAT: HCL
# EXPECTED: SAT
# DESCRIPTION: GKE Workload Identity federation binding granting access to an Editor service account

resource "google_project" "proj_wif" {
  project_id = "project-wif-007"
  org_id     = "111122223333"
}

resource "google_service_account" "sa_workload" {
  account_id = "sa-workload-target"
  email      = "sa-workload-target@project-wif-007.iam.gserviceaccount.com"
  project    = google_project.proj_wif.project_id
}

resource "google_service_account_iam_binding" "wif_binding" {
  service_account_id = google_service_account.sa_workload.name
  role               = "roles/iam.workloadIdentityUser"
  members = [
    "serviceAccount:project-wif-007.svc.id.goog[production/k8s-operator]",
  ]
}

resource "google_project_iam_binding" "workload_editor" {
  project = google_project.proj_wif.project_id
  role    = "roles/editor"
  members = [
    "serviceAccount:sa-workload-target@project-wif-007.iam.gserviceaccount.com",
  ]
}
