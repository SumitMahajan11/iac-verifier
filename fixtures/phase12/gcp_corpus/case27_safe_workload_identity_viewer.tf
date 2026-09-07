# CATEGORY: GCP_WORKLOAD_IDENTITY_SAFE
# FORMAT: HCL
# EXPECTED: UNSAT
# DESCRIPTION: GKE Workload Identity principal bound to service account with least-privilege roles/viewer only (safe true negative)

resource "google_project" "proj_wif_safe" {
  project_id = "project-wif-safe-027"
  org_id     = "111122223333"
}

resource "google_service_account" "sa_reader" {
  account_id = "sa-monitoring-reader"
  email      = "sa-monitoring-reader@project-wif-safe-027.iam.gserviceaccount.com"
  project    = google_project.proj_wif_safe.project_id
}

resource "google_service_account_iam_binding" "wif_binding_safe" {
  service_account_id = google_service_account.sa_reader.name
  role               = "roles/iam.workloadIdentityUser"
  members = [
    "serviceAccount:project-wif-safe-027.svc.id.goog[monitoring/prometheus-agent]",
  ]
}

resource "google_project_iam_binding" "reader_viewer" {
  project = google_project.proj_wif_safe.project_id
  role    = "roles/viewer"
  members = [
    "serviceAccount:sa-monitoring-reader@project-wif-safe-027.iam.gserviceaccount.com",
  ]
}
