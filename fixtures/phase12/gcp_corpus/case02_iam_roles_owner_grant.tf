# CATEGORY: GCP_IAM_HIGH_PRIV
# FORMAT: HCL
# EXPECTED: SAT
# DESCRIPTION: Project IAM binding granting roles/owner to a service account

resource "google_project" "proj_beta" {
  project_id = "project-beta-002"
  org_id     = "111122223333"
}

resource "google_service_account" "ci_deployer" {
  account_id   = "ci-deployer"
  display_name = "CI Deployer Service Account"
  project      = google_project.proj_beta.project_id
}

resource "google_project_iam_binding" "owner_binding" {
  project = google_project.proj_beta.project_id
  role    = "roles/owner"
  members = [
    "serviceAccount:ci-deployer@project-beta-002.iam.gserviceaccount.com",
  ]
}
