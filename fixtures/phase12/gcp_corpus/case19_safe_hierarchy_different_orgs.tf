# CATEGORY: GCP_SCOPE_SAFE
# FORMAT: HCL
# EXPECTED: UNSAT
# DESCRIPTION: Project under Organization B isolated from high-privilege bindings in Organization A (safe true negative for scope hierarchy)

resource "google_organization" "org_a" {
  org_id = "111122223333"
}

resource "google_organization" "org_b" {
  org_id = "999988887777"
}

# High-privilege Owner role granted strictly at Org A
resource "google_organization_iam_binding" "org_a_owner" {
  org_id = "111122223333"
  role   = "roles/owner"
  members = [
    "user:contractor-a@example.com",
  ]
}

# Project and SA belong exclusively to Organization B
resource "google_project" "proj_b" {
  project_id = "project-b-019"
  org_id     = google_organization.org_b.org_id
}

resource "google_service_account" "sa_b" {
  account_id = "sa-isolated-b"
  email      = "sa-isolated-b@project-b-019.iam.gserviceaccount.com"
  project    = google_project.proj_b.project_id
}

resource "google_project_iam_binding" "proj_b_viewer" {
  project = google_project.proj_b.project_id
  role    = "roles/viewer"
  members = [
    "serviceAccount:sa-isolated-b@project-b-019.iam.gserviceaccount.com",
  ]
}
