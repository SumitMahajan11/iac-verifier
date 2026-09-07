# CATEGORY: GCP_SCOPE_HIERARCHY
# FORMAT: HCL
# EXPECTED: SAT
# DESCRIPTION: Organization-level roles/owner binding inherited down to child project and its service accounts

resource "google_organization" "corp_org" {
  org_id = "111122223333"
}

resource "google_project" "child_proj" {
  project_id = "project-org-009"
  org_id     = google_organization.corp_org.org_id
}

resource "google_service_account" "app_sa" {
  account_id = "app-sa"
  email      = "app-sa@project-org-009.iam.gserviceaccount.com"
  project    = google_project.child_proj.project_id
}

# Organization-level grant of roles/owner to external consultant
resource "google_organization_iam_binding" "org_owner" {
  org_id = "111122223333"
  role   = "roles/owner"
  members = [
    "user:external-consultant@example.com",
  ]
}
