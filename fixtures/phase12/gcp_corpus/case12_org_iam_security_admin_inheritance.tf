# CATEGORY: GCP_SCOPE_HIERARCHY
# FORMAT: HCL
# EXPECTED: SAT
# DESCRIPTION: Organization-level roles/iam.securityAdmin binding propagating administrative control to all enclosed project resources

resource "google_organization" "corp_org" {
  org_id = "111122223333"
}

resource "google_project" "workload_proj" {
  project_id = "project-workload-012"
  org_id     = google_organization.corp_org.org_id
}

resource "google_service_account" "workload_sa" {
  account_id = "workload-sa"
  email      = "workload-sa@project-workload-012.iam.gserviceaccount.com"
  project    = google_project.workload_proj.project_id
}

# Organization-level grant of roles/iam.securityAdmin
resource "google_organization_iam_binding" "org_security_admin" {
  org_id = "111122223333"
  role   = "roles/iam.securityAdmin"
  members = [
    "user:external-security-lead@example.com",
  ]
}
