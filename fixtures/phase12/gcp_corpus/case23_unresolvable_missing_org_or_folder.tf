# CATEGORY: GCP_UNRESOLVABLE_HIERARCHY
# FORMAT: HCL
# EXPECTED: UNRESOLVABLE
# DESCRIPTION: Project declares neither org_id nor folder_id; evaluation against organization control binding must fail-closed to UNRESOLVABLE

resource "google_organization" "enterprise_org" {
  org_id = "111122223333"
}

# Orphan project: lacks both org_id and folder_id, so its container parent is statically indeterminate
resource "google_project" "orphan_proj" {
  project_id = "project-orphan-023"
}

resource "google_service_account" "orphan_sa" {
  account_id = "orphan-sa"
  email      = "orphan-sa@project-orphan-023.iam.gserviceaccount.com"
  project    = google_project.orphan_proj.project_id
}

# Organization-level grant of ServiceAccountTokenCreator targeting service accounts in the hierarchy
resource "google_organization_iam_binding" "org_token_creator" {
  org_id = "111122223333"
  role   = "roles/iam.serviceAccountTokenCreator"
  members = [
    "user:contractor@example.com",
  ]
}

# Orphan SA holds Owner permissions
resource "google_project_iam_binding" "orphan_owner" {
  project = google_project.orphan_proj.project_id
  role    = "roles/owner"
  members = [
    "serviceAccount:orphan-sa@project-orphan-023.iam.gserviceaccount.com",
  ]
}
