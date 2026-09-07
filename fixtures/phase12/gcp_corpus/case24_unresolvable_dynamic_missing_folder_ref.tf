# CATEGORY: GCP_UNRESOLVABLE_HIERARCHY
# FORMAT: HCL
# EXPECTED: UNRESOLVABLE
# DESCRIPTION: Project references an unresolvable folder ID that does not exist in graph; hierarchy walk fails closed to UNRESOLVABLE

resource "google_organization" "enterprise_org" {
  org_id = "111122223333"
}

# Project references dangling folder that cannot be statically discovered in graph
resource "google_project" "dangling_folder_proj" {
  project_id = "project-dangling-024"
  folder_id  = "folders/nonexistent-folder-external-999"
}

resource "google_service_account" "dangling_sa" {
  account_id = "dangling-sa"
  email      = "dangling-sa@project-dangling-024.iam.gserviceaccount.com"
  project    = google_project.dangling_folder_proj.project_id
}

# Organization-level grant of ServiceAccountTokenCreator
resource "google_organization_iam_binding" "org_token_creator" {
  org_id = "111122223333"
  role   = "roles/iam.serviceAccountTokenCreator"
  members = [
    "user:contractor@example.com",
  ]
}

resource "google_project_iam_binding" "dangling_owner" {
  project = google_project.dangling_folder_proj.project_id
  role    = "roles/owner"
  members = [
    "serviceAccount:dangling-sa@project-dangling-024.iam.gserviceaccount.com",
  ]
}
