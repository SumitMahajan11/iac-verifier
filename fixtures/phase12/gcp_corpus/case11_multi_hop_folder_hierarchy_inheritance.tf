# CATEGORY: GCP_SCOPE_HIERARCHY
# FORMAT: HCL
# EXPECTED: SAT
# DESCRIPTION: Multi-hop container inheritance (Org -> Top Folder -> Sub Folder -> Project SA) granting control role

resource "google_organization" "root_org" {
  org_id = "111122223333"
}

resource "google_folder" "top_level_folder" {
  folder_id = "top-level-folder-001"
  name      = "folders/top-level-folder-001"
  parent    = "organizations/111122223333"
}

resource "google_folder" "sub_folder" {
  folder_id = "sub-folder-002"
  name      = "folders/sub-folder-002"
  parent    = google_folder.top_level_folder.name
}

resource "google_project" "deep_proj" {
  project_id = "project-deep-011"
  folder_id  = google_folder.sub_folder.name
}

resource "google_service_account" "deep_sa" {
  account_id = "deep-sa"
  email      = "deep-sa@project-deep-011.iam.gserviceaccount.com"
  project    = google_project.deep_proj.project_id
}

# Root organization grant of ServiceAccountTokenCreator
resource "google_organization_iam_binding" "org_wide_token_creator" {
  org_id = "111122223333"
  role   = "roles/iam.serviceAccountTokenCreator"
  members = [
    "user:enterprise-auditor@example.com",
  ]
}

# Deeply nested SA holds Editor permissions
resource "google_project_iam_binding" "deep_sa_editor" {
  project = google_project.deep_proj.project_id
  role    = "roles/editor"
  members = [
    "serviceAccount:deep-sa@project-deep-011.iam.gserviceaccount.com",
  ]
}
