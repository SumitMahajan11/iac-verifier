# CATEGORY: GCP_SCOPE_HIERARCHY
# FORMAT: HCL
# EXPECTED: SAT
# DESCRIPTION: Folder-level roles/iam.serviceAccountTokenCreator binding inherited to child project service accounts

resource "google_organization" "corp_org" {
  org_id = "111122223333"
}

resource "google_folder" "engineering_folder" {
  folder_id = "engineering-folder-101"
  name      = "folders/engineering-folder-101"
  parent    = "organizations/111122223333"
}

resource "google_project" "eng_proj" {
  project_id = "project-eng-010"
  folder_id  = google_folder.engineering_folder.name
}

resource "google_service_account" "eng_sa" {
  account_id = "eng-sa"
  email      = "eng-sa@project-eng-010.iam.gserviceaccount.com"
  project    = google_project.eng_proj.project_id
}

# Folder-level grant of TokenCreator role
resource "google_folder_iam_binding" "folder_token_creator" {
  folder = google_folder.engineering_folder.name
  role   = "roles/iam.serviceAccountTokenCreator"
  members = [
    "user:folder-operator@example.com",
  ]
}

# Enclosed project SA has Owner privileges
resource "google_project_iam_binding" "eng_sa_owner" {
  project = google_project.eng_proj.project_id
  role    = "roles/owner"
  members = [
    "serviceAccount:eng-sa@project-eng-010.iam.gserviceaccount.com",
  ]
}
