# CATEGORY: GCP_IMPERSONATION_CHAIN
# FORMAT: HCL
# EXPECTED: SAT
# DESCRIPTION: 2-hop privilege escalation: User -> SA Jump (TokenCreator) -> SA Target (roles/owner)

resource "google_project" "proj_hops" {
  project_id = "project-hops-005"
  org_id     = "111122223333"
}

resource "google_service_account" "sa_jump" {
  account_id   = "sa-jump"
  display_name = "Jump Service Account"
  email        = "sa-jump@project-hops-005.iam.gserviceaccount.com"
  project      = google_project.proj_hops.project_id
}

resource "google_service_account" "sa_target" {
  account_id   = "sa-target"
  display_name = "Target Admin Service Account"
  email        = "sa-target@project-hops-005.iam.gserviceaccount.com"
  project      = google_project.proj_hops.project_id
}

# Hop 1: External user can create tokens for sa-jump
resource "google_service_account_iam_binding" "user_to_jump" {
  service_account_id = google_service_account.sa_jump.name
  role               = "roles/iam.serviceAccountTokenCreator"
  members = [
    "user:attacker@example.com",
  ]
}

# Hop 2: sa-jump can create tokens for sa-target
resource "google_service_account_iam_binding" "jump_to_target" {
  service_account_id = google_service_account.sa_target.name
  role               = "roles/iam.serviceAccountTokenCreator"
  members = [
    "serviceAccount:sa-jump@project-hops-005.iam.gserviceaccount.com",
  ]
}

# Target SA possesses Owner privileges on the project
resource "google_project_iam_binding" "target_owner" {
  project = google_project.proj_hops.project_id
  role    = "roles/owner"
  members = [
    "serviceAccount:sa-target@project-hops-005.iam.gserviceaccount.com",
  ]
}
