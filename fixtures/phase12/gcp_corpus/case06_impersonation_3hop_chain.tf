# CATEGORY: GCP_IMPERSONATION_CHAIN
# FORMAT: HCL
# EXPECTED: SAT
# DESCRIPTION: 3-hop privilege escalation: User -> SA1 -> SA2 -> SA3 (Admin Target with roles/owner)

resource "google_project" "proj_hops3" {
  project_id = "project-hops3-006"
  org_id     = "111122223333"
}

resource "google_service_account" "sa_hop1" {
  account_id = "sa-hop1"
  email      = "sa-hop1@project-hops3-006.iam.gserviceaccount.com"
  project    = google_project.proj_hops3.project_id
}

resource "google_service_account" "sa_hop2" {
  account_id = "sa-hop2"
  email      = "sa-hop2@project-hops3-006.iam.gserviceaccount.com"
  project    = google_project.proj_hops3.project_id
}

resource "google_service_account" "sa_admin" {
  account_id = "sa-admin"
  email      = "sa-admin@project-hops3-006.iam.gserviceaccount.com"
  project    = google_project.proj_hops3.project_id
}

# Hop 1: External user impersonates SA1
resource "google_service_account_iam_binding" "user_to_sa1" {
  service_account_id = google_service_account.sa_hop1.name
  role               = "roles/iam.serviceAccountTokenCreator"
  members = [
    "user:contractor@example.com",
  ]
}

# Hop 2: SA1 impersonates SA2
resource "google_service_account_iam_binding" "sa1_to_sa2" {
  service_account_id = google_service_account.sa_hop2.name
  role               = "roles/iam.serviceAccountUser"
  members = [
    "serviceAccount:sa-hop1@project-hops3-006.iam.gserviceaccount.com",
  ]
}

# Hop 3: SA2 impersonates SA3 (sa-admin)
resource "google_service_account_iam_binding" "sa2_to_sa3" {
  service_account_id = google_service_account.sa_admin.name
  role               = "roles/iam.serviceAccountTokenCreator"
  members = [
    "serviceAccount:sa-hop2@project-hops3-006.iam.gserviceaccount.com",
  ]
}

# Admin SA holds Owner privilege
resource "google_project_iam_binding" "admin_owner" {
  project = google_project.proj_hops3.project_id
  role    = "roles/owner"
  members = [
    "serviceAccount:sa-admin@project-hops3-006.iam.gserviceaccount.com",
  ]
}
