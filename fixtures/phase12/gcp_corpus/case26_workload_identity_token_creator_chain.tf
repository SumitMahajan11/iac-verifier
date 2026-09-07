# CATEGORY: GCP_WORKLOAD_IDENTITY
# FORMAT: HCL
# EXPECTED: SAT
# DESCRIPTION: Multi-hop Workload Identity chain: GKE KSA -> intermediate SA via WorkloadIdentityUser -> target Owner SA via TokenCreator

resource "google_project" "proj_wif_chain" {
  project_id = "project-wif-chain-026"
  org_id     = "111122223333"
}

resource "google_service_account" "sa_intermediate" {
  account_id = "sa-jump-wif"
  email      = "sa-jump-wif@project-wif-chain-026.iam.gserviceaccount.com"
  project    = google_project.proj_wif_chain.project_id
}

resource "google_service_account" "sa_final" {
  account_id = "sa-target-admin"
  email      = "sa-target-admin@project-wif-chain-026.iam.gserviceaccount.com"
  project    = google_project.proj_wif_chain.project_id
}

resource "google_service_account_iam_binding" "wif_to_jump" {
  service_account_id = google_service_account.sa_intermediate.name
  role               = "roles/iam.workloadIdentityUser"
  members = [
    "serviceAccount:project-wif-chain-026.svc.id.goog[ci/deployer]",
  ]
}

resource "google_service_account_iam_binding" "jump_to_final" {
  service_account_id = google_service_account.sa_final.name
  role               = "roles/iam.serviceAccountTokenCreator"
  members = [
    "serviceAccount:sa-jump-wif@project-wif-chain-026.iam.gserviceaccount.com",
  ]
}

resource "google_project_iam_binding" "final_owner" {
  project = google_project.proj_wif_chain.project_id
  role    = "roles/owner"
  members = [
    "serviceAccount:sa-target-admin@project-wif-chain-026.iam.gserviceaccount.com",
  ]
}
