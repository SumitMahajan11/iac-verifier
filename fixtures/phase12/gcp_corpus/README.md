# Phase 12 GCP Ground-Truth Benchmark Corpus

## Corpus Overview & Provenance

This directory contains the **Phase 12 GCP Ground-Truth Benchmark Corpus**, comprising 27 hand-authored, self-contained Terraform (`.tf`) test cases across Google Cloud Platform (GCP) IAM privilege escalation, scope hierarchy inheritance, GKE Workload Identity federation, and Compute Engine firewall security.

> [!IMPORTANT]
> **Provenance & Empirical Boundary Statement:**
> 
> * **Hand-Authored Benchmark**: This corpus is **entirely hand-authored and synthetically constructed** to evaluate formal SMT verification and graph reasoning invariants for GCP.
> * **Not Derived from External / Real-World Repositories**: This corpus is **NOT** derived from an external production or open-source module (such as Bridgecrew's Terragoat, where the GCP directory lacks IAM and firewall resources, focusing primarily on storage/SQL flags).
> * **Claim Scoping Policy**: In accordance with the repository's strict evidence-gated claims policy, **do not claim "real-world validated" or "external benchmark verified" for GCP anywhere in project documentation**.
> * Claims of "1.0 Precision / 1.0 Recall against real-world corpora" remain strictly reserved for AWS and Azure, which are evaluated against empirical ground-truth corpora (Terragoat, Sadcloud, and Phase 11 Azure Governance Ground Truth).
> * GCP status is designated as **Tier 1 (Synthetically Verified / Experimental via Unit Tests & Hand-Authored Fixtures)**.

---

## Benchmark Categories & Ground-Truth Test Matrix

The corpus is structured into 7 distinct categories with 27 individual cases:

### 1. Wildcard & High-Privilege IAM Role Grants (True Positives: SAT)
* `case01_iam_wildcard_star_role.tf`: Project IAM binding granting full wildcard (`*`) role to external user (**SAT**).
* `case02_iam_roles_owner_grant.tf`: Project IAM binding granting `roles/owner` to a service account (**SAT**).
* `case03_iam_roles_editor_grant.tf`: Project IAM member granting `roles/editor` to a developer identity (**SAT**).
* `case04_iam_security_admin_grant.tf`: Project IAM binding granting `roles/iam.securityAdmin` to external admin (**SAT**).

### 2. Impersonation Chains via `roles/iam.serviceAccountTokenCreator` (2-Hop, 3-Hop, Compute Attached) (True Positives: SAT)
* `case05_impersonation_2hop_chain.tf`: 2-hop privilege escalation: User -> SA Jump (`roles/iam.serviceAccountTokenCreator`) -> SA Target (`roles/owner`) (**SAT**).
* `case06_impersonation_3hop_chain.tf`: 3-hop privilege escalation: User -> SA1 (`TokenCreator`) -> SA2 (`ServiceAccountUser`) -> SA3 Target (`roles/owner`) (**SAT**).
* `case08_compute_instance_service_account_chain.tf`: Privilege escalation via compute instance attached service account: User -> VM (`roles/iam.serviceAccountUser`) -> Owner SA (**SAT**).

### 3. Folder / Organization Scope Hierarchy Inheritance (True Positives: SAT)
* `case09_org_owner_inheritance.tf`: Organization-level `roles/owner` binding inherited down to child project and enclosed service accounts (**SAT**).
* `case10_folder_token_creator_inheritance.tf`: Folder-level `roles/iam.serviceAccountTokenCreator` binding inherited to project service accounts (**SAT**).
* `case11_multi_hop_folder_hierarchy_inheritance.tf`: Multi-hop container inheritance (Organization -> Top Folder -> Sub Folder -> Project SA) granting control role (**SAT**).
* `case12_org_iam_security_admin_inheritance.tf`: Organization-level `roles/iam.securityAdmin` binding propagating administrative control to all enclosed project resources (**SAT**).

### 4. GKE Workload Identity Federation Escalation (True Positives: SAT)
* `case07_workload_identity_federation_chain.tf`: GKE Workload Identity principal (`serviceAccount:*.svc.id.goog[...]`) impersonating privileged GSA via `roles/iam.workloadIdentityUser` to `roles/editor` (**SAT**).
* `case25_workload_identity_owner_escalation.tf`: GKE Workload Identity principal granted `roles/iam.workloadIdentityUser` to target service account with `roles/owner` (**SAT**).
* `case26_workload_identity_token_creator_chain.tf`: Multi-hop Workload Identity chain: GKE KSA -> intermediate SA via `roles/iam.workloadIdentityUser` -> target Owner SA via `roles/iam.serviceAccountTokenCreator` (**SAT**).

### 5. Firewall Over-Exposure (True Positives: SAT)
* `case13_firewall_ingress_open_ssh.tf`: Ingress firewall rule allowing public `203.0.113.0/24` access to sensitive TCP port 22 (SSH) (**SAT**).
* `case14_firewall_ingress_open_rdp.tf`: Ingress firewall rule allowing public `0.0.0.0/0` access to sensitive TCP port 3389 (RDP) (**SAT**).
* `case15_firewall_ingress_default_source_ranges.tf`: Ingress firewall rule with omitted `source_ranges` (defaulting to `0.0.0.0/0` per GCP specification) allowing database access (**SAT**).
* `case16_firewall_ingress_broad_port_range.tf`: Ingress firewall rule allowing `0.0.0.0/0` access across broad port range 1000-5000 covering multiple sensitive ports (**SAT**).

### 6. Safe / Isolated Negative Baselines (True Negatives: UNSAT)
* `case17_safe_iam_viewer_role.tf`: Project IAM binding granting least-privilege read-only `roles/viewer` (Safe IAM baseline) (**UNSAT**).
* `case18_safe_impersonation_isolated_accounts.tf`: Disconnected service accounts in project with no impersonation edges between them (Safe Impersonation baseline) (**UNSAT**).
* `case19_safe_hierarchy_different_orgs.tf`: Project under Organization B isolated from high-privilege bindings in Organization A (Safe Hierarchy baseline) (**UNSAT**).
* `case27_safe_workload_identity_viewer.tf`: GKE Workload Identity principal bound to service account with least-privilege `roles/viewer` only (Safe Workload Identity baseline) (**UNSAT**).
* `case20_safe_firewall_private_cidr.tf`: Ingress firewall allowing SSH (port 22) restricted strictly to private RFC 1918 CIDR `10.0.0.0/8` (Safe Firewall baseline) (**UNSAT**).
* `case21_safe_firewall_web_ports_only.tf`: Ingress firewall allowing `0.0.0.0/0` restricted strictly to non-sensitive web ports 80 and 443 (Safe Firewall baseline) (**UNSAT**).
* `case22_safe_firewall_explicit_deny.tf`: Ingress firewall with explicit `deny` action blocking all traffic from `0.0.0.0/0` (Safe Firewall baseline) (**UNSAT**).

### 7. Genuinely Unresolvable Hierarchy Gating (Fail-Closed: UNRESOLVABLE)
* `case23_unresolvable_missing_org_or_folder.tf`: Project declares neither `org_id` nor `folder_id`; evaluation against organization control binding fails closed to **UNRESOLVABLE**.
* `case24_unresolvable_dynamic_missing_folder_ref.tf`: Project references an unresolvable folder ID that does not exist in graph; hierarchy walk fails closed to **UNRESOLVABLE**.
