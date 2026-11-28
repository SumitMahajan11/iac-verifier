# IaC Verifier (`iac-verifier`)

[![IaC Verification & Test Matrix](https://github.com/SumitMahajan11/iac-verifier/actions/workflows/verify.yml/badge.svg)](https://github.com/SumitMahajan11/iac-verifier/actions/workflows/verify.yml)
[![Webhook Live Cluster Integration Test](https://github.com/SumitMahajan11/iac-verifier/actions/workflows/webhook-live-test.yml/badge.svg)](https://github.com/SumitMahajan11/iac-verifier/actions/workflows/webhook-live-test.yml)
[![SBOM Artifacts](https://img.shields.io/badge/SBOM-CycloneDX%20v1.7-blue)](https://github.com/SumitMahajan11/iac-verifier/actions/workflows/verify.yml)


Static IaC verifier using Z3 for SMT-based reachability proofs on Terraform and ARM (Azure JSON) infrastructure graphs.

---

## Current Status: 276 Tests Passing

* **AWS**: Checked against third-party repositories (18 cases: 15 Sadcloud, 3 TerraGoat) plus 9 evaluated hand-authored project fixtures (1 ambiguous excluded; 27 evaluated cases total).
* **Azure**: Checked against third-party repositories (3 cases from TerraGoat: `networking.tf`, `roles.tf`, `policies.tf`) plus 32 author-written synthetic cases.
* **GCP**: Hand-authored regression corpus (27 cases) + one real repo (TerraGoat: 11 resources: 1 flagged, 1 modeled but missed before fix, 9 not modeled).

---

## Provider Coverage

| Capability | AWS | Azure | GCP |
| :--- | :--- | :--- | :--- |
| **Reachability Analysis** | **Supported** (BitVector SMT on Security Groups via `sg_encoder.py`; BMC SMT path reachability over IAM trust graph via `reachability_encoder.py`) | **Supported** (BitVector SMT on NSG rules with RFC1918 scoping via `azure_nsg_encoder.py`; RBAC scope hierarchy reachability via `azure_trust_graph.py`) | **Supported** (32-bit BitVector SMT on Compute Firewall rules via `gcp_firewall_encoder.py`; Service Account token impersonation chains via `gcp_trust_graph.py`) |
| **Privilege-Escalation Detection** | **Supported** (Bounded model checking over dual-policy IAM trust graph detecting multi-hop `sts:AssumeRole` paths) | **Supported** (Azure RBAC role assignments, definitions, and scope inheritance: Management Group → Subscription → Resource Group) | **Supported** (Service Account TokenCreator 2/3-hop impersonation chains & GKE Workload Identity federation with cycle detection) |
| **Auto-Repair** | **Supported** (Subset-minimal AST deletion repair for Security Groups and IAM wildcard/privilege escalation) | **Partial** (Supported for `azurerm_network_security_group` NSG rules; unsupported for ARM JSON, Governance Policies, or RBAC) | **Not supported** (No repair engine implemented for GCP Firewall rules or GCP IAM in `solver/repair.py`) |
| **K8s Admission Webhook** | **Supported** (Validating admission webhook intercepts ConfigMaps with AWS Terraform HCL; fail-closed timeout) | **Partial** (Supported for Terraform HCL with `azurerm` resources; unsupported for native ARM JSON templates in `cli/webhook.py`) | **Supported** (Supported for Terraform HCL with GCP Compute Firewall and IAM resources in ConfigMaps) |

*Note: The K8s admission webhook validates Terraform IaC configurations embedded in Kubernetes ConfigMaps. Machine-readable matrix is exported at [`docs/provider-coverage.json`](docs/provider-coverage.json). Reproducible benchmark comparing `iac-verifier` against Checkov and TFSec on multi-hop privilege escalation is available at [`examples/checkov-tfsec-gap/`](examples/checkov-tfsec-gap/).*

---

### Core Architecture

1. **Parser & Graph Engine (`parser/`)**:
   * HCL2 parsing for Terraform resources (`aws_security_group`, `aws_security_group_rule`, `aws_iam_role`, `aws_iam_policy`, `aws_iam_role_policy`).
   * Native ARM (Azure JSON) template parsing, verified at cross-format parity with HCL — the same `hops` / `trust_statement` / `path_length` witness structure is produced regardless of which format went in. Non-ARM JSON (e.g. a K8s manifest list) and unresolved dynamic ARM functions (`reference()`, `resourceId()`) both fail closed with dedicated tests.
   * Explicit `ResourceReference` modeling for structural graph dependencies.
   * Standalone attachment merging (Security Group ingress/egress rules and IAM role policy attachments).
   * Module expansion (`count`, `for_each`) and environment variable / local resolution.
   * Native JSON string unwrapping (`jsonencode(...)`) with fail-closed safety posture on unparseable expressions (`Unresolved`).

2. **Trust Graph & Reachability Engine (`graph/`, `encoder/`)**:
   * **Dual-Policy Trust Graph Construction (`graph/trust_graph.py`)**: Models `sts:AssumeRole` assumptions as an intersection of target role trust policies (`assume_role_policy`) and source role identity policies (attached `aws_iam_role_policy`). Maps internal roles, external AWS account entry points (`account:<account_id>`), and directed assumption edges.
   * **Azure NSG & Governance Policy Encoding (`encoder/azure_nsg_encoder.py`, `encoder/azure_policy_encoder.py`, `graph/azure_trust_graph.py`)**: Evaluates Azure NSG rules with destination-IP and source-port scoping, locking `VirtualNetwork` destinations to RFC1918 ranges; encodes Azure Governance Policy definitions/assignments; and evaluates Azure RBAC privilege escalation reachability with hierarchical scope inheritance (Management Group → Subscription → Resource Group).
   * **GCP Trust Graph & Encoders (`graph/gcp_trust_graph.py`, `encoder/gcp_firewall_encoder.py`, `encoder/gcp_iam_encoder.py`)**: Constructs multi-hop resource scope hierarchies (Organization → Folder → Project), models Service Account TokenCreator impersonation chains (2-hop and 3-hop) and GKE Workload Identity federation with cycle detection. Encodes GCP compute firewall rules via 32-bit BitVector SMT constraints over sensitive ports and flags high-privilege/wildcard GCP IAM bindings.
   * **Bounded Model Checking Hop Bound (`encoder/hop_bound.py`)**: Dynamically computes hop bound `k = min(configured_cap, role_count)` and complete proof flag `is_complete = role_count <= configured_cap`.
   * **Reachability BMC SMT Encoding (`encoder/reachability_encoder.py`)**: Encodes multi-hop reachability over Z3 String variables `[hop_0, ..., hop_k]` representing node state at each step, with valid transition disjuncts and self-loops (stuttering steps).

3. **Solver Engine & Auto-Repair (`solver/`)**:
   * Verification engine wrapping Z3 `Solver()` with an iterative shortening loop (`k=1..N`) to guarantee shortest-reachable path extraction.
   * **Auto-Repair Engine (`solver/repair.py`)**: Deletion-based repair implementing iterative subset-minimal search ($k=1, 2, \dots$). Adheres to §17 word-choice discipline (`REMEDIATED_MINIMAL` strictly reserved for subset-minimal fixes verified via full re-verification). **Note: Auto-repair covers AWS (Security Groups and IAM policies) and Azure NSG only.** Auto-repair is currently unsupported for GCP resources and Azure Governance Policies.
   * **Proof Certification (`solver/certificates.py`)**: Generates structured JSON certificates (`SAT_WITNESS_TRACE` and `UNSAT_PROOF_CERTIFICATE`) with genuine Z3 proof s-expressions and tracked rule-to-literal mappings (`track__<resource_id>__<statement_index>`).
   * Produces structured `VerificationResult` outputs (`SAT`, `UNSAT`, `UNSAT_BOUNDED`, `UNKNOWN`, `UNRESOLVABLE`).

4. **Compositional & Incremental Verification**:
   * Per-resource dependency-closure caching, keyed by content hash (`.iac_cache/`, gitignored), skips re-verifying resources a change didn't touch.
   * Empirically measured (median-of-3, raw runs): unsat-core prefiltering gives an order-of-magnitude speedup by pruning unreachable graph nodes before SMT encoding; incremental caching measures ~28x on a 50-resource graph. (An earlier undocumented "9.4x" figure had no git-history provenance and was corrected to this measured number.)

5. **Kubernetes Admission Control**:
   * A `ValidatingAdmissionWebhook` runs the same parse → graph → verify pipeline live at deploy time. Verified end-to-end against a real `kind` cluster: an unsafe security group (SSH open to `0.0.0.0/0`) is rejected with the engine's actual `SG_OVER_EXPOSURE` message; a safe, scoped rule is admitted and its associated resource created normally.

---

## §5 IAM, Network & Role Reachability Scope Boundaries

### Environment Note: Z3 Version
* **Z3 Package**: Uses `z3-solver==5.1.0.0` wheel (`z3.get_version()` returns tuple `(5, 1, 0, 0)`). Note that PyPI distribution versions for `z3-solver` may use 5.x versioning tags.

### Network CIDR Semantics
* Evaluates IPv4 address space symbolically using 32-bit BitVector arithmetic.
* Unaligned host IP addresses (e.g. `10.0.0.5/24`) are normalized to strict network CIDR boundaries (`10.0.0.0/24`).

### IAM Wildcard Pattern Matching (v1 Scope Boundary)
* **Supported Wildcard Patterns (SMT String Theory `z3.PrefixOf`)**:
  * Full wildcards: `*`, `*/*`
  * Service wildcards: `s3:*`, `ec2:*`, `iam:*`, etc.
  * Trailing verb-prefix wildcards: `ec2:Describe*`, `s3:Get*`
  * Trailing resource-prefix wildcards: `arn:aws:s3:::my-bucket/*`
* **v1 Fail-Closed Scope Boundary (`Unresolved`)**:
  * True mid-string wildcards (e.g. `s3:Get*Object`), prefix/middle globs (e.g. `arn:aws:s3:::*-logs`), or pattern wildcards (`?`, `[...]`) fail closed by returning `Unresolved` sentinel rather than executing permissive or partial matching.
* **Deny Precedence**: Explicit `Deny` statements override `Allow` statements on matching actions and resources while leaving non-denied wildcard permissions active for SMT reachability queries. `NotAction`/`NotResource` exclusions in a `Deny` context are driven by `PrefixOf`, not exact-match — matching AWS's own behavior, which doesn't distinguish service- from verb-level trailing wildcards.

### Privilege Escalation & Trust Graph Design Decisions
* **Global Unresolved-Role Gating**: If any IAM role in the resource graph contains unresolvable references or invalid expressions in its `assume_role_policy`, the reachability verifier returns `UNRESOLVABLE` globally. This enforces a strict fail-closed safety posture across the infrastructure graph.
* **Account-ID Scope Boundary**: Static HCL resolution extracts and matches role targets via role resource names / ARNs (`aws_iam_role.<name>`). Account IDs declared within ARNs (e.g., `111122223333`) serve as entry point anchors, but account-ID cross-validation across static roles is an accepted, documented limitation of §7 static analysis (modeling role-name reachability within the analyzed IaC scope).
* **Bounded Unreachability**: Complete proofs of unreachability (`UNSAT`) are guaranteed when `role_count <= configured_cap`. For graphs exceeding the hop cap, non-reachability within $k$ steps is reported as `UNSAT_BOUNDED`.

---

## Verification & Testing

* Full test suite: 276 tests; 81% line coverage, source only. The CI gate (--cov=. --cov-fail-under=85) also counts test files and reads 88%; a source-only gate at 85% would currently fail.
* Note: `.iac_cache/` is keyed by resource content hash, code version constant (`CACHE_VERSION`), and source code hash (`SOURCE_CODE_HASH` computed over `solver/`, `encoder/`, `parser/`, and `graph/` `*.py`) to prevent stale cached verdicts across solver/encoder changes.
* Golden fixtures for SG over-exposure, adjacent CIDRs, IAM wildcard permissions, Deny narrowing, JSON unwrapping, direct privilege escalation, chained escalation, safe isolated graphs, realistic 3+ hop adversarial chains with blocked hops, unresolvable trust references, multi-rule vulnerability deletion, and deterministic minimal fix selection — across AWS, Azure, and GCP inputs.

---

## Benchmark Claims & Multi-Cloud Corpora Scoping

### 1. Multi-Cloud Corpora Architecture
* **AWS Benchmark Corpus (`benchmark/ground_truth.json`)**: 28 total entries (27 evaluated cases + 1 ambiguous case excluded per §4 spec). Provenance: 18 cases from independent third-party benchmarks (15 from `nccgroup/sadcloud`, 3 from `bridgecrewio/terragoat`) and 10 hand-authored project test fixtures (with 1 ambiguous excluded, leaving 9 evaluated hand-authored + 18 third-party = 27 evaluated cases), evaluated via `BenchmarkHarness` in `benchmark/harness.py`.
* **Azure Benchmark Corpus (`fixtures/phase11/azure_corpus/`, `benchmark/azure_real_world_ground_truth.json`)**: 35 total cases: 32 author-written synthetic cases (`fixtures/phase11/azure_ground_truth.json`) covering NSG over-exposure (7), Governance Policy violations (12), RBAC privilege escalation (7), and Scope inheritance (6); plus 3 real-world cases (`benchmark/azure_real_world_ground_truth.json`) from `bridgecrewio/terragoat` (`networking.tf`, `roles.tf`, `policies.tf`).
* **GCP Regression Corpus (`fixtures/phase12/gcp_corpus/`, `fixtures/phase12/gcp_ground_truth.json`)**: 27 hand-authored test fixtures covering firewall exposure (7: 4 SAT, 3 UNSAT), IAM roles (5: 4 SAT, 1 UNSAT), impersonation chains (4: 3 SAT, 1 UNSAT), scope hierarchy (5: 4 SAT, 1 UNSAT), Workload Identity (4: 3 SAT, 1 UNSAT), and unresolvable hierarchy (2 UNRESOLVABLE). Total: 27 cases (18 SAT, 7 UNSAT, 2 UNRESOLVABLE). **Methodological Note:** The GCP dataset is a **regression corpus (hand-authored, not independent)** designed for specification conformance; precision and recall claims are not reported for it because it is not an independent third-party benchmark.

### 2. Independent Real-World GCP Validation (TerraGoat Baseline)
* Evaluated against third-party vulnerable GCP infrastructure in `bridgecrewio/terragoat` (pinned commit `729f8da62c6a85ce4af5ad3d123de97776d954c4`, directory `terraform/gcp`).
* **Independent Pre-Tuning Baseline**: Of 11 parsed resources: 1 flagged, 1 modeled but missed before the fix, 9 not modeled. At graph level, 5 of the 7 Terraform files (`big_data.tf`, `gcs.tf`, `gke.tf`, `instances.tf`, `networks.tf`) are UNRESOLVABLE (note that "5 of 7 files UNRESOLVABLE" is per file, and individual resources in those files can still be flagged, such as `google_compute_firewall.allow_all` in `networks.tf`). All 5 resource-bearing TerraGoat GCP files are UNRESOLVABLE at graph level, reason not yet diagnosed:
  * **1 Flagged**: `google_compute_firewall.allow_all` correctly flagged SAT for public exposure (`0.0.0.0/0`) on TCP ports `0-65535` (`GCP_FIREWALL_OVER_EXPOSURE`).
  * **1 Modeled but Missed Before Fix**: `google_storage_bucket_iam_binding.allow_public_read` (public read access granted to `allUsers` missed pre-tuning due to evaluation against admin/wildcard roles rather than public exposure; the pre-fix run printed: `[UNSAT] google_storage_bucket_iam_binding.allow_public_read: GCP IAM resource 'google_storage_bucket_iam_binding.allow_public_read' is safe from high-privilege wildcard role permissions`).
  * **9 Not Modeled**: 9 resources parsed but not verified by the SMT engine (`google_bigquery_dataset`, `google_compute_disk`, `google_compute_instance`, `google_compute_network`, `google_compute_subnetwork`, `google_container_cluster`, `google_container_node_pool`, `google_sql_database_instance`, `google_storage_bucket`).
* **Post-Fix Tuning Note**: Support for public IAM exposure (`GCP_IAM_PUBLIC_EXPOSURE` matching `allUsers`/`allAuthenticatedUsers`) is a rule-based check, not a formal proof, implemented post-hoc to detect `allow_public_read`. Post-fix behavior was tuned on the same repository (`bridgecrewio/terragoat`).

### 3. Tier 1 Comparative Baseline Claims (AWS Ground Truth)
To avoid conflating detection capabilities with remediation-precision capabilities, benchmark assertions are partitioned into two distinct, correctly-scoped claims:

1. **Detection Claim (`aws_iam_role.target_role` only)**:
   > "Neither Checkov nor TFSec detect this privilege-escalation path; the SMT engine correctly returns SAT with a witness trace."
   * **Empirical Baseline (`compare.py`)**:
     * `Checkov`: False (misses path)
     * `TFSec`: False (misses path)
     * `SMT Engine`: SAT (`arn:aws:iam::111122223333:root -> aws_iam_role.jump_role -> aws_iam_role.target_role`)

2. **Remediation-Precision Claim (`aws_security_group.multi_rule_sg` only)**:
   > "Checkov and TFSec both detect the individual open-SSH rule, but neither can prove the minimal fix requires deleting both rules simultaneously — only UNSAT-core extraction does."
   * **Empirical Baseline (`compare.py`)**:
     * `Checkov`: True (catches individual rule)
     * `TFSec`: True (catches individual rule)
     * `SMT Engine`: SAT (requires UNSAT-core extraction for simultaneous multi-rule deletion)
   * *Note: This represents a remediation-precision advantage, not a detection win over static linters.*

---

## License

Licensed under either of [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE) at your option.
