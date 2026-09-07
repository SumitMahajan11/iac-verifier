# IaC Verifier (`iac-verifier`)

[![IaC Verification & Test Matrix](https://github.com/SumitMahajan11/iac-verifier/actions/workflows/verify.yml/badge.svg)](https://github.com/SumitMahajan11/iac-verifier/actions/workflows/verify.yml)
[![Webhook Live Cluster Integration Test](https://github.com/SumitMahajan11/iac-verifier/actions/workflows/webhook-live-test.yml/badge.svg)](https://github.com/SumitMahajan11/iac-verifier/actions/workflows/webhook-live-test.yml)
[![SBOM Artifacts](https://img.shields.io/badge/SBOM-CycloneDX%20v1.7-blue)](https://github.com/SumitMahajan11/iac-verifier/actions/workflows/verify.yml)


Static IaC verifier using Z3 for SMT-based reachability proofs on Terraform and ARM (Azure JSON) infrastructure graphs.

---

## Current Status: Fully Verified — 259 Tests Passing (AWS + Azure + GCP Benchmark Certified)

All three planned tiers are complete: Tier 1 (benchmark + privilege-escalation reachability), Tier 2 (auto-repair + proof certificates), Tier 3 (incremental/compositional verification + Kubernetes ValidatingAdmissionWebhook). GCP support is implemented at Tier 1 (Synthetically Verified via Standalone Ground-Truth Benchmark Corpus) with functional Z3 SMT encoders (`encoder/gcp_firewall_encoder.py`, `encoder/gcp_iam_encoder.py`), trust graph scope hierarchy walk (`graph/gcp_trust_graph.py`), solver reachability dispatch (`solver/engine.py`), and an evaluated 27-case ground-truth benchmark corpus (`fixtures/phase12/gcp_corpus/`, `fixtures/phase12/gcp_ground_truth.json` achieving 1.0 Precision / 1.0 Recall / 100% Unresolvable Accuracy: 18 TP, 7 TN, 0 FP, 0 FN, 2 UNRESOLVABLE). *Note: The GCP corpus is entirely hand-authored and synthetic for specification verification, not real-world derived.*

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
   * **Azure NSG Encoding**: Destination-IP and source-port scoping (previously unconstrained/always-free symbols in earlier drafts, now bound), with `VirtualNetwork` destination scoping locked to RFC1918 ranges. Unresolved fields in NSG rules fail closed, including nested-in-list unresolved values.
   * **Bounded Model Checking Hop Bound (`encoder/hop_bound.py`)**: Dynamically computes hop bound `k = min(configured_cap, role_count)` and complete proof flag `is_complete = role_count <= configured_cap`.
   * **Reachability BMC SMT Encoding (`encoder/reachability_encoder.py`)**: Encodes multi-hop reachability over Z3 String variables `[hop_0, ..., hop_k]` representing node state at each step, with valid transition disjuncts and self-loops (stuttering steps).

3. **Solver Engine & Auto-Repair (`solver/`)**:
   * Verification engine wrapping Z3 `Solver()` with an iterative shortening loop (`k=1..N`) to guarantee shortest-reachable path extraction.
   * **Auto-Repair Engine (`solver/repair.py`)**: Deletion-based repair implementing iterative subset-minimal search ($k=1, 2, \dots$). Adheres to §17 word-choice discipline (`REMEDIATED_MINIMAL` strictly reserved for subset-minimal fixes verified via full re-verification).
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

* Full test suite: **259 passing tests** (`.\.venv\Scripts\python -m pytest -v`), ~88% overall line coverage, with CI enforcing `--cov-fail-under=85`.
* Note: `.iac_cache/` is content-hash-keyed, not code-version-keyed — wipe it before trusting a benchmark re-run after any verification/encoding change (a fix can otherwise appear not to have taken effect due to a stale cached verdict).
* Golden fixtures for SG over-exposure, adjacent CIDRs, IAM wildcard permissions, Deny narrowing, JSON unwrapping, direct privilege escalation, chained escalation, safe isolated graphs, realistic 3+ hop adversarial chains with blocked hops, unresolvable trust references, multi-rule vulnerability deletion, and deterministic minimal fix selection — across AWS, Azure, and GCP inputs.

---

## Tier 1 Benchmark Claims & Scoping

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
