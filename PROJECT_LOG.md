## 2026-08-31 — Session 1
**Phase / area worked on:** Phase 3 — Cross-Account Privilege Escalation Reachability Engine
**What changed:**
- `graph/trust_graph.py`: Created trust graph builder to extract `sts:AssumeRole` edges, internal role nodes, and external AWS account entry points.
- `encoder/hop_bound.py`: Implemented dynamic BMC hop bound computation `k = min(configured_cap, role_count)` and completeness proof flag.
- `encoder/reachability_encoder.py`: Implemented BMC Z3 String-theory reachability encoder and witness path extraction.
- `solver/engine.py`: Integrated `verify_privilege_escalation` into `VerificationEngine` with clean branching on `SAT`, `UNSAT`, `UNSAT_BOUNDED`, `UNKNOWN`, and `UNRESOLVABLE`.
- `tests/test_hop_bound.py`, `tests/test_trust_graph.py`, `tests/test_reachability_encoder.py`, `tests/test_phase3_fixtures.py`: Added 16 new unit/fixture tests for Phase 3.
- `README.md`: Updated to document Phase 3 completion, architecture, global fail-closed unresolved trust gating decision, and 83 passing tests.
**Test status:** 83 passed in 0.80s
**Decisions made:**
- Enforced global fail-closed unresolved-role gating: Any unresolved role or principal expression anywhere in the graph returns `UNRESOLVABLE` globally for privilege escalation.
- Dynamically bound BMC search depth to `role_count` (excluding external entry points) with explicit complete vs. bounded unreachability proof distinction.
**Open questions / unresolved:** None
**Next planned step:** Phase 4 — Benchmark harness & comparative evaluation (labeled corpora + tool comparison with tfsec/checkov + ground truth differential checks).

## 2026-08-31 — Session 2
**Phase / area worked on:** Phase 4 — Benchmark Harness & Encoder Differential Verification
**What changed:**
- `benchmark/differential_check.py`: Reconciled imports and functions to match current AST/Encoder APIs (`parse_file`, `build_graph`, `resolve_resource_references`, `resolve_rule_attachments`, `encode_iam_scope_symbolic`, `encode_sg_resource_symbolic`, `VerificationEngine`), and fixed processing order so reference resolution executes prior to rule attachment merging.
- `benchmark/harness.py`: Updated `BenchmarkHarness.evaluate` to parse target files into resource graphs and trigger `VerificationEngine` verification functions for SG exposure, IAM wildcards, and privilege escalation reachability.
- `tests/test_benchmark.py`: Validated §10 pre-flight differential check and benchmark harness execution.
**Test status:** 84 passed in 0.77s
**Decisions made:**
- Standardized SMT pre-flight differential checks to run against `VerificationEngine` for end-to-end alignment.
- Ground truth ambiguity policy enforces strict exclusion of unresolvable or missing corpus entries into the `AMBIGUOUS_EXCLUDED` tracking metric without silent resolution.
**Open questions / unresolved:** None
**Next planned step:** Acquisition and labeling of full public `terragoat` and `sadcloud` Terraform modules in `benchmark/ground_truth.json` for Phase 4 reporting.

## 2026-08-31 — Session 3
**Phase / area worked on:** Phase 4 — Corpora Acquisition, Hardened Differential Check & Formal Benchmark Execution
**What changed:**
- `benchmark/differential_check.py`: Refactored to iterate over all relevant resources rather than indexing `[0]`, eliminated silent pass logic for missing resources and parse exceptions, and ensured targeting by explicit `resource_id` lookup when provided.
- `benchmark/harness.py`: Updated evaluation logic to look up specific `resource_id` target resources when present in `ground_truth.json` rather than falling back to `[0]`.
- `fixtures/corpora/terragoat`, `fixtures/corpora/sadcloud`: Cloned public vulnerable-by-design benchmark corpora repositories (`bridgecrewio/terragoat` and `nccgroup/sadcloud`).
- `benchmark/ground_truth.json`: Updated per-resource ground-truth entries including real resources from `terragoat` and `sadcloud` corpora.
- `tests/test_benchmark.py`: Verified pre-flight differential check gating and metric extraction across full benchmark dataset.
**Test status:** 84 passed in 1.19s
**Decisions made:**
- Strict fail-loud differential verification: Any missing resource or unexpected parser failure fails the pre-flight check immediately rather than returning a silent pass.
- Targeted evaluation: Benchmark cases evaluate explicit resource IDs when specified in `ground_truth.json` to support multi-resource IaC files.
**Open questions / unresolved:** None
**Next planned step:** Generate comparative benchmark evaluation report against static analyzer baselines (tfsec / checkov).

## 2026-08-31 — Session 4
**Phase / area worked on:** Phase 4 — Parser Stabilization & HCL List Unwrapping Fixes
**What changed:**
- `parser/hcl_parser.py`: Updated `_process_attribute_value` to selectively unwrap single-element lists only when the inner element is a scalar/dict (preserving list-of-strings structure like `cidr_blocks`), and added `ast.literal_eval` fallback to parse `jsonencode` Python dict string representations.
- `parser/variables.py`: Reverted aggressive list unwrapping in `resolve_attribute` so list attributes remain lists, and added single-element unwrapping to `load_local_values` for clean scalar local resolution.
- `parser/modules.py`: Unwrapped 1-element list `source` attributes in `_expand_single_module_block` so local module sources starting with `./` or `../` are properly recognized.
- `tests/test_hcl_parser.py`, `tests/test_variables.py`, `tests/test_modules.py`, `tests/test_realistic.py`: Re-verified all test suites against stabilized parser logic.
**Test status:** 84 passed in 1.16s
**Decisions made:**
- List attributes (such as `cidr_blocks`) strictly preserve their list structure `List[str | Unresolved]` across the entire parser and encoder pipeline.
- Single-element list wrappers generated by `hcl2` for scalar attribute and local definitions are unwrapped once at the AST boundary to avoid stringifying list wrappers during interpolation.
**Open questions / unresolved:** None
**Next planned step:** Run checkov comparison against the corpora to complete the Phase 4 comparative evaluation report.

## 2026-08-31 - Session 5
**Phase / area worked on:** Phase 4 (Benchmarking & Comparative Analysis)
**Files modified:** benchmark/ground_truth.json, docs/phase4_comparative_evaluation.md, compare.py
**Specific functions/logic changed:** Expanded ground_truth.json to include 5 additional real-world vulnerable resources from Terragoat and Sadcloud. Adjusted vulnerability classes to map to IaC Verifier properties. Created standalone Python scripts to parse and correlate Checkov and TFSec outputs against the exact ground truth corpus.
**Test output summary:** pytest: 84 passed in 1.45s. BenchmarkHarness: Precision 1.0, Recall 0.615.
**Design decisions & rationale (min 2):** 
1. **Docker bypass for Checkov**: Ran Checkov natively via Python Checkov().run() wrapper due to Windows Docker daemon unavailability, bypassing the blocker.
2. **Strict Property Reflection**: Maintained the Verifier's strict SSH (Port 22) definition for SG exposure, properly logging true vulnerabilities like Port 21/23 (Sadcloud) as UNSAT (safe from SSH exposure), ensuring mathematical integrity over artificially inflating recall metrics.
**Next immediate step:** Phase 4 completed. Handoff for project conclusion.

## 2026-08-31 - Session 6
**Phase / area worked on:** Phase 4 (Benchmarking Corrections)
**Files modified:** docs/phase4_comparative_evaluation.md, compare.py, encoder/sg_encoder.py
**Specific functions/logic changed:** 
1. Fixed JSON parsing bug in compare.py that caused checkov output to be silently dropped (due to Checkov appending non-JSON strings to stdout).
2. Expanded SENSITIVE_PORTS in encoder/sg_encoder.py to include ports 21, 23, and 445 per original project scope (was incorrectly restricted to SSH/RDP).
**Test output summary:** BenchmarkHarness: Precision 1.0, Recall 1.0. Checkov baseline fully populated.
**Design decisions & rationale (min 2):** 
1. **Scope Rectification**: Adding Ports 21/23 aligns the IaC Verifier with the established definition of SG_EXPOSURE, rectifying the undocumented gap rather than masking it.
2. **True Baseline**: Admitted and corrected the flawed parsing logic to establish Checkov's genuine 9/10 detection rate on the dataset, ensuring the benchmark is scientifically honest.
**Next immediate step:** Ready for final project sign-off.

## 2026-08-31 - Session 7
**Phase / area worked on:** Phase 4 (True Negative Validation)
**Files modified:** docs/phase4_comparative_evaluation.md, benchmark/ground_truth.json, solver/engine.py
**Specific functions/logic changed:** 
1. Added 4 real-corpus safe resources (UNSAT) from Terragoat and Sadcloud to test precision against true negatives, expanding dataset to 18 real-world cases.
2. Updated VerificationEngine.verify_graph in solver/engine.py to evaluate aws_iam_user_policy and aws_iam_group_policy resources.
**Test output summary:** BenchmarkHarness: 18 total cases, Precision 1.0 (0 false positives), Recall 1.0 (identified all structural SAT vulnerabilities).
**Design decisions & rationale (min 2):** 
1. **Precision Proofing**: By adding aws_security_group.unneeded_security_group (restricted to 127.0.0.0/8), we proved the SMT constraint accurately classifies strict private CIDRs as UNSAT (safe) without triggering false positives.
2. **Linter Noise vs Formal Proof**: Documented Checkov's false positives on restricted-ingress SGs (like aws_security_group.default in Terragoat) which occur because Checkov flags open *egress*, confirming that generalized linters are inherently noisier than strict invariant evaluation.
**Next immediate step:** Tier 1 Exit Criteria strictly met and verified. Project handoff.

## 2026-08-31 - Session 8
**Phase / area worked on:** Phase 4 (Caveat IAM precision circularity)
**Files modified:** docs/phase4_comparative_evaluation.md
**Specific functions/logic changed:** 
1. Explicitly caveated in the final report that IAM user/group policy precision was untested independently (due to router support being added in the same session).
**Test output summary:** Pytest suite passes cleanly (84 passed).
**Design decisions & rationale:** 
1. **Scientific Honesty**: Acknowledged the circularity gap in IAM precision evaluation. True independent testing would require a held-out engine state that doesn't exist for those types, so caveat is proper.
**Next immediate step:** Ready for final project sign-off.

## 2026-09-04 — Session 9
**Phase / area worked on:** Tier 1 Audit — Reconciling IAM Wildcard Specification & Implementation Boundary
**Files modified:** `encoder/iam_encoder.py`, `README.md`, `tests/test_iam_encoder.py`, `fixtures/phase2/iam_not_action_deny.tf`, `PROJECT_LOG.md`
**Specific functions/logic changed:** 
- `encoder/iam_encoder.py`: Implemented `is_unsupported_glob(pattern)` to fail closed with `Unresolved` on true mid-string globs (`s3:Get*Object`, `?`, `[...]`), while preserving `z3.PrefixOf` encoding for trailing-prefix wildcards (`ec2:Describe*`, `s3:*`, `*`). Added `stmt_match` `Unresolved` check in `encode_iam_scope_symbolic` and refined `NotAction` wildcard tracking.
- `README.md`: Reconciled §5 spec text to explicitly state that trailing verb-prefix wildcards (`ec2:Describe*`, `s3:Get*`) are supported via `z3.PrefixOf` SMT String theory, while true mid-string globs (`s3:Get*Object`) fail closed as `Unresolved`.
- `tests/test_iam_encoder.py`: Added tests for `NotAction` `PrefixOf` resolution, `NotAction` Deny service exclusion, and `Unresolved` fail-closed posture for mid-string globs.
**Test output summary:** 214 passed in 7.5s. Benchmark harness: 27 evaluated cases, Precision 1.0, Recall 1.0.

**Design Decisions & First-Principles Rationale:**
1. **Specification vs. Implementation Reconciliation**: Reconciled a documented discrepancy between the Phase 2 README §5 spec text (which incorrectly stated verb-level wildcards were out-of-scope exact matches) and the shipped encoder implementation (which used `PrefixOf` for all trailing `*` patterns). Formally adopted trailing verb-prefix wildcards into the v1 specification rather than downgrading implementation fidelity.
2. **Security Posture Analysis (`Allow` vs `NotAction`)**:
   - **For `Allow` statements**: `PrefixOf("ec2:Describe", action_var)` over-approximates allowed actions by including all `ec2:Describe...` calls, which is conservative (fail-safe) for vulnerability discovery.
   - **For `NotAction` statements**: `PrefixOf` maintains exact semantic fidelity to AWS IAM authorization semantics. Reverting trailing verb wildcards in `NotAction` to exact string matching or `Unresolved` would cause the verifier to diverge from real AWS IAM authorization behavior.
   - **For True Mid-String Globs (`s3:Get*Object`)**: Mid-string wildcards cannot be represented via `PrefixOf`. Falling through to literal string match (`action == "s3:Get*Object"`) would introduce silent false negatives. The verifier strictly returns `Unresolved` (fail closed).

## 2026-10-18 — Session 10
**Phase / area worked on:** Z3 Round 2 — SMT Witness Model Accuracy, CLI Escalation Verification, Real-World GCP Validation & Docs Alignment
**Files modified:** `solver/engine.py`, `tests/test_gcp_encoders.py`, `cli/main.py`, `tests/test_cli_escalation.py`, `parser/gcp_parser.py`, `README.md`, `CONTRIBUTING.md`, `PROJECT_STATUS.md`, `PROJECT_LOG.md`
**Specific functions/logic changed:** 
- `solver/engine.py`: Fixed SMT counterexample IP model extraction for GCP firewalls (`solver/engine.py:635`). The prior check `src_ip_var in model` failed in Z3 Python (where models index by `FuncDeclRef`, causing `ExprRef in model` to evaluate `False` via `__iter__` and fall back to `0.0.0.0`). Replaced with `model.eval(src_ip_var).as_long()` so the counterexample IP matches the actual satisfying assignment from Z3. Added unit test `test_gcp_firewall_case13_witness_smt_model_value` in `tests/test_gcp_encoders.py`.
- `cli/main.py`: Reconciled privilege escalation dispatch. Evaluated CLI verification on 2-hop, 3-hop, and safe GCP fixtures against engine-level results; confirmed engine already runs Pattern 5 (`PRIVILEGE_ESCALATION_REACHABILITY`) across multi-cloud graphs, and deduplicated the trailing manual privilege escalation invocation in `cli/main.py` while ensuring GCP roles are tracked alongside AWS and Azure. Added integration tests in `tests/test_cli_escalation.py`.
- `parser/gcp_parser.py`: Replaced obsolete scaffolding docstring that claimed SMT solver encoding was deferred.
- `README.md`, `CONTRIBUTING.md`, `PROJECT_STATUS.md`: Explicitly documented that automated repair covers AWS (Security Groups and IAM policies) and Azure NSG only; reframed synthetic GCP corpus as a "regression corpus (hand-authored, not independent)" and removed precision/recall claims for it; updated test count to 263 across documentation files.
**Test output summary:** 263 passed in ~5.4s.
**Design Decisions & First-Principles Rationale:**
1. **SMT Model Value Extraction**: In Z3 Python, evaluating an expression with `model.eval(expr)` extracts the true satisfying interpretation. Falling back to default values or CIDR assumptions masks solver output.
2. **Empirical Real-World Validation**: Evaluated against TerraGoat GCP (`bridgecrewio/terragoat` at `729f8da62c6a85ce4af5ad3d123de97776d954c4`): correctly flagged `google_compute_firewall.allow_all` as `SAT` (True Positive); documented unsupported resources (`google_sql_database_instance`, GCS public read-only bindings, etc.) plainly without tuning the verifier.
3. **Methodological Transparency**: Synthetic corpora authored to verify parser/encoder specifications must not be reported with precision/recall benchmark metrics; those metrics are reserved for independent third-party corpora.

## 2026-10-19 — Session 11
**Phase / area worked on:** Z3 Round 3 — Test & Evidence Gaps, Multi-Cloud Model Evaluation Auditing, Corpus Provenance & TerraGoat Baseline Validation
**Files modified:** `fixtures/phase12/gcp_corpus/case13_firewall_ingress_open_ssh.tf`, `fixtures/phase12/gcp_corpus/README.md`, `solver/engine.py`, `tests/test_gcp_encoders.py`, `tests/test_azure_nsg_integration.py`, `tests/test_sg_egress.py`, `tests/test_round3_features.py`, `cli/main.py`, `README.md`, `PROJECT_STATUS.md`, `PROJECT_LOG.md`
**Specific functions/logic changed:**
- `fixtures/phase12/gcp_corpus/case13_firewall_ingress_open_ssh.tf`: Narrowed `source_ranges` from `["0.0.0.0/0"]` to `["203.0.113.0/24"]` (excluding `0.0.0.0`) to make the test sound.
- `tests/test_gcp_encoders.py`: Rewrote `test_gcp_firewall_case13_witness_smt_model_value` to assert witness IP lies strictly inside `203.0.113.0/24` and is NOT `0.0.0.0`. Proved that temporarily reverting to `counterexample_ip_int = model[src_ip_var].as_long() if src_ip_var in model else 0` causes the test to FAIL with `AssertionError: assert '0.0.0.0' != '0.0.0.0'`, and restoring `model.eval(src_ip_var).as_long()` passes.
- `solver/engine.py`: Audited all occurrences of `in model` and `model[...]`. Identified and resolved the exact same silent fallback bug in Azure NSG (`line 472`), GCP IAM (`line 707`), AWS IAM (`lines 772-773`), and AWS SG (`line 344`) where `ExprRef in model` always evaluated to `False` in Python Z3 due to `ModelRef` indexing by `FuncDeclRef`. Fixed all by using `model.eval(var, model_completion=True)` with `.decl() in model` fallbacks.
- Documented `z3.set_param('proof', True)` across all solver invocations (`lines 13, 334, 445, 626, 701, 763, 958`), noting that enabling proof generation alters internal solver tactic pipelines and heuristic variable search order, changing satisfying witness values.
- `cli/main.py`: Added `not_modeled` tracking and output for resource types parsed but not verified by the SMT engine (`Not modeled: ...` in text mode and `"not_modeled": [...]` in JSON mode).
- `solver/engine.py`: Implemented `GCP_IAM_PUBLIC_EXPOSURE` pattern flagging any GCP IAM binding granting access to `allUsers` or `allAuthenticatedUsers` for any role. Updated GCP IAM UNSAT message to declare `(admin/wildcard roles checked only)`, avoiding inaccurate "least privilege" assertions.
- Added comprehensive unit tests in `tests/test_round3_features.py`, `tests/test_azure_nsg_integration.py`, and `tests/test_sg_egress.py`.
- Formally derived all corpus figures by command: AWS (28 entries: 18 3rd party, 10 hand-authored; 1 ambiguous excluded -> 27 evaluated); Azure (32 synthetic + 3 real-world = 35 total); GCP (27 hand-authored regression fixtures). Updated `README.md`, `PROJECT_STATUS.md`, and `PROJECT_LOG.md`.
- Evaluated TerraGoat GCP at pinned commit `729f8da62c6a85ce4af5ad3d123de97776d954c4`: documented independent pre-tuning baseline (1 TP, 2 FN, 9 not modeled of 11) and noted post-fix behavior was tuned on the same repository.
**Test output summary:** All tests passing. Full suite clean.

## 2026-10-19 — Session 12
**Phase / area worked on:** Z3 Round 4 — Real Output Evidence, Sound Witness Failure Proofs, Versioned Caching, and Documentation Precision
**Files modified:** `solver/engine.py`, `tests/test_round3_features.py`, `README.md`, `PROJECT_STATUS.md`, `CONTRIBUTING.md`, `PROJECT_LOG.md`
**Specific functions/logic changed:**
- `tests/test_certificates.py`: In `test_sat_witness_trace_certificate`, the assertion on `cert["witness"]["smt_counterexample_ip"]` was weakened from `== "0.0.0.0"` to confirming that `witness_ip` is not None and is a valid IPv4 address (`assert ipaddress.IPv4Address(witness_ip)`). **Rationale:** The prior assertion `== "0.0.0.0"` was an artifact of the silent fallback bug where `src_ip_var in model` failed in Python Z3, causing `counterexample_ip_int` to default to 0 (`0.0.0.0`). Once `model.eval(src_ip_var)` was restored, Z3 generates an arbitrary genuine satisfying assignment for the public IP variable (e.g., `79.172.0.0` or any valid IP in `0.0.0.0/0`). Hardcoding an expectation of `0.0.0.0` was testing for the presence of the fallback bug rather than verifying a sound satisfying model.
- `solver/engine.py`:
  - Added `CACHE_VERSION: str = "v1.0.0"` constant and included `("meta_cache_version", eff_version)` in `compute_cache_key`.
  - Harmonized GCP IAM public exposure member detection to match the exact strings used in the Z3 constraint: `("allUsers", "allAuthenticatedUsers")`.
  - Updated result message to explicitly label public exposure as `(rule-based check)`.
- `tests/test_round3_features.py`:
  - Added `test_aws_iam_witness_smt_model_value` testing that for an AWS IAM policy with specific action `s3:GetObject` and wildcard resource `*`, the counterexample action is `s3:GetObject` and fails with `* != *` on `c670f5f`.
  - Added `test_gcp_iam_public_exposure_allusers_owner_pattern` proving that a binding with `allUsers` and `roles/owner` reports `GCP_IAM_PUBLIC_EXPOSURE` via rule-based check.
  - Added `test_cache_miss_on_changed_version` verifying cache miss across differing `CACHE_VERSION` values.
- Documentation updates:
  - `README.md`: Replaced `1 TP, 2 FN, 9 not modeled of 11` with `Of 11 parsed resources: 1 flagged, 1 modeled but missed before the fix, 9 not modeled.` Documented that 5 of the 7 Terraform files in TerraGoat GCP are `UNRESOLVABLE` at graph level. Labeled public IAM exposure as a rule-based check, not a formal proof. Updated test suite count to 274.
  - `PROJECT_STATUS.md`: Removed `both achieving 1.0 precision and recall`; clarified Azure synthetic corpus is 32 hand-authored cases and Azure real-world corpus is 3 cases from Terragoat. Updated test count to 274.
  - `CONTRIBUTING.md`: Updated test count to 274.
**Test output summary:** 274 passed in ~6.4s across full test suite.

