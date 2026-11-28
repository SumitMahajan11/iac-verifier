# Checkov & TFSec Comparative Gap: Multi-Hop Privilege Escalation

This directory provides a fully reproducible empirical benchmark demonstrating the capability gap between syntactic static analysis linters (Checkov, TFSec) and symbolic SMT graph reachability verification (`iac-verifier`).

---

## 1. Vulnerable Configuration Overview (`main.tf`)

The configuration (`main.tf`, 65 lines of Terraform) models a classic multi-hop AWS IAM cross-role delegation architecture:

1. **`aws_iam_role.jump_role`**:
   - Trust policy (`assume_role_policy`) allows external account entry point `arn:aws:iam::111122223333:root` to assume this role.
2. **`aws_iam_role_policy.jump_policy`**:
   - Inline policy attached to `jump_role` granting scoped permissions: `s3:GetObject` on `arn:aws:s3:::my-bucket/*` and `sts:AssumeRole` restricted specifically to `arn:aws:iam::111122223333:role/target_role`.
3. **`aws_iam_role.target_role`**:
   - Trust policy allows `arn:aws:iam::111122223333:role/jump_role` to assume this role.
4. **`aws_iam_role_policy.target_policy`**:
   - Inline policy attached to `target_role` granting full administrative privileges (`Action = "*", Resource = "*"`).

---

## 2. The Multi-Hop Privilege Escalation Path

An external principal holding root credentials in account `111122223333` can chain role assumptions to achieve full administrative access:

```
[Entry Point] account:111122223333
      │
      │  Hop 1: sts:AssumeRole (authorized by jump_role.assume_role_policy)
      ▼
aws_iam_role.jump_role
      │
      │  Hop 2: sts:AssumeRole (authorized by jump_policy on jump_role
      │                         AND target_role.assume_role_policy)
      ▼
aws_iam_role.target_role  ===> Full Administrative Access (Action: "*", Resource: "*")
```

---

## 3. Tool Versions Evaluated

The empirical baseline was recorded with the following exact versions:

- **Checkov**: `3.3.16` (Prisma Cloud)
- **TFSec**: `v1.28.14` (Aqua Security official release binary)
- **iac-verifier**: `1.0.0` (Git commit: `6ed26e4`, Z3 SMT solver: `5.1.0`)

---

## 4. Empirical Tool Comparison & Gate Results

### What Checkov Flags vs. What It Misses
- **What Checkov Flags**: Checkov flags 10 checks on `aws_iam_role_policy.target_policy` solely due to syntactic pattern-matching on `Action = "*"` and `Resource = "*"` (e.g. `CKV_AWS_286`, `CKV_AWS_63`, `CKV2_AWS_40`).
- **What Checkov Misses**:
  - `aws_iam_role_policy.jump_policy` explicitly **passes** `CKV_AWS_286` (*"Ensure IAM policies does not allow privilege escalation"*), `CKV_AWS_62`, `CKV_AWS_287`, `CKV_AWS_288`, `CKV_AWS_289`, and `CKV_AWS_290`. Because `jump_policy` restricts `sts:AssumeRole` to a specific ARN target, Checkov considers it benign.
  - Checkov **passes** `aws_iam_role.jump_role` on all checks (`CKV_AWS_393`, `CKV_AWS_274`, `CKV_AWS_60`, `CKV2_AWS_56`).
  - Checkov has no cross-resource graph model and cannot discover that `jump_role` is the bridge enabling an external principal to escalate to `target_role`.

### What TFSec Flags vs. What It Misses
- **What TFSec Flags**: TFSec flags 2 instances of `aws-iam-no-policy-wildcards` (`AVD-AWS-0057`) on `aws_iam_role_policy.target_policy` due to wildcard `*`.
- **What TFSec Misses**:
  - TFSec reports **0 findings** on `aws_iam_role.jump_role` and **0 findings** on `aws_iam_role_policy.jump_policy`.
  - TFSec performs single-block AST inspections and cannot trace the multi-step chain `account:111122223333 -> jump_role -> target_role`.

### What `iac-verifier` Proves
- `iac-verifier` constructs a dual-policy trust graph intersecting identity policies and trust policies, encodes the graph into Z3 SMT Bounded Model Checking (BMC) reachability constraints, and yields:
  ```
  [SAT] aws_iam_role.target_role: Privilege escalation path found from 'account:111122223333' to 'aws_iam_role.target_role' in 2 hop(s)
  ```
- **Witness Trace**:
  - `Hop 1`: `account:111122223333 -> aws_iam_role.jump_role` (Trust Statement: `Principal: {AWS: "arn:aws:iam::111122223333:root"}`)
  - `Hop 2`: `aws_iam_role.jump_role -> aws_iam_role.target_role` (Identity Statement: `Action: ["sts:AssumeRole"], Resource: ["arn:aws:iam::111122223333:role/target_role"]`; Trust Statement: `Principal: {AWS: "arn:aws:iam::111122223333:role/jump_role"}`)

---

## 5. Automated SMT-Guided Repair

The verifier's deletion-based auto-repair engine (`AutoRepairEngine`) targets `aws_iam_role.target_role` for pattern `PRIVILEGE_ESCALATION_REACHABILITY`:

1. **Initial Verdict**: `SAT` (escalation path found in 2 hops).
2. **Minimal Repair Calculation**: The solver identifies the subset-minimal fix: removing statement index `0` of `aws_iam_role.jump_role`'s `assume_role_policy`.
3. **Repair Result**: `REMEDIATED_MINIMAL`
4. **Re-Verification Verdict**:
   ```
   [UNSAT] aws_iam_role.target_role: Privilege escalation complete proof of unreachability (no target roles or external entry points found)
   ```
   The path is formally proven broken.

---

## 6. How to Reproduce

Raw, unedited outputs are stored in [`outputs/`](outputs/):
- [`outputs/checkov.txt`](outputs/checkov.txt): Checkov execution results
- [`outputs/tfsec.txt`](outputs/tfsec.txt): TFSec execution results
- [`outputs/verifier.txt`](outputs/verifier.txt): iac-verifier Z3 SMT verification results
- [`outputs/repair.txt`](outputs/repair.txt): AutoRepairEngine Python API and CLI repair execution outputs

To re-run the benchmark locally:

### Windows (PowerShell)
```powershell
.\run.ps1
```

### Linux / macOS (Bash)
```bash
chmod +x run.sh
./run.sh
```
