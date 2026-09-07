# Empirical Citation Verification Audit

This document contains raw GitHub API responses for all 8 cited issues, including full URLs, exact titles, authors, and verbatim issue bodies retrieved via the official GitHub CLI (`gh`).

## [open-policy-agent/opa#6480](https://github.com/open-policy-agent/opa/issues/6480)

- **Direct Public Web URL**: [https://github.com/open-policy-agent/opa/issues/6480](https://github.com/open-policy-agent/opa/issues/6480)
- **Title**: Improve `rego_type_error` error message
- **Author**: anderseknert
- **Created At**: 2023-12-14T09:58:15Z

### Verbatim Body Excerpt

```markdown
As one of the most common errors, we should strive to make type error messages as easy to understand as possible.
Simplified / silly example, but it'll work well for demonstration:

```rego
package policy

x := "10" / 2
```

There are several things that could be improved in the error message:

```
1 error occurred: policy.rego:3: rego_type_error: div: invalid argument(s)
	have: (string, number, ???)
	want: (x: number, y: number, z: number)
```

1. Use of the "internal" function names like `div`. Saying "division", using `/` as it exists in the policy (or both) would be less leaky, and easier to understand.
2. That the last argument represents the return value is not something most users are aware of, and the docs aren't going to be of much help here, as this "syntax" is rather internal. It would be good if the return value was represented separately. Also the "???" easily makes it seem that's where the error is, while it in fact is rather irrelevant in this case.
3. The arguments in "have" aren't named, while "want" uses named arguments. This inconsistency is confusing, and we should use the same form for both sides.
4. In addition to the "have"/"want" forms, a human-readable message like "expected first argument in division to be number, got string" would go a long way to help quickly point out the actual error. Perhaps this breaks down for more complex cases, but it'd be fine to leave those out if so.
```

---

## [open-policy-agent/opa#7255](https://github.com/open-policy-agent/opa/issues/7255)

- **Direct Public Web URL**: [https://github.com/open-policy-agent/opa/issues/7255](https://github.com/open-policy-agent/opa/issues/7255)
- **Title**: Weird error message when importing with reserved name as alias
- **Author**: anderseknert
- **Created At**: 2025-01-09T14:59:02Z

### Verbatim Body Excerpt

```markdown
Yeah, not exactly high priority, but figured I'd note it down anyway. Whatever we should send back in this error, it shouldn't be the current message.

```rego
package play

import data.foo as input

x := 1
```

```
1 error occurred: policy.rego:5: rego_parse_error: unexpected identifier token: expected var
	x := 1
	^
```
```

---

## [open-policy-agent/opa#6714](https://github.com/open-policy-agent/opa/issues/6714)

- **Direct Public Web URL**: [https://github.com/open-policy-agent/opa/issues/6714](https://github.com/open-policy-agent/opa/issues/6714)
- **Title**: Incorrect error message when keywords are used on the LHS of comprehensions
- **Author**: charlesdaniels
- **Created At**: 2024-04-24T18:05:26Z

### Verbatim Body Excerpt

```markdown
## Short description 

In some circumstances, use of keywords on the left hand side of comprehensions can cause the error message to be `unexpected identifier token: non-terminated object` rather than `unexpected ___ keyword`. Although OPA is correct to throw an error in this situation, it makes the problem much harder to debug.

## Steps To Reproduce

```
$ opa eval -f pretty '{{"b": bt, "a": as} | as := [1,2,3][_]; bt := ["a","b","c"][_]}'
1 error occurred: 1:8: rego_parse_error: unexpected identifier token: non-terminated object
	{{"b": bt, "a": as} | as := [1,2,3][_]; bt := ["a","b","c"][_]}
	      ^
$ opa eval -f pretty '[{"b": bt, "a": as} | as := [1,2,3][_]; bt := ["a","b","c"][_]]'
1 error occurred: 1:8: rego_parse_error: unexpected identifier token: non-terminated object
	[{"b": bt, "a": as} | as := [1,2,3][_]; bt := ["a","b","c"][_]]
	      ^
$ opa eval -f pretty '{{"a": as, "b": bt} | as := [1,2,3][_]; bt := ["a","b","c"][_]}'
1 error occurred: 1:8: rego_parse_error: unexpected as keyword
	{{"a": as, "b": bt} | as := [1,2,3][_]; bt := ["a","b","c"][_]}
	      ^
$ opa eval -f pretty '[{"a": as, "b": bt} | as := [1,2,3][_]; bt := ["a","b","c"][_]]'
1 error occurred: 1:8: rego_parse_error: unexpected as keyword
	[{"a": as, "b": bt} | as := [1,2,3][_]; bt := ["a","b","c"][_]]
```

## Expected behavior

All of the above examples should have emitted `rego_parse_error: unexpected as keyword` errors, and pointed to the `as`, not to the `bt`, which is an allowed variable name.

## Additional context

```
$ uname -a
Linux eos 6.6.10-76060610-generic #202401051437~1709085277~22.04~31d73d8 SMP PREEMPT_DYNAMIC Wed F x86_64 x86_64 x86_64 GNU/Linux
$ cat /etc/lsb-release
DISTRIB_ID=Pop
DISTRIB_RELEASE=22.04
DISTRIB_CODENAME=jammy
DISTRIB_DESCRIPTION="Pop!_OS 22.04 LTS"
$ opa version 
Version: 0.63.0
Build Commit: bb30b153692aa77738b982e29424c8b24a1ad14a
Build Timestamp: 2024-03-28T15:50:15Z
Build Hostname: 
Go Version: go1.22.2
Platform: linux/amd64
WebAssembly: unavailable
```

```

---

## [bridgecrewio/checkov#7470](https://github.com/bridgecrewio/checkov/issues/7470)

- **Direct Public Web URL**: [https://github.com/bridgecrewio/checkov/issues/7470](https://github.com/bridgecrewio/checkov/issues/7470)
- **Title**: Variable resolution fails when two module instances share the same source and a third module references one's output
- **Author**: pszypowicz
- **Created At**: 2026-03-17T17:34:05Z

### Verbatim Body Excerpt

```markdown
## Description

When two module calls share the same source, and a third module (different source) references one of their outputs, Checkov fails to resolve variables in the third module. Explicitly-passed argument values remain as unresolved `var.*` references, causing false positives on any check that inspects those attributes.

The bug is **ordering-dependent**: it only triggers when the sibling module's name sorts alphabetically **before** the producer's name (e.g., module `"a"` before module `"b"`).

**Checkov version**: 3.2.508

## Minimal reproduction

### Directory layout

```
.
├── main.tf
└── modules/
    ├── mod_a/
    │   └── main.tf
    └── mod_c/
        └── main.tf
```

### `main.tf`

```hcl
module "b" {
  source = "./modules/mod_a"
}

module "a" {
  source = "./modules/mod_a"
  result = module.b.result
}

module "c" {
  source = "./modules/mod_c"

  default_action = "Deny"

  ref = module.b.result.some_attr
}
```

### `modules/mod_a/main.tf`

```hcl
variable "result" {
  default = null
}

output "result" {
  value = var.result
}
```

### `modules/mod_c/main.tf`

```hcl
variable "default_action" {
  type    = string
  default = "Deny"
}

variable "ref" {
  default = null
}

resource "azurerm_storage_account" "sa" {
  network_rules {
    default_action = var.default_action
  }
}
```

### Run

```bash
checkov --directory . --check CKV_AZURE_35 --framework terraform
```

## Expected result

```
Passed checks: 1, Failed checks: 0
```

`default_action = "Deny"` is explicitly passed to module `"c"`. The variable should resolve to `"Deny"`.

## Actual result

```
Passed checks: 0, Failed checks: 1

Check: CKV_AZURE_35: "Ensure default network access rule for Storage Accounts is set to deny"
        FAILED for resource: module.c.azurerm_storage_account.sa
        File: /modules/mod_c/main.tf
        Calling File: /main.tf
```

The resource config shows `default_action = var.default_action` — the variable reference was never resolved.

## Root cause

In `TerraformLocalGraph._should_add_edge()`, the second condition uses a loose path-only comparison (`self.get_abspath(vertex.source_module_object.path) == self.get_abspath(module_node.path)`) to decide which output vertex to connect an edge to. When two modules share the same source, their outputs live at the same path, so the edge connects to whichever output is encountered first (alphabetically by module name) rather than the correct module instance.

The fix is to replace the path comparison with `get_vertex_as_tf_module(module_node)`, which compares the full module identity (name + path + nested modules) instead of just the path.

## Elimination matrix

Each row changes one thing from the failing reproduction:

| Change                                                      | Result   |
| ----------------------------------------------------------- | -------- |
| Remove module `"a"` (the same-source sibling)               | **PASS** |
| Remove `ref` argument from module `"c"`                     | **PASS** |
| Replace `module.b.result.some_attr` with a literal string   | **PASS** |
| Rename `"a"` → `"z"` (consumer now sorts after producer)    | **PASS** |
```

---

## [bridgecrewio/checkov#7310](https://github.com/bridgecrewio/checkov/issues/7310)

- **Direct Public Web URL**: [https://github.com/bridgecrewio/checkov/issues/7310](https://github.com/bridgecrewio/checkov/issues/7310)
- **Title**: CKV_AWS_45 false positives
- **Author**: solita-mao
- **Created At**: 2025-09-23T12:29:29Z

### Verbatim Body Excerpt

```markdown
**Describe the issue**
CKV_AWS_45 "Lambda function’s environment variables expose secrets" reports findings even there are no secrets in Lambda environment. 

**Examples**
Example A: (CDK Bucket Deployment)
`{
  "Environment": {
    "Variables": {
      "AWS_CA_BUNDLE": "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem"
    }
  }
}`

Debug logs:
`2025-09-23 09:43:54,798 [MainThread  ] [DEBUG]  should_run_check CKV_AWS_45: True
2025-09-23 09:43:54,798 [MainThread  ] [DEBUG]  Running check: Ensure no hard-coded secrets exist in Lambda environment on file /tf/demoStack0668BA2D.template.json
2025-09-23 09:43:54,798 [MainThread  ] [DEBUG]  File /tf/demoStack0668BA2D.template.json, resource "AWS::Lambda::Function.CustomCDKBucketDeployment8693BB64968944B69ACFB0CB9EB8756C81C01536" check "Ensure no hard-coded secrets exist in Lambda environment" Result: {'result': <CheckResult.FAILED: 'FAILED'>, 'evaluated_keys': ['Properties/Environment/Variables/__file__']}`

EXAMPLE B: (Secrets Manager used for secrets handling)
`{
  "Environment": {
    "Variables": {
      "DB_USER": "demo",
      "DB_HOST": {
        "Fn::GetAtt": ["demoDatabaseClusterA918C4BA", "Endpoint.Address"]
      },
      "DB_NAME": "demo",
      "DB_SECRET_NAME": {
        "Fn::Join": [
          "-",
          [
            {
              "Fn::Select": [
                0,
                {
                  "Fn::Split": [
                    "-",
                    {
                      "Fn::Select": [
                        6,
                        {
                          "Fn::Split": [
                            ":",
                            {
                              "Ref": "demoDatabaseSecretB0AB457E"
                            }
                          ]
                        }
                      ]
                    }
                  ]
                }
              ]
            },
            {
              "Fn::Select": [
                1,
                {
                  "Fn::Split": [
                    "-",
                    {
                      "Fn::Select": [
                        6,
                        {
                          "Fn::Split": [
                            ":",
                            {
                              "Ref": "demoDatabaseSecretB0AB457E"
                            }
                          ]
                        }
                      ]
                    }
                  ]
                }
              ]
            }
          ]
        ]
      },
      "DB_PORT": {
        "Fn::GetAtt": ["demoDatabaseClusterA918C4BA", "Endpoint.Port"]
      }
    }
  }
}
`
Debug logs:
`2025-09-23 09:48:51,214 [MainThread  ] [DEBUG]  should_run_check CKV_AWS_45: True
2025-09-23 09:48:51,214 [MainThread  ] [DEBUG]  Running check: Ensure no hard-coded secrets exist in Lambda environment on file /tf/demoStackB73D57F6.template.json
2025-09-23 09:48:51,214 [MainThread  ] [DEBUG]  File /tf/demoStackB73D57F6.template.json, resource "AWS::Lambda::Function.demoPostgreSQLIamUserD2E888BF" check "Ensure no hard-coded secrets exist in Lambda environment" Result: {'result': <CheckResult.FAILED: 'FAILED'>, 'evaluated_keys': ['Properties/Environment/Variables/__file__']}
`


**Version (please complete the following information):**
 - Checkov Version 3.2.439 onwards

**Additional context**


```

---

## [bridgecrewio/checkov#7439](https://github.com/bridgecrewio/checkov/issues/7439)

- **Direct Public Web URL**: [https://github.com/bridgecrewio/checkov/issues/7439](https://github.com/bridgecrewio/checkov/issues/7439)
- **Title**: CKV_AZURE_26/27 false-positive behavior for Bicep
- **Author**: artecoder
- **Created At**: 2026-02-16T15:05:18Z

### Verbatim Body Excerpt

```markdown
### Issue Summary

- Check ID(s): `CKV_AZURE_26`, `CKV_AZURE_27`
- Framework: `bicep`
- Current behavior: reports `FAILED` for `Microsoft.Sql/servers/databases` even when `Microsoft.Sql/servers/databases/securityAlertPolicies` exists with valid properties.
- Expected behavior: pass when `state=Enabled`, `emailAddresses` is set, and `emailAccountAdmins=Enabled`.

### Reproduction Steps

1. Run:

```powershell
checkov -f .\AzureSqlDataBaseInstances.bicep --framework bicep --check CKV_AZURE_26,CKV_AZURE_27
```

2. Observe failed checks on the SQL database resource.
3. Run the strong validation script and observe:
   - ARM normalized scan passes `CKV_AZURE_26/27`.
   - Mandatory PowerShell validation also passes.
```

---

## [bridgecrewio/checkov#7558](https://github.com/bridgecrewio/checkov/issues/7558)

- **Direct Public Web URL**: [https://github.com/bridgecrewio/checkov/issues/7558](https://github.com/bridgecrewio/checkov/issues/7558)
- **Title**: CKV_GCP_13 false positive: fails when client_certificate_config is omitted, even though provider default is the desired value
- **Author**: grodr
- **Created At**: 2026-05-27T17:51:38Z

### Verbatim Body Excerpt

```markdown
## Describe the issue

`CKV_GCP_13` (Ensure client certificate authentication to Kubernetes Engine Clusters is disabled) fails on any `google_container_cluster` resource that does not explicitly declare `master_auth.client_certificate_config.issue_client_certificate = false`.

This is a false positive: the `google` provider defaults `issue_client_certificate` to `false`, which is exactly the desired state the check is enforcing. Modern GKE clusters that omit the `master_auth` block entirely have client certificate authentication disabled at the API level . The field has defaulted to `false` since GKE 1.12, when client-cert auth was deprecated. GKE 1.12 and all earlier versions are long out of support, so no currently-creatable GKE cluster issues client certificates by default.

The result: the check punishes the safer pattern (rely on the secure provider default) and rewards the noisier pattern (declare an empty `master_auth` block just to satisfy the scanner).

## Examples

Both clusters below have client certificate auth disabled at the GKE API level. Only the second one passes `CKV_GCP_13`.

```hcl
# FAILS CKV_GCP_13 — but client cert auth is disabled at the API level
resource "google_container_cluster" "implicit" {
  name     = "implicit"
  location = "us-central1"
}

# PASSES CKV_GCP_13
resource "google_container_cluster" "explicit" {
  name     = "explicit"
  location = "us-central1"

  master_auth {
    client_certificate_config {
      issue_client_certificate = false
    }
  }
}
```

```
$ checkov -d . --check CKV_GCP_13 --framework terraform --quiet --compact
Check: CKV_GCP_13: "Ensure client certificate authentication to Kubernetes Engine Clusters is disabled"
        FAILED for resource: google_container_cluster.implicit
        PASSED for resource: google_container_cluster.explicit
```

## Version

`checkov` 3.x (current main, file SHA `fa1ee855`).

## Root cause

[`checkov/terraform/checks/resource/gcp/GKEClientCertificateDisabled.py`](https://github.com/bridgecrewio/checkov/blob/main/checkov/terraform/checks/resource/gcp/GKEClientCertificateDisabled.py) extends `BaseResourceValueCheck` without setting `missing_block_result`, which defaults to `CheckResult.FAILED`. So an unset key is treated as a
failure rather than as the provider default.

## Suggested fix

Pass `missing_block_result=CheckResult.PASSED` to the parent constructor:

```python
from checkov.common.models.enums import CheckCategories, CheckResult
from checkov.terraform.checks.resource.base_resource_value_check import BaseResourceValueCheck


class GKEClientCertificateDisabled(BaseResourceValueCheck):
    def __init__(self):
        super().__init__(
            name="Ensure client certificate authentication to Kubernetes Engine Clusters is disabled",
            id="CKV_GCP_13",
            categories=[CheckCategories.KUBERNETES],
            supported_resources=["google_container_cluster"],
            missing_block_result=CheckResult.PASSED,
        )

    def get_inspected_key(self):
        return "master_auth/[0]/client_certificate_config/[0]/issue_client_certificate/[0]"

    def get_expected_value(self):
        return False
```

This preserves the existing failure mode when `issue_client_certificate = true` is explicitly set, while treating omission as a pass (matching the provider default).

## References

- GKE API field reference:
  https://cloud.google.com/kubernetes-engine/docs/reference/rest/v1/projects.zones.clusters#masterauth
  (`clientCertificateConfig.issueClientCertificate` defaults to `false`)
- google provider docs:
  https://registry.terraform.io/providers/hashicorp/google/latest/docs/resources/container_cluster#issue_client_certificate
- GKE 1.12 release notes — client cert auth disabled by default since  Nov 2018; GKE 1.12 and all earlier versions are long out of support (GKE supports roughly the last four minor versions), so no currently-creatable GKE cluster issues client certificates by default: https://cloud.google.com/kubernetes-engine/docs/release-notes#november_28_2018

```

---

## [bridgecrewio/checkov#6981](https://github.com/bridgecrewio/checkov/issues/6981)

- **Direct Public Web URL**: [https://github.com/bridgecrewio/checkov/issues/6981](https://github.com/bridgecrewio/checkov/issues/6981)
- **Title**: CKV_GCP_125: check too big, not documented, cumbersome to satisfy
- **Author**: pndurette
- **Created At**: 2025-01-28T21:03:23Z

### Verbatim Body Excerpt

```markdown
**Describe the issue**

[`CKV_GCP_125`](https://github.com/bridgecrewio/checkov/blob/1ce6669e718d30c42de506d0f78fb7b59e6512e0/checkov/terraform/checks/resource/gcp/GithubActionsOIDCTrustPolicy.py) has 8 possible failure cases with a very generic error ("Ensure GCP GitHub Actions OIDC trust policy is configured securely").

It just triggered for us on existing resources and it's very cumbersome to know what's up without any documentation. I have to go through the check source code line-by-line running the code in my head with my Terraform code next to it to try to see what it suddenly complains about.

Either it needs better explanation of what's being checked or it needs to be broken up in _way_ more checks.

**Examples**
N/A

**Version (please complete the following information):**
 - Checkov Version 3.2.357 (from the GitHub Actions run log)

**Additional context**
N/A

```

---

