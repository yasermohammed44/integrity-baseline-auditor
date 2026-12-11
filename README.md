# Access Policy Audit v2

**Find risky access changes and trace them back to the roles that granted them.** Access Policy Audit is an offline Python CLI that compares two role-based access snapshots. It produces a machine-readable audit and a shareable HTML report without connecting to a cloud provider or changing permissions.

## What it does

| Feature | What you get |
| --- | --- |
| Role inheritance | Effective permissions across multi-level role graphs, with cycle detection |
| Grant explanations | One shortest path from each granting assigned role to a role that declares the permission |
| Baseline comparison | Grants and revocations by subject, plus new, resolved, and persisting findings |
| Release gate | A nonzero exit code for findings at or above a chosen severity, optionally limited to new findings |
| Offline reporting | Deterministic JSON and a self-contained HTML report |

## Quick start

From the repository root, enter the project folder and run the commands below with **Python 3.10+**. No third-party packages are required.

```sh
cd access-policy-audit-v2
python audit.py examples/current.json --baseline examples/baseline.json
python audit.py examples/current.json --baseline examples/baseline.json --format html > audit-report.html
python -m unittest -v
```

Open the generated `audit-report.html` in a browser, or download and open the included [demo report](access-policy-audit-v2/examples/demo-report.html). The synthetic example flags a broad wildcard grant, an unexpected publish permission, and a missing required permission. It also shows what changed for each affected subject.

## Use as a release check

```sh
python audit.py examples/current.json --baseline examples/baseline.json --fail-on-regressions --min-severity high
```

The demo exits **1** because the baseline comparison detects a newly introduced high-severity finding. Use `--fail-on-findings` instead to check all current findings. The severity threshold affects the exit code, not which findings appear in the report.

| Exit code | Meaning |
| --- | --- |
| `0` | Valid report. The selected gate passed, or no gate was requested. |
| `1` | Valid report. The selected gate found a blocking issue. |
| `2` | Invalid input or CLI options. Check stderr. |

## How it works

Each snapshot defines `roles` with direct permissions and parent roles, and `subjects` with assigned roles, allowed permissions, and required permissions. See the [baseline](access-policy-audit-v2/examples/baseline.json) and [current snapshot](access-policy-audit-v2/examples/current.json) for complete examples.

1. A topological traversal propagates grants and detects inheritance cycles.
2. A cached breadth-first search reconstructs shortest grant paths. Sorted traversal keeps tie-breaking and output deterministic.
3. Findings are matched by **subject, finding type, and permission**. A finding can be new even if the grant already existed, such as when a change to the allowlist makes it noncompliant.

This is an additive role model, not a simulator for provider-specific deny rules, resource scopes, conditional access, or wildcard precedence. It flags wildcards such as `secrets:*` without expanding them. Review reports before sharing: real snapshots may expose subject and role names.

## Repository layout

```text
LICENSE                         MIT License
README.md                       Project overview and usage
access-policy-audit-v2/
  audit.py                      CLI, validation, analysis, reports
  tests.py                      CLI integration tests
  examples/
    baseline.json               Synthetic baseline
    current.json                Synthetic snapshot to audit
    demo-report.html            Pre-generated HTML report
```

Original AI-assisted portfolio project. All included examples use synthetic data.

## License

Released under the **MIT License**. See [LICENSE](LICENSE).
