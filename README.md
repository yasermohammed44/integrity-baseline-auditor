# Integrity Baseline Auditor v2

**Verify that a deployed directory still matches a trusted release.** This offline Python CLI records SHA-256 hashes and POSIX mode bits, reports drift as JSON, and can authenticate the baseline using HMAC-SHA-256. It does not modify the files it audits.

| Capability | What it checks |
|---|---|
| File integrity | Added, missing, content-changed and permission-changed files |
| Baseline authentication | A missing or incorrect key, a modified manifest, or an unsigned downgrade in keyed mode causes an error |
| Release gate | `--fail-on` selects which drift categories block CI, without hiding other findings |
| Safer traversal | Descriptor-relative reads reject symlinks and special files; a detected file change during scanning is an error |

## Run the demo

Use Linux (or WSL on Windows) with Python 3.10+. No third-party packages are required. Run these commands from the repository root:

```sh
cd integrity-baseline-auditor-v2/integrity-baseline-auditor
work=$(mktemp -d)
umask 077
mkdir "$work/release"
printf 'mode=demo\n' > "$work/release/settings.conf"
python3 -c 'import secrets,sys; sys.stdout.buffer.write(secrets.token_bytes(32))' > "$work/demo.key"
python3 audit.py snapshot "$work/release" "$work/baseline.json" --key-file "$work/demo.key"
python3 audit.py verify "$work/release" "$work/baseline.json" --key-file "$work/demo.key"
printf 'mode=changed\n' > "$work/release/settings.conf"
python3 audit.py verify "$work/release" "$work/baseline.json" --key-file "$work/demo.key" --fail-on content
```

The first verification reports `clean` and exits **0**. The last reports `drift`, increments `summary.content`, and exits **1**. A malformed baseline, missing or incorrect key, or incomplete scan exits **2**. With no `--fail-on` flags, any drift fails verification. Repeat the flag to select several categories. Always check the JSON `status` to distinguish clean from reported-but-allowed drift.

## Trust model

Keep the 32-byte binary key and the baseline outside the audited directory. Never commit a key. In CI, give the verification job a protected key file. A key holder can both verify and forge a baseline, so this is **shared-key authentication, not a digital signature**. It does not provide freshness or prevent replay of an older valid baseline. Generate a baseline only from a trusted, quiescent release. Existing v1 manifests remain readable without a key; generate a fresh v2 baseline to adopt authenticated mode.

The tool is not an atomic filesystem snapshot. It does not inventory ownership, directory permissions, hard-link topology or extended attributes. It does not follow intentionally deployed symlinks.

## Tests

```sh
cd integrity-baseline-auditor-v2/integrity-baseline-auditor
python3 -B -m unittest -v
```

The CLI tests cover clean runs, all four drift categories, unsafe paths, symlinks, no-overwrite behavior, authenticated round trips, tampering, wrong and missing keys, rejecting unsigned manifests in authenticated mode, and drift policy behavior.

Original AI-assisted portfolio project. The demo uses synthetic files and a disposable key.

## Repository layout

```text
LICENSE
README.md
integrity-baseline-auditor-v2/
  integrity-baseline-auditor/
    audit.py       Snapshot and verification CLI
    test_audit.py  CLI integration tests
```

## License

Released under the **MIT License**. See [LICENSE](LICENSE).
