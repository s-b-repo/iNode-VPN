# Security policy

## Supported versions

Only the latest release on the `main` branch receives fixes. Older tags are
not patched; upgrade with `./deploy.sh --update`.

## Reporting a vulnerability

Please report security issues **privately** where possible:

1. Prefer **GitHub Private Vulnerability Reporting** (repo → *Security* →
   *Report a vulnerability*) if it is enabled for this repository.
2. Otherwise open a **minimal** public issue saying you have a security
   report to make and asking for a private channel — do not include exploit
   details, working payloads, or real credentials in the public issue.

Please include: affected component (GUI, `h3csvpn` backend, a
`scripts/inode-*-helper`, `deploy.sh`), the version (`./deploy.sh --version`),
a description of the impact, and a minimal reproduction with dummy
hosts/credentials. Reports about the *vendor's* protocol design (as opposed
to this implementation) belong in `docs/SECURITY-FINDINGS.md` discussion and,
with the vendor, in H3C's own disclosure process.

High-value reports for this codebase: anything that lets a gateway (or a
local unprivileged user) gain code execution, bypass TLS verification/pinning
silently, corrupt credentials at rest, or inject into root-owned config via
the privileged helpers.

## Hardening already in place

See [docs/SECURITY-FINDINGS.md](docs/SECURITY-FINDINGS.md) for the audit
history (findings C1–C12) and [README.md](README.md#security) for the
user-facing guarantees (TLS on by default, pinning, hardened XML/size caps,
polkit helpers validating every argument).
