## What and why

<!-- One paragraph: the bug/feature, and how you confirmed it. -->

## Checklist

- [ ] `python3 -m pytest tests -q` passes (add a regression test for bugs)
- [ ] `ruff check --config backends/h3csvpn/pyproject.toml backends/h3csvpn tests` clean
- [ ] `shellcheck deploy.sh iNode-VPN.sh svpn-connect.sh scripts/*` clean (if shell changed)
- [ ] `./deploy.sh --self-test` passes (if C++/install changed), or the C++ build is warning-free with `-DINODE_WERROR=ON`
- [ ] Docs updated (`README.md` / `docs/`) and a `CHANGELOG.md` entry added under the top `[Unreleased]` section
- [ ] No secrets, real hostnames/usernames, or credentials in code, tests, screenshots, or logs

## Notes

<!-- Anything reviewers should know: behaviour changes, exit codes, live-gateway validation status. -->
