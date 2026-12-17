# Contributing

Thanks for helping improve this interoperable iNode client. This page is the
short version; the full build/install guide is
[docs/INSTALL.md](docs/INSTALL.md).

## Setup

```bash
git clone https://github.com/s-b-repo/iNode-VPN.git
cd iNode-VPN
./deploy.sh --local        # portable build in ./bin (no root), or ./deploy.sh for system-wide
python3 -m pip install defusedxml cryptography pytest ruff  # backend tests/lint
```

**Checkout path caveat:** do not build from a path containing `(`, `)` or
`#` (e.g. a browser-downloaded `iNode-VPN-main (1)` folder) — CMake's
generated RCC/rules cannot handle it under either Make or Ninja.
`deploy.sh` now detects this and tells you; move or symlink the folder to a
plain path such as `~/src/iNode-VPN`.

## Checks before opening a PR

All of these run in CI (`.github/workflows/ci.yml`); run them locally first:

```bash
python3 -m pytest tests -q
ruff check --config backends/h3csvpn/pyproject.toml backends/h3csvpn tests
shellcheck deploy.sh iNode-VPN.sh svpn-connect.sh scripts/*   # if you touched shell
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DINODE_WERROR=ON
cmake --build build -j"$(nproc)"
./deploy.sh --self-test    # binary + backend import + shell syntax + perms
```

Notes:

- **New behaviours need tests** in `tests/` — especially anything parsing
  untrusted gateway input (HTTP framing, XML, frames, BMP, netconfig).
  Regression tests for fixed bugs are how the fixes in `CHANGELOG.md` stay fixed.
- **Docs:** update `README.md`/`docs/` in the same PR when behaviour,
  flags, exit codes, or messages change, and add a `CHANGELOG.md` entry
  under the top `[Unreleased]` section.
- **No secrets in contributions:** use `example.com`, fake users, and dummy
  pins/keys in tests, docs, and screenshots.

## Reporting bugs

Use the bug-report template (it asks for `--version`/`--doctor` output).
Check [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md) first — it maps
every message the client can print to its cause and fix.

## Security issues

See [SECURITY.md](SECURITY.md). In short: do not open a public issue with
exploit details for credential/root-helper issues.

## Code conventions

- **Python backend** (`backends/h3csvpn/`): stdlib-only core (Python 3.9+);
  `defusedxml`/`cryptography` are optional extras. Ruff rules live in
  `backends/h3csvpn/pyproject.toml` (`E`, `F`, `W`, `B`). Gateway-supplied
  data is untrusted: keep the size caps in `constants.py` and prefer
  raising `ValueError`/`HTTPError` with a clear message over tracebacks.
- **C++:** C++20, Qt6/KF6-consistent style; the tree builds warning-free
  under `-Wall -Wextra -Werror` (`-DINODE_WERROR=ON`).
- **Shell:** `set -euo pipefail`, quote expansions, prefer
  `if cmd; then ... else ... fi` over `cmd && a || b` chains.
- **Privileged helpers** (`scripts/inode-*-helper`): validate every
  argument as untrusted (they run as root via polkit); never interpolate
  user/gateway text into a shell command, a config file, or `argv` secrets.
