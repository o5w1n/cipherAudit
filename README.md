# cipherAudit

Command-line TLS configuration auditor. Evidence comes from SSLyze (Python API); cipherAudit's own work is
the interpretation layer: standards-referenced findings, plain-language explanations, a Configuration
Severity Score, and nginx/Apache remediation. See `PRD.md` and `TRD.md` (the direction-change note of
19 Oct 2026 supersedes parts of both).

Only scan systems you own or have written permission to test.

## Setup

```
uv venv --python 3.13
uv pip sync requirements-dev.lock
uv pip install --no-deps -e .
```

Dependencies are pinned with hashes in `requirements.lock` / `requirements-dev.lock`. Regenerate after
changing `pyproject.toml`:

```
uv pip compile pyproject.toml --universal --python-version 3.13 --generate-hashes -o requirements.lock
uv pip compile pyproject.toml --extra dev --universal --python-version 3.13 --generate-hashes -o requirements-dev.lock
```

## Usage

```
cipheraudit scan example.com
cipheraudit scan example.com:8443 --json report.json --html report.html -v
cipheraudit scan host --i-have-permission                  # scripted; recorded in the report
cipheraudit scan internal.host --allow-private --ca-bundle internal-ca.pem
```

One target per scan; lists and CIDR ranges are refused. The target is resolved once and the IP pinned.
Private, loopback, link-local and CGNAT addresses are refused unless `--allow-private` is given.

Exit codes: 0 scan completed, 1 scan error, 2 not authorized, 3 target unreachable or not TLS, 4 target refused.

## Test lab

Scenarios run on an internal Docker network with no internet route and no published ports; the scanner
runs inside it. Expected results per scenario are pre-registered in `lab/manifests/`.

```
docker compose -f lab/docker-compose.yml up -d --build
docker compose -f lab/docker-compose.yml run --rm scanner scan s03 --i-have-permission --allow-private --ca-bundle /pki/ca.pem
docker compose -f lab/docker-compose.yml run --rm labtest      # live tests (pytest -m lab) inside the lab network
docker compose -f lab/docker-compose.yml down -v
```

From Git Bash, set `MSYS_NO_PATHCONV=1` so `/pki/ca.pem` is not rewritten to a Windows path.

## Development

```
pytest
ruff check src tests tools && mypy src
```

## License

AGPL-3.0-or-later (SSLyze is AGPL). See `LICENSE`.
