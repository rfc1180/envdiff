# envdiff

[![CI](https://github.com/rfc1180/envdiff/actions/workflows/ci.yml/badge.svg)](https://github.com/rfc1180/envdiff/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Safely diff two `.env` files across `dev`, `staging`, and `prod` **without ever printing secret values**.

## Why

Running `diff .env.dev .env.prod` dumps API keys, database passwords, and JWT secrets straight into terminal history, CI logs, or screen shares. `envdiff` compares `.env` files by key presence and SHA-256 value hashes—never printing raw secrets, even when `--show-non-secrets` is enabled.

## Install

```bash
# Try instantly without installing (requires uv)
uvx --from git+https://github.com/rfc1180/envdiff.git envdiff --help

# Or install permanently
pip install git+https://github.com/rfc1180/envdiff.git@v0.1.0
```

Zero runtime dependencies. Requires Python 3.9+.

## Usage

```bash
# Compare dev and prod safely (hashes only, zero raw values)
envdiff .env.dev .env.prod

# Fail CI if any key is missing, extra, or changed
envdiff .env.example .env.prod --strict

# Ignore local-only keys and print JSON for automation
envdiff .env.dev .env.staging --ignore-key 'LOCAL_*' --ignore-key 'DEBUG' --json

# Show values for non-sensitive settings (APP_ENV, PORT), while still redacting secrets
envdiff .env.dev .env.prod --show-non-secrets
```

## Options

| Flag | Description |
| --- | --- |
| `left` | Baseline `.env` file path |
| `right` | Target `.env` file path |
| `--json` | Emit machine-readable JSON report |
| `--strict` | Exit with code `1` if any difference exists |
| `--ignore-key GLOB` | Ignore keys matching glob pattern (repeatable) |
| `--show-non-secrets` | Show raw values only for keys/values not classified as sensitive |
| `--version` | Print installed version |

## Related

- [envguard](https://github.com/rfc1180/envguard) — `.env` validator, secret-leak catcher & template generator
- [dockaudit](https://github.com/rfc1180/dockaudit) — offline security & bloat linter for Dockerfile and Compose

## License

MIT
