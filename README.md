# Sophos Glass-Box Terminal (`sophos-terminal`)

Zero-backend, static GitHub Pages audit terminal for [`SaiStyles/Sophos-Live-Ledger`](https://github.com/SaiStyles/Sophos-Live-Ledger).

## Architecture & Security Guarantees
- **Separate repository:** Never writes UI or build commits back to `Sophos-Live-Ledger/main` (zero collision with 6×/day live systemd commit/settle pushes).
- **Hard verification gate:** `scripts/build_ledger.py` executes the canonical `python3 verify.py` (OpenSSL 3 + 4 hardcoded public TSA roots) before compiling a single static `site/data/ledger.json` (`~30–100 KB` gzipped at Day 90).
- **Zero pre-gate signal leakage:** Only reads Git-tracked files (`git ls-files`); untracked local pre-settlement `reveals/` are strictly ignored.
- **Zero browser GitHub REST API calls:** All raw downloads and live browser WebCrypto SHA-256 verification hit immutable `raw.githubusercontent.com/SaiStyles/Sophos-Live-Ledger/<HEAD_SHA>/...` URLs.
- **Cryptographic honesty:** Browser WebCrypto verifies SHA-256 hash chains and salted reveals locally; full zero-trust X.509/CMS TSA root verification is backed by GitHub Actions CI logs and a one-line local `python3 verify.py` command.

## Local Build & Preview
```bash
python3 scripts/build_ledger.py --ledger-dir ../Sophos/live_ledger --out site/data/ledger.json
python3 -m http.server 8765 --directory site
```

## GitHub Pages Deployment (When Ready to Publish)
1. Push this repo to `SaiStyles/sophos-terminal` and enable **Settings → Pages → Source: GitHub Actions**.
2. Deploy triggers automatically on `push`, `workflow_dispatch`, aligned UTC schedules, or optional `repository_dispatch` (`ledger-updated`).
