<div align="center">
  <img src="./assets/banner.svg" alt="Sophos Glass-Box Terminal" width="100%" />

  <br /><br />

  <a href="https://saistyles.github.io/sophos-terminal/">
    <img src="https://img.shields.io/badge/Open_Live_Terminal-saistyles.github.io-22c55e?style=for-the-badge&logo=githubpages&logoColor=white" alt="Open Live Terminal" />
  </a>
  <a href="https://github.com/SaiStyles/Sophos-Live-Ledger">
    <img src="https://img.shields.io/badge/Audit_Ledger-Sophos--Live--Ledger-0ea5e9?style=for-the-badge&logo=github&logoColor=white" alt="Audit Ledger Repo" />
  </a>

  <br />

  <a href="https://github.com/SaiStyles/sophos-terminal/actions/workflows/deploy.yml">
    <img src="https://github.com/SaiStyles/sophos-terminal/actions/workflows/deploy.yml/badge.svg?branch=main" alt="Deploy Status" />
  </a>
  <img src="https://img.shields.io/badge/Runtime-Static_HTML%2FCSS%2FJS-6366f1?style=flat-square" alt="Static HTML CSS JS" />
  <img src="https://img.shields.io/badge/Build_Gate-OpenSSL_3_verify.py-10b981?style=flat-square" alt="OpenSSL 3 Build Gate" />
  <img src="https://img.shields.io/badge/Browser_Check-WebCrypto_SHA--256-f59e0b?style=flat-square" alt="Browser WebCrypto" />
</div>

<br />

`sophos-terminal` is the read-only GitHub Pages viewer for [`SaiStyles/Sophos-Live-Ledger`](https://github.com/SaiStyles/Sophos-Live-Ledger). It tracks a live 91-day forward record for US wholesale power strategies (CAISO 4h physical battery storage and NYISO hedged virtual spreads) and lets anyone inspect daily P&L, Oracle capture, and pre-gate SHA-256 commitments directly in the browser.

This repository stays separate from `Sophos-Live-Ledger` on purpose. UI updates and site rebuilds never write commits into the live trading ledger, so daily automated commit and settlement jobs cannot collide with frontend deploys.

> [!IMPORTANT]
> Every deploy compiles strictly from a clean `git archive HEAD` export of `Sophos-Live-Ledger` and aborts if `python3 verify.py` fails. Local untracked files and pre-settlement sealed bids are never included in the build.

## How the build and verification pipeline works

```mermaid
flowchart LR
    A["Sophos-Live-Ledger<br/>(public main HEAD)"] -->|anonymous depth-1 clone| B["git archive HEAD<br/>(isolated temp dir)"]
    B -->|hard gate| C["python3 verify.py<br/>OpenSSL 3 + 4 pinned TSAs"]
    C -->|PASS only| D["scripts/build_ledger.py<br/>compiles site/data/ledger.json"]
    D --> E["GitHub Pages<br/>saistyles.github.io/sophos-terminal"]
    E -->|on-click WebCrypto| F["Live SHA-256 check against<br/>raw.githubusercontent.com (pinned HEAD)"]

    style A fill:#0f2537,stroke:#38bdf8,color:#e0f2fe
    style B fill:#162032,stroke:#64748b,color:#e2e8f0
    style C fill:#0c261d,stroke:#22c55e,color:#dcfce7
    style D fill:#1e1b38,stroke:#818cf8,color:#e0e7ff
    style E fill:#0d281f,stroke:#10b981,color:#d1fae5
    style F fill:#2a1f0d,stroke:#f59e0b,color:#fef3c7
```

## What runs in the browser vs. offline

Browsers cannot natively verify X.509 CMS Timestamp Authority chains, so the terminal splits verification cleanly across two layers:

| Layer | What it verifies | Source of truth |
| :--- | :--- | :--- |
| **Browser WebCrypto (click any day)** | `SHA-256(commit.json)`, live `prev_hash` linkage back to `prereg.json` (`H0`) or day `i-1`, calendar contiguity (`delta = 1d`), commit metadata parity, and salted `bids.csv` reveal hashes. | Immutable `raw.githubusercontent.com/SaiStyles/Sophos-Live-Ledger/<40-hex-HEAD>/...` fetches (zero GitHub REST API calls). |
| **Build gate & offline CLI (`python3 verify.py`)** | Full OpenSSL 3 CMS signature verification against 4 hardcoded public TSA roots (`DigiCert`, `Sectigo`, `GitHub`, `Sigstore`), pre-gate timestamp margins, `H0`-bound operational addenda, and strict CSV reveal schemas. | Local `git clone` of [`SaiStyles/Sophos-Live-Ledger`](https://github.com/SaiStyles/Sophos-Live-Ledger) and GitHub Actions CI logs. |

## Security design

- Content Security Policy locks browser fetches to `'self'` and `https://raw.githubusercontent.com`, with inline scripts disabled and `base-uri 'none'`.
- All WebCrypto verification URLs are checked against the exact 40-character ledger `HEAD` SHA before fetching, and every salt file is parsed strictly as 64 hex characters.
- GitHub Actions runs with top-level `contents: read`, scopes `pages: write` and `id-token: write` only to the final deploy job, and pins all third-party actions to full 40-character commit SHAs.

## Local build and preview

You need Python 3 and OpenSSL 3 on your `PATH`, plus a local clone of `Sophos-Live-Ledger`:

```bash
python3 scripts/build_ledger.py --ledger-dir ../Sophos/live_ledger --out site/data/ledger.json
python3 -m http.server 8765 --bind 127.0.0.1 --directory site
```

Open `http://127.0.0.1:8765/` in your browser. Run the compiler tests with:

```bash
pytest -v tests/test_build_ledger.py
```

## Automated refreshes

[`.github/workflows/deploy.yml`](.github/workflows/deploy.yml) rebuilds and deploys the site automatically on:

- pushes to `main` and manual `workflow_dispatch` runs,
- four daily UTC cron schedules (`07:05`, `10:15`, `18:30`, `22:45` UTC) timed right after live NYISO and CAISO commits and settlements,
- optional `repository_dispatch` (`ledger-updated`) events from `Sophos-Live-Ledger`.

## Repository layout

<details>
<summary>View files in this repository</summary>

```text
sophos-terminal/
├── .github/workflows/deploy.yml   # Anonymous ledger clone, verify.py gate, GitHub Pages deploy
├── assets/banner.svg              # README header graphic
├── scripts/build_ledger.py        # Fail-closed HEAD archive compiler -> site/data/ledger.json
├── site/
│   ├── index.html                 # Strict-CSP static dashboard shell
│   ├── app.js                     # Charts, tables, Day Audit Drawer, anchored WebCrypto verifier
│   ├── styles.css                 # Terminal styling and responsive layout
│   └── data/ledger.json           # Generated static snapshot (~60 KB)
└── tests/test_build_ledger.py     # HEAD isolation and fail-closed regression tests
```

</details>
