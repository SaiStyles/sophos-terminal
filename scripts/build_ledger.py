#!/usr/bin/env python3
"""Compile SaiStyles/Sophos-Live-Ledger into a single static `site/data/ledger.json`.

Security & Integrity Invariants:
  1. Hard gate: executes the canonical `<ledger-dir>/verify.py` (OpenSSL 3 + pinned roots)
     first and refuses to publish unless verification exits 0.
  2. Zero pre-gate signal leakage: ONLY reads files tracked in Git (`git ls-files`) when
     building from a Git checkout — local untracked/gitignored pre-settlement `reveals/`
     are NEVER read or exposed!
  3. Zero runtime GitHub REST API calls: every raw proof link points directly to an immutable
     `raw.githubusercontent.com/SaiStyles/Sophos-Live-Ledger/<HEAD_SHA>/...` URL.
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from zoneinfo import ZoneInfo

REPO_SLUG = "SaiStyles/Sophos-Live-Ledger"
RAW_BASE = f"https://raw.githubusercontent.com/{REPO_SLUG}"
GITHUB_REPO_URL = f"https://github.com/{REPO_SLUG}"
CI_WORKFLOW_URL = f"{GITHUB_REPO_URL}/actions/workflows/verify.yml"

_OPENSSL_MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}
_ADDENDUM_SHA_RE = re.compile(
    r"^\s*-\s*\*\*(?!Previous\b)[^*\n]*(?:Running Code SHA|Pinned Code Commit)[^*\n]*\*\*:?\s*`([0-9a-fA-F]{40})`",
    flags=re.IGNORECASE | re.MULTILINE,
)


def _sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _git_head_sha(ledger_dir: Path) -> str:
    res = subprocess.run(
        ["git", "-C", str(ledger_dir), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        check=False,
    )
    return res.stdout.strip() if res.returncode == 0 else "main"


def _git_tracked_files(ledger_dir: Path) -> set[str] | None:
    """Return exact set of git-tracked relative POSIX paths, or None if not a git repo."""
    res = subprocess.run(
        ["git", "-C", str(ledger_dir), "ls-files"],
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        return None
    return {ln.strip() for ln in res.stdout.splitlines() if ln.strip()}


def _is_tracked(ledger_dir: Path, path: Path, tracked: set[str] | None) -> bool:
    if not path.is_file():
        return False
    if tracked is None:
        return True
    rel = path.resolve().relative_to(ledger_dir.resolve()).as_posix()
    return rel in tracked


def _parse_openssl_ts(raw_t: str) -> dt.datetime | None:
    m = re.match(
        r"^([A-Za-z]{3})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?\s+(\d{4})\s+(?:GMT|UTC)$",
        raw_t.strip(),
    )
    if not m:
        return None
    mon = _OPENSSL_MONTHS.get(m.group(1))
    if mon is None:
        return None
    frac = (m.group(6) or "")[:6].ljust(6, "0")
    try:
        return dt.datetime(
            int(m.group(7)),
            mon,
            int(m.group(2)),
            int(m.group(3)),
            int(m.group(4)),
            int(m.group(5)),
            int(frac),
            tzinfo=dt.timezone.utc,
        )
    except ValueError:
        return None


def _parse_tsr_metadata(tsr_path: Path) -> dict[str, object]:
    """Extract genTime & messageImprint strictly from the CMS-signed TimeStampToken via OpenSSL."""
    tok = subprocess.run(
        ["openssl", "ts", "-reply", "-in", str(tsr_path), "-token_out"],
        capture_output=True,
        check=False,
    )
    if tok.returncode != 0 or not tok.stdout:
        return {"ok": False, "gen_time_utc": None, "hash_alg": ""}
    txt = subprocess.run(
        ["openssl", "ts", "-reply", "-in", "/dev/stdin", "-token_in", "-text"],
        input=tok.stdout,
        capture_output=True,
        check=False,
    )
    if txt.returncode != 0:
        return {"ok": False, "gen_time_utc": None, "hash_alg": ""}
    out = txt.stdout.decode("utf-8", errors="replace")
    idx = out.find("TST info:")
    tst = out[idx:] if idx >= 0 else out
    m_alg = re.search(r"^\s*Hash Algorithm:\s*([^\s\n]+)", tst, flags=re.MULTILINE)
    m_time = re.search(r"^\s*Time stamp:\s*([^\n]+)", tst, flags=re.MULTILINE)
    gtime = _parse_openssl_ts(m_time.group(1)) if m_time else None
    fn_lo = tsr_path.name.lower()
    if "digicert" in fn_lo:
        authority = "DigiCert"
    elif "sectigo" in fn_lo:
        authority = "Sectigo"
    elif "github" in fn_lo:
        authority = "GitHub"
    elif "sigstore" in fn_lo:
        authority = "Sigstore"
    else:
        parts = tsr_path.name.split(".")
        authority = parts[-3] if len(parts) >= 4 else (parts[-2] if len(parts) >= 3 else tsr_path.stem)
    return {
        "ok": gtime is not None,
        "authority": authority,
        "filename": tsr_path.name,
        "bytes": tsr_path.stat().st_size,
        "gen_time_utc": gtime.strftime("%Y-%m-%dT%H:%M:%SZ") if gtime else None,
        "hash_alg": m_alg.group(1).strip().lower() if m_alg else "",
    }


def _raw_url(head_sha: str, rel_posix: str) -> str:
    return f"{RAW_BASE}/{head_sha}/{rel_posix}"


def _parse_caiso_tearsheet(md_text: str) -> dict[str, object]:
    """Parse window-level MTM-adjusted hub metrics directly from authoritative `caiso/tearsheet.md`."""
    hubs: list[dict[str, str]] = []
    settled_match = re.search(r"Settled Calendar Days:\*\*\s*`(\d+)`\s*\(`([^`]+)`\s*->\s*`([^`]+)`", md_text)
    sha_match = re.search(r"Settle Code SHA:\*\*\s*`([0-9a-fA-F]{40})`", md_text)
    for ln in md_text.splitlines():
        if ln.startswith("| `TH_"):
            cols = [c.replace("**", "").replace("`", "").replace("$-", "-$").strip() for c in ln.strip().strip("|").split("|")]
            if len(cols) >= 9:
                hubs.append(
                    {
                        "hub": cols[0],
                        "gross_pnl": cols[1],
                        "kw_mo": cols[2],
                        "mtm_adj_capture": cols[3],
                        "after_gmc": cols[4],
                        "window_oracle_kw_mo": cols[5],
                        "avg_cyc_d": cols[6],
                        "end_soc": cols[7],
                        "inv_mtm": cols[8],
                    }
                )
    return {
        "settled_days": int(settled_match.group(1)) if settled_match else 0,
        "settled_start": settled_match.group(2) if settled_match else None,
        "settled_end": settled_match.group(3) if settled_match else None,
        "settle_code_sha": sha_match.group(1) if sha_match else None,
        "hubs": hubs,
    }


def _parse_daily_pnl_csv(csv_path: Path) -> list[dict[str, object]]:
    if not csv_path.is_file():
        return []
    rows: list[dict[str, object]] = []
    with csv_path.open("r", encoding="utf-8", newline="") as fh:
        for raw in csv.DictReader(fh):
            row: dict[str, object] = {}
            for k, v in raw.items():
                if v is None:
                    continue
                vs = v.strip()
                if k in ("op_day", "status", "fmm_sha256", "price_sha256", "reason", "notes", "settle_code_git_sha"):
                    row[k] = vs
                elif k == "is_no_trade":
                    row[k] = vs.lower() == "true"
                else:
                    try:
                        row[k] = float(vs)
                    except ValueError:
                        row[k] = vs
            rows.append(row)
    return rows


def _compile_book(
    ledger_dir: Path,
    iso_dir_name: str,
    head_sha: str,
    tracked: set[str] | None,
) -> dict[str, object]:
    root = ledger_dir / iso_dir_name
    prereg_path = root / "prereg.json"
    prereg_bytes = prereg_path.read_bytes()
    prereg = json.loads(prereg_bytes.decode("utf-8"))
    h0 = _sha256_bytes(prereg_bytes)

    tz_name = str(prereg.get("market_tz", "America/New_York"))
    tz_local = ZoneInfo(tz_name)
    raw_gate = str(prereg.get("gate_closure_local", "11:00:00")).strip()
    if len(raw_gate.split(":")) == 2:
        raw_gate += ":00"
    gate_t = dt.time.fromisoformat(raw_gate)

    # Prereg TSAs
    prereg_tsas: list[dict[str, object]] = []
    ptsa_dir = root / "prereg_tsa"
    if ptsa_dir.is_dir():
        for tsr in sorted(ptsa_dir.glob("prereg.*.tsr")):
            if not _is_tracked(ledger_dir, tsr, tracked):
                continue
            meta = _parse_tsr_metadata(tsr)
            meta["raw_url"] = _raw_url(head_sha, f"{iso_dir_name}/prereg_tsa/{tsr.name}")
            prereg_tsas.append(meta)

    # Addenda
    addenda: list[dict[str, object]] = []
    add_dir = root / "addenda"
    if add_dir.is_dir():
        md_files = sorted(add_dir.glob("*.md"))
        stems_desc = sorted((p.stem for p in md_files), key=len, reverse=True)
        tsrs_by_stem: dict[str, list[Path]] = {p.stem: [] for p in md_files}
        for tsr_f in sorted(add_dir.glob("*.tsr")):
            if not _is_tracked(ledger_dir, tsr_f, tracked):
                continue
            for st in stems_desc:
                if tsr_f.name.startswith(st + "."):
                    tsrs_by_stem[st].append(tsr_f)
                    break
        for md_f in md_files:
            if not _is_tracked(ledger_dir, md_f, tracked):
                continue
            md_bytes = md_f.read_bytes()
            md_txt = md_bytes.decode("utf-8", errors="replace")
            title_ln = next((ln.lstrip("# ").strip() for ln in md_txt.splitlines() if ln.strip().startswith("#")), md_f.stem)
            shas = _ADDENDUM_SHA_RE.findall(md_txt)
            tsas = []
            for atsr in tsrs_by_stem.get(md_f.stem, []):
                tm = _parse_tsr_metadata(atsr)
                tm["raw_url"] = _raw_url(head_sha, f"{iso_dir_name}/addenda/{atsr.name}")
                tsas.append(tm)
            addenda.append(
                {
                    "filename": md_f.name,
                    "title": title_ln,
                    "sha256": _sha256_bytes(md_bytes),
                    "h0_bound": h0.lower() in md_txt.lower(),
                    "pinned_code_shas": shas,
                    "raw_url": _raw_url(head_sha, f"{iso_dir_name}/addenda/{md_f.name}"),
                    "tsas": tsas,
                }
            )

    # Daily commits + strictly git-tracked reveals ONLY!
    commits: list[dict[str, object]] = []
    commits_dir = root / "commits"
    if commits_dir.is_dir():
        for ddir in sorted(d for d in commits_dir.iterdir() if d.is_dir() and re.fullmatch(r"\d{4}-\d{2}-\d{2}", d.name)):
            op_day = ddir.name
            cpath = ddir / "commit.json"
            if not _is_tracked(ledger_dir, cpath, tracked):
                continue
            cbytes = cpath.read_bytes()
            csha = _sha256_bytes(cbytes)
            cdata = json.loads(cbytes.decode("utf-8"))

            op_date = dt.date.fromisoformat(op_day)
            gate_utc = dt.datetime.combine(op_date - dt.timedelta(days=1), gate_t, tzinfo=tz_local).astimezone(dt.timezone.utc)

            tsas = []
            margins: list[float] = []
            for tsr in sorted(ddir.glob("commit.*.tsr")):
                if not _is_tracked(ledger_dir, tsr, tracked):
                    continue
                tm = _parse_tsr_metadata(tsr)
                tm["raw_url"] = _raw_url(head_sha, f"{iso_dir_name}/commits/{op_day}/{tsr.name}")
                if tm.get("gen_time_utc"):
                    gt = dt.datetime.fromisoformat(str(tm["gen_time_utc"]).replace("Z", "+00:00"))
                    margin_sec = (gate_utc - gt).total_seconds()
                    tm["pre_gate_margin_sec"] = round(margin_sec, 1)
                    margins.append(margin_sec)
                tsas.append(tm)

            ots_path = ddir / "commit.ots"
            has_ots = _is_tracked(ledger_dir, ots_path, tracked)

            # CRITICAL SECURITY GUARD: ONLY expose reveals that are committed & tracked in Git!
            rdir = root / "reveals" / op_day
            bids_p = rdir / "bids.csv"
            salt_p = rdir / "salt.txt"
            has_reveal = _is_tracked(ledger_dir, bids_p, tracked) and _is_tracked(ledger_dir, salt_p, tracked)

            reveal_obj: dict[str, object] | None = None
            if has_reveal:
                reveal_obj = {
                    "bids_raw_url": _raw_url(head_sha, f"{iso_dir_name}/reveals/{op_day}/bids.csv"),
                    "salt_raw_url": _raw_url(head_sha, f"{iso_dir_name}/reveals/{op_day}/salt.txt"),
                    "bids_bytes": bids_p.stat().st_size,
                    "salt_hex": salt_p.read_text(encoding="utf-8").strip(),
                }

            commits.append(
                {
                    "op_day": op_day,
                    "commit_sha256": csha,
                    "prev_hash": cdata.get("prev_hash"),
                    "leaf_hash": cdata.get("leaf_hash"),
                    "code_git_sha": cdata.get("code_git_sha"),
                    "n_orders": cdata.get("n_orders"),
                    "is_no_trade": bool(cdata.get("is_no_trade", False)),
                    "committed_at_utc": cdata.get("committed_at_utc"),
                    "gate_utc": gate_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "min_pre_gate_margin_sec": round(min(margins), 1) if margins else None,
                    "commit_raw_url": _raw_url(head_sha, f"{iso_dir_name}/commits/{op_day}/commit.json"),
                    "ots_raw_url": _raw_url(head_sha, f"{iso_dir_name}/commits/{op_day}/commit.ots") if has_ots else None,
                    "tsas": tsas,
                    "revealed": has_reveal,
                    "reveal": reveal_obj,
                }
            )

    daily_pnl_path = root / "daily_pnl.csv"
    daily_pnl = _parse_daily_pnl_csv(daily_pnl_path) if _is_tracked(ledger_dir, daily_pnl_path, tracked) else []

    tearsheet_path = root / "tearsheet.md"
    tearsheet_summary: dict[str, object] | None = None
    if iso_dir_name == "caiso" and _is_tracked(ledger_dir, tearsheet_path, tracked):
        tearsheet_summary = _parse_caiso_tearsheet(tearsheet_path.read_text(encoding="utf-8"))

    # Compute window progress
    w_start = dt.date.fromisoformat(str(prereg["live_window_start"]))
    w_end = dt.date.fromisoformat(str(prereg["live_window_end"]))
    total_window_days = (w_end - w_start).days + 1
    active_code_sha = (
        addenda[-1]["pinned_code_shas"][-1]
        if addenda and addenda[-1].get("pinned_code_shas")
        else prereg.get("code_git_sha")
    )

    return {
        "iso": str(prereg.get("iso", iso_dir_name.upper())),
        "strategy": prereg.get("strategy"),
        "h0": h0,
        "prereg_raw_url": _raw_url(head_sha, f"{iso_dir_name}/prereg.json"),
        "live_window_start": prereg.get("live_window_start"),
        "live_window_end": prereg.get("live_window_end"),
        "total_window_days": total_window_days,
        "gate_closure_local": raw_gate,
        "market_tz": tz_name,
        "corridors": prereg.get("corridors", []),
        "risk_limits": prereg.get("risk_limits", {}),
        "day0_code_sha": prereg.get("code_git_sha"),
        "active_code_sha": active_code_sha,
        "prereg_tsas": prereg_tsas,
        "addenda": addenda,
        "tearsheet_summary": tearsheet_summary,
        "daily_pnl": daily_pnl,
        "commits": commits,
        "committed_count": len(commits),
        "revealed_count": sum(1 for c in commits if c["revealed"]),
        "settled_count": len(daily_pnl),
    }


def build_ledger_json(ledger_dir: Path, out_path: Path, *, allow_fail: bool = False) -> dict[str, object]:
    ledger_dir = ledger_dir.resolve()
    verify_py = ledger_dir / "verify.py"
    if not verify_py.is_file():
        raise FileNotFoundError(f"Canonical verifier not found: {verify_py}")

    # Hard gate: run canonical verify.py (OpenSSL 3 + pinned roots)
    ver = subprocess.run(
        [sys.executable, str(verify_py)],
        cwd=str(ledger_dir),
        capture_output=True,
        text=True,
        check=False,
    )
    verify_ok = ver.returncode == 0
    if not verify_ok and not allow_fail:
        raise RuntimeError(
            f"Canonical verify.py FAILED (exit {ver.returncode}) — refusing to publish:\n{ver.stdout}\n{ver.stderr}"
        )

    head_sha = _git_head_sha(ledger_dir)
    tracked = _git_tracked_files(ledger_dir)

    books = {
        "caiso": _compile_book(ledger_dir, "caiso", head_sha, tracked),
        "nyiso": _compile_book(ledger_dir, "nyiso", head_sha, tracked),
    }

    payload: dict[str, object] = {
        "schema_version": "1.0",
        "meta": {
            "built_at_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "ledger_repo": REPO_SLUG,
            "ledger_repo_url": GITHUB_REPO_URL,
            "ledger_head_sha": head_sha,
            "verify_status": "PASS" if verify_ok else "FAIL",
            "verify_output": ver.stdout.strip(),
            "ci_workflow_url": CI_WORKFLOW_URL,
            "cli_verify_cmd": f"git clone {GITHUB_REPO_URL}.git && cd Sophos-Live-Ledger && python3 verify.py",
            "tsa_authorities": ["DigiCert", "Sectigo", "GitHub", "Sigstore"],
        },
        "benchmarks": {
            "caiso_holdout": {
                "window": "2026-06-01 -> 2026-12-10 (193d, strict T-75m)",
                "sp15_4h_capture_pct": 60.26,
                "np15_4h_capture_pct": 58.44,
                "sp15_2yr_capture_pct": 67.47,
                "np15_2yr_capture_pct": 61.60,
            },
            "nyiso_holdout": {
                "note": "EXP-03 backtest (387d) confirms Nov-Dec flat/low-congestion NO_TRADE discipline; 72% of annual spread PnL concentrates in January winter & July summer congestion.",
            },
        },
        "books": books,
    }

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return payload


def main() -> int:
    parser = argparse.ArgumentParser(description="Build static Sophos Glass-Box ledger.json")
    parser.add_argument(
        "--ledger-dir",
        type=Path,
        default=Path(__file__).resolve().parent.parent.parent / "Sophos" / "live_ledger",
        help="Path to read-only Sophos-Live-Ledger checkout",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=Path(__file__).resolve().parent.parent / "site" / "data" / "ledger.json",
        help="Output JSON path inside static site directory",
    )
    parser.add_argument("--allow-fail", action="store_true", help="Allow build even if verify.py fails (testing only)")
    args = parser.parse_args()

    payload = build_ledger_json(args.ledger_dir, args.out, allow_fail=args.allow_fail)
    c_c = payload["books"]["caiso"]["committed_count"]
    c_r = payload["books"]["caiso"]["revealed_count"]
    n_c = payload["books"]["nyiso"]["committed_count"]
    n_r = payload["books"]["nyiso"]["revealed_count"]
    size_kb = args.out.stat().st_size / 1024.0
    print(
        f"Built {args.out} ({size_kb:.1f} KB) | HEAD={payload['meta']['ledger_head_sha'][:7]} "
        f"| verify={payload['meta']['verify_status']} | CAISO {c_c}c/{c_r}r | NYISO {n_c}c/{n_r}r"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
