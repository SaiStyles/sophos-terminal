#!/usr/bin/env python3
"""Compile SaiStyles/Sophos-Live-Ledger strictly from an immutable Git HEAD archive into `site/data/ledger.json`.

Security & Integrity Invariants (Fail-Closed Root Architecture):
  1. Fail-closed Git HEAD requirement: refuses to build unless `--ledger-dir` is a valid Git
     repository whose `HEAD` resolves to a 40-character hexadecimal SHA.
  2. Clean HEAD archive isolation: exports `git archive HEAD` into a fresh TemporaryDirectory
     and runs BOTH canonical `verify.py` (OpenSSL 3 + pinned roots) AND JSON compilation strictly
     inside that isolated `HEAD` snapshot — making it impossible to leak local untracked/staged
     pre-settlement `reveals/` or dirty working-tree files into `ledger.json` or `verify_output`.
  3. Zero runtime GitHub REST API calls: every raw proof link points directly to an immutable
     `raw.githubusercontent.com/SaiStyles/Sophos-Live-Ledger/<40-char-HEAD-SHA>/...` URL.
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import hashlib
import io
import json
import math
import os
import re
import subprocess
import sys
import tarfile
import tempfile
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


def _openssl_bin() -> str:
    for cand in ("/opt/homebrew/opt/openssl@3/bin/openssl", "/usr/local/opt/openssl@3/bin/openssl"):
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return "openssl"


def _sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _require_git_head_sha(ledger_dir: Path) -> str:
    """Fail closed unless `ledger_dir` is a valid Git repository with a 40-char hex HEAD commit."""
    res = subprocess.run(
        ["git", "-C", str(ledger_dir), "rev-parse", "--verify", "HEAD^{commit}"],
        capture_output=True,
        text=True,
        check=False,
    )
    sha = res.stdout.strip().lower()
    if res.returncode != 0 or not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise RuntimeError(
            f"Refusing to build from non-git or invalid HEAD directory '{ledger_dir}': {res.stderr.strip() or sha}"
        )
    return sha


def _export_head_snapshot(ledger_dir: Path, dest_dir: Path) -> None:
    """Export immutable `HEAD` tree strictly via `git archive HEAD` (zero working-tree / index leakage)."""
    arch = subprocess.run(
        ["git", "-C", str(ledger_dir), "archive", "--format=tar", "HEAD"],
        capture_output=True,
        check=False,
    )
    if arch.returncode != 0 or not arch.stdout:
        raise RuntimeError(f"git archive HEAD failed for '{ledger_dir}': {arch.stderr.decode('utf-8', errors='replace')}")
    with tarfile.open(fileobj=io.BytesIO(arch.stdout), mode="r:") as tf:
        tf.extractall(dest_dir, filter="data")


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
    """Extract genTime & hash algorithm strictly from the CMS-signed TimeStampToken via OpenSSL."""
    openssl = _openssl_bin()
    tok = subprocess.run(
        [openssl, "ts", "-reply", "-in", str(tsr_path), "-token_out"],
        capture_output=True,
        check=False,
    )
    if tok.returncode != 0 or not tok.stdout:
        return {"ok": False, "gen_time_utc": None, "hash_alg": "", "authority": tsr_path.stem, "filename": tsr_path.name, "bytes": tsr_path.stat().st_size}
    with tempfile.TemporaryDirectory() as td:
        tok_f = Path(td) / "token.der"
        tok_f.write_bytes(tok.stdout)
        txt = subprocess.run(
            [openssl, "ts", "-reply", "-in", str(tok_f), "-token_in", "-text"],
            capture_output=True,
            check=False,
        )
    if txt.returncode != 0:
        return {"ok": False, "gen_time_utc": None, "hash_alg": "", "authority": tsr_path.stem, "filename": tsr_path.name, "bytes": tsr_path.stat().st_size}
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


def _parse_caiso_policy_curves(
    bids_path: Path,
    tz_local: ZoneInfo,
    rte: float = 0.86,
    wear_per_mwh: float = 15.0,
) -> dict[str, dict[str, object]] | None:
    """Extract compact 24h pre-gate Bellman reservation curves from a revealed CAISO `bids.csv`.

    Uses the exact live `offer_curve_from_marginal_value` midpoint (50% SoC) formulas:
      - Charge bid threshold:    `eta * nu_mid`
      - Discharge ask threshold: `nu_mid / eta + wear + mu_cyc`
    where `eta = sqrt(rte)` and `nu_mono = running_min(nu_next)`.
    Returns None for `NO_TRADE` or empty reveals.
    """
    raw_text = bids_path.read_text(encoding="utf-8").strip()
    if not raw_text or raw_text.startswith("NO_TRADE"):
        return None
    eta = math.sqrt(max(1e-6, float(rte)))
    by_hub: dict[str, list[tuple[dt.datetime, str, float, float, float, float]]] = {}
    reader = csv.DictReader(io.StringIO(raw_text))
    for row in reader:
        loc = (row.get("location") or "").strip()
        h_str = (row.get("hour_utc") or "").strip()
        if not loc or not h_str:
            continue
        try:
            h_utc = dt.datetime.fromisoformat(h_str.replace("Z", "+00:00"))
            dam = float(row["dam_spp"])
            mu_cyc = float(row["mu_cyc"])
            nu_raw = [float(x) for x in row["nu_next"].split(";") if x.strip()]
        except (KeyError, ValueError):
            continue
        if not nu_raw or not (math.isfinite(dam) and math.isfinite(mu_cyc)):
            continue
        # Enforce non-increasing monotonicity (matches np.minimum.accumulate in bess_sdp.py)
        nu_mono: list[float] = []
        cur_min = float("inf")
        for v in nu_raw:
            if not math.isfinite(v):
                return None
            if v < cur_min:
                cur_min = v
            nu_mono.append(cur_min)
        m = len(nu_mono)
        mid_pos = (m - 1) / 2.0
        lo = int(math.floor(mid_pos))
        hi = min(lo + 1, m - 1)
        frac = mid_pos - lo
        nu_mid = (1.0 - frac) * nu_mono[lo] + frac * nu_mono[hi]
        chg_bid = eta * nu_mid
        dis_ask = (nu_mid / eta) + float(wear_per_mwh) + mu_cyc
        h_loc = h_utc.astimezone(tz_local)
        lbl = h_loc.strftime("%H:%M")
        by_hub.setdefault(loc, []).append((h_utc, lbl, dam, chg_bid, dis_ask, mu_cyc))

    if not by_hub:
        return None
    out: dict[str, dict[str, object]] = {}
    for loc, pts in sorted(by_hub.items()):
        pts.sort(key=lambda t: t[0])
        out[loc] = {
            "hours": [p[1] for p in pts],
            "dam": [round(p[2], 2) for p in pts],
            "chg_bid": [round(p[3], 2) for p in pts],
            "dis_ask": [round(p[4], 2) for p in pts],
            "mu_cyc": round(max(p[5] for p in pts), 3),
        }
    return out


def _compile_book(snapshot_dir: Path, iso_dir_name: str, head_sha: str) -> dict[str, object]:
    root = snapshot_dir / iso_dir_name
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

    prereg_tsas: list[dict[str, object]] = []
    ptsa_dir = root / "prereg_tsa"
    if ptsa_dir.is_dir():
        for tsr in sorted(ptsa_dir.glob("prereg.*.tsr")):
            meta = _parse_tsr_metadata(tsr)
            meta["raw_url"] = _raw_url(head_sha, f"{iso_dir_name}/prereg_tsa/{tsr.name}")
            prereg_tsas.append(meta)

    addenda: list[dict[str, object]] = []
    add_dir = root / "addenda"
    if add_dir.is_dir():
        md_files = sorted(add_dir.glob("*.md"))
        stems_desc = sorted((p.stem for p in md_files), key=len, reverse=True)
        tsrs_by_stem: dict[str, list[Path]] = {p.stem: [] for p in md_files}
        for tsr_f in sorted(add_dir.glob("*.tsr")):
            for st in stems_desc:
                if tsr_f.name.startswith(st + "."):
                    tsrs_by_stem[st].append(tsr_f)
                    break
        for md_f in md_files:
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

    commits: list[dict[str, object]] = []
    commits_dir = root / "commits"
    if commits_dir.is_dir():
        for ddir in sorted(d for d in commits_dir.iterdir() if d.is_dir() and re.fullmatch(r"\d{4}-\d{2}-\d{2}", d.name)):
            op_day = ddir.name
            cpath = ddir / "commit.json"
            if not cpath.is_file():
                continue
            cbytes = cpath.read_bytes()
            csha = _sha256_bytes(cbytes)
            cdata = json.loads(cbytes.decode("utf-8"))

            op_date = dt.date.fromisoformat(op_day)
            gate_utc = dt.datetime.combine(op_date - dt.timedelta(days=1), gate_t, tzinfo=tz_local).astimezone(dt.timezone.utc)

            tsas = []
            margins: list[float] = []
            for tsr in sorted(ddir.glob("commit.*.tsr")):
                tm = _parse_tsr_metadata(tsr)
                tm["raw_url"] = _raw_url(head_sha, f"{iso_dir_name}/commits/{op_day}/{tsr.name}")
                if tm.get("gen_time_utc"):
                    gt = dt.datetime.fromisoformat(str(tm["gen_time_utc"]).replace("Z", "+00:00"))
                    margin_sec = (gate_utc - gt).total_seconds()
                    tm["pre_gate_margin_sec"] = round(margin_sec, 1)
                    margins.append(margin_sec)
                tsas.append(tm)

            ots_path = ddir / "commit.ots"
            has_ots = ots_path.is_file()

            rdir = root / "reveals" / op_day
            bids_p = rdir / "bids.csv"
            salt_p = rdir / "salt.txt"
            has_reveal = bids_p.is_file() and salt_p.is_file()

            # Do NOT embed unused salt_hex in ledger.json; browser fetches raw immutable salt_raw_url live
            reveal_obj: dict[str, object] | None = None
            if has_reveal:
                reveal_obj = {
                    "bids_raw_url": _raw_url(head_sha, f"{iso_dir_name}/reveals/{op_day}/bids.csv"),
                    "salt_raw_url": _raw_url(head_sha, f"{iso_dir_name}/reveals/{op_day}/salt.txt"),
                    "bids_bytes": bids_p.stat().st_size,
                }
                if iso_dir_name == "caiso":
                    rl = prereg.get("risk_limits") or {}
                    pcurves = _parse_caiso_policy_curves(
                        bids_p,
                        tz_local=tz_local,
                        rte=float(rl.get("rte", 0.86)),
                        wear_per_mwh=float(rl.get("degradation_cost_per_mwh", 15.0)),
                    )
                    if pcurves:
                        reveal_obj["policy_curves"] = pcurves

            commits.append(
                {
                    "op_day": op_day,
                    "commit_sha256": csha,
                    "prev_hash": cdata.get("prev_hash"),
                    "leaf_hash": cdata.get("leaf_hash"),
                    "code_git_sha": cdata.get("code_git_sha"),
                    "n_orders": cdata.get("n_orders"),
                    "is_no_trade": bool(cdata.get("is_no_trade", False)),
                    "committed_at_utc": cdata.get("created_at_utc") or cdata.get("committed_at_utc"),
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
    daily_pnl = _parse_daily_pnl_csv(daily_pnl_path) if daily_pnl_path.is_file() else []
    unscored_count = sum(1 for r in daily_pnl if str(r.get("status", "")).upper() == "UNSCORED")
    settled_count = len(daily_pnl) - unscored_count

    tearsheet_path = root / "tearsheet.md"
    tearsheet_summary: dict[str, object] | None = None
    if iso_dir_name == "caiso" and tearsheet_path.is_file():
        tearsheet_summary = _parse_caiso_tearsheet(tearsheet_path.read_text(encoding="utf-8"))

    w_start = dt.date.fromisoformat(str(prereg["live_window_start"]))
    w_end = dt.date.fromisoformat(str(prereg["live_window_end"]))
    total_window_days = (w_end - w_start).days + 1

    # Scan addenda in reverse so non-code operational addenda never revert active_code_sha to Day-0
    active_code_sha = prereg.get("code_git_sha")
    for add in reversed(addenda):
        shas = add.get("pinned_code_shas") or []
        if shas:
            active_code_sha = shas[-1]
            break

    min_tsa_count = min((len(c["tsas"]) for c in commits), default=0)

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
        "settled_count": settled_count,
        "unscored_count": unscored_count,
        "min_tsa_count": min_tsa_count,
    }


def build_ledger_json(ledger_dir: Path, out_path: Path, *, allow_fail: bool = False) -> dict[str, object]:
    ledger_dir = ledger_dir.resolve()
    head_sha = _require_git_head_sha(ledger_dir)

    with tempfile.TemporaryDirectory(prefix="sophos_head_archive_") as td:
        snap = Path(td)
        _export_head_snapshot(ledger_dir, snap)

        verify_py = snap / "verify.py"
        if not verify_py.is_file():
            raise FileNotFoundError(f"Canonical verifier missing in HEAD snapshot: {verify_py}")

        # Hard gate: run canonical verify.py strictly inside the clean HEAD archive!
        ver = subprocess.run(
            [sys.executable, str(verify_py)],
            cwd=str(snap),
            capture_output=True,
            text=True,
            check=False,
        )
        verify_ok = ver.returncode == 0
        if not verify_ok and not allow_fail:
            raise RuntimeError(
                f"Canonical verify.py FAILED on HEAD {head_sha[:7]} (exit {ver.returncode}) — refusing to publish:\n"
                f"{ver.stdout}\n{ver.stderr}"
            )

        books = {
            "caiso": _compile_book(snap, "caiso", head_sha),
            "nyiso": _compile_book(snap, "nyiso", head_sha),
        }

    min_tsas = [b["min_tsa_count"] for b in books.values() if b["committed_count"] > 0]
    min_tsa_global = min(min_tsas) if min_tsas else 0

    payload: dict[str, object] = {
        "schema_version": "1.1",
        "meta": {
            "built_at_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "ledger_repo": REPO_SLUG,
            "ledger_repo_url": GITHUB_REPO_URL,
            "ledger_head_sha": head_sha,
            "verify_status": "PASS" if verify_ok else "FAIL",
            "verify_output": ver.stdout.strip(),
            "min_tsa_count": min_tsa_global,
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
    parser = argparse.ArgumentParser(description="Build static Sophos Glass-Box ledger.json strictly from Git HEAD")
    parser.add_argument(
        "--ledger-dir",
        type=Path,
        default=Path(__file__).resolve().parent.parent.parent / "Sophos" / "live_ledger",
        help="Path to read-only Sophos-Live-Ledger Git repository",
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
