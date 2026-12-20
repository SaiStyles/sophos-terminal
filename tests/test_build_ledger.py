"""Tests for sophos-terminal fail-closed HEAD-archive compiler (`scripts/build_ledger.py`)."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LIVE_LEDGER = ROOT.parent / "Sophos" / "live_ledger"
BUILD_SCRIPT = ROOT / "scripts" / "build_ledger.py"


def test_build_ledger_head_archive_gates_on_verify_and_zero_leakage(tmp_path: Path) -> None:
    out_json = tmp_path / "ledger.json"
    res = subprocess.run(
        [sys.executable, str(BUILD_SCRIPT), "--ledger-dir", str(LIVE_LEDGER), "--out", str(out_json)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, res.stdout + res.stderr
    data = json.loads(out_json.read_text(encoding="utf-8"))
    assert data["meta"]["verify_status"] == "PASS"
    assert len(data["meta"]["ledger_head_sha"]) == 40
    assert data["meta"]["min_tsa_count"] >= 4

    # Verify verify_output reflects clean HEAD archive ONLY (never local untracked reveals!)
    tracked = set(
        subprocess.check_output(["git", "-C", str(LIVE_LEDGER), "ls-tree", "-r", "--name-only", "HEAD"], text=True).splitlines()
    )
    for book_key in ("caiso", "nyiso"):
        book = data["books"][book_key]
        assert book["committed_count"] >= 1
        assert len(book["h0"]) == 64
        # Ensure verify_output matches HEAD revealed_count (not dirty local working-tree reveals!)
        assert f"({book['revealed_count']} revealed)" in data["meta"]["verify_output"]
        for c in book["commits"]:
            bids_rel = f"{book_key}/reveals/{c['op_day']}/bids.csv"
            salt_rel = f"{book_key}/reveals/{c['op_day']}/salt.txt"
            expected_revealed = (bids_rel in tracked) and (salt_rel in tracked)
            assert c["revealed"] is expected_revealed, f"Leakage mismatch on {book_key}/{c['op_day']}"
            assert c["committed_at_utc"] is not None, f"Missing created_at_utc on {book_key}/{c['op_day']}"
            if not expected_revealed:
                assert c["reveal"] is None
            else:
                assert "salt_hex" not in c["reveal"], "Unused salt_hex must not be embedded in ledger.json"
                assert c["reveal"]["bids_raw_url"].startswith(
                    f"https://raw.githubusercontent.com/SaiStyles/Sophos-Live-Ledger/{data['meta']['ledger_head_sha']}/"
                )
                if book_key == "caiso" and not c["is_no_trade"]:
                    pcurves = c["reveal"].get("policy_curves")
                    assert isinstance(pcurves, dict), f"Missing policy_curves on revealed CAISO day {c['op_day']}"
                    for hub in ("TH_SP15_GEN-APND", "TH_NP15_GEN-APND"):
                        assert hub in pcurves
                        hc = pcurves[hub]
                        assert 23 <= len(hc["hours"]) <= 25
                        assert len(hc["dam"]) == len(hc["chg_bid"]) == len(hc["dis_ask"]) == len(hc["hours"])
                        assert all(d >= ch for ch, d in zip(hc["chg_bid"], hc["dis_ask"]))
            auths = {t["authority"] for t in c["tsas"]}
            assert auths >= {"DigiCert", "Sectigo", "GitHub", "Sigstore"}, f"Unexpected TSA names: {auths}"

    for hub in data["books"]["caiso"]["tearsheet_summary"]["hubs"]:
        for k, v in hub.items():
            assert "`" not in v and "*" not in v and "$-" not in v, f"Dirty markdown in {k}: {v}"


def test_build_ledger_fails_closed_on_non_git_directory(tmp_path: Path) -> None:
    """Stripping .git MUST fail closed (non-zero exit) rather than leaking local untracked reveals."""
    non_git = tmp_path / "copied_ledger"
    shutil.copytree(LIVE_LEDGER, non_git, ignore=shutil.ignore_patterns(".git"))
    out_json = tmp_path / "should_not_exist.json"
    res = subprocess.run(
        [sys.executable, str(BUILD_SCRIPT), "--ledger-dir", str(non_git), "--out", str(out_json)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode != 0
    assert not out_json.exists()
