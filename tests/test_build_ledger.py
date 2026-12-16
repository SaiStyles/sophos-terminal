"""Tests for sophos-terminal static compiler (`scripts/build_ledger.py`), including zero-leakage guard."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LIVE_LEDGER = ROOT.parent / "Sophos" / "live_ledger"
BUILD_SCRIPT = ROOT / "scripts" / "build_ledger.py"


def test_build_ledger_gates_on_verify_and_never_leaks_untracked_reveals(tmp_path: Path) -> None:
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

    # Check git-tracked reveals ONLY are exposed (zero pre-gate local leakage!)
    tracked = set(
        subprocess.check_output(["git", "-C", str(LIVE_LEDGER), "ls-files"], text=True).splitlines()
    )
    for book_key in ("caiso", "nyiso"):
        book = data["books"][book_key]
        assert book["committed_count"] >= 1
        assert len(book["h0"]) == 64
        for c in book["commits"]:
            bids_rel = f"{book_key}/reveals/{c['op_day']}/bids.csv"
            salt_rel = f"{book_key}/reveals/{c['op_day']}/salt.txt"
            expected_revealed = (bids_rel in tracked) and (salt_rel in tracked)
            assert c["revealed"] is expected_revealed, f"Leakage mismatch on {book_key}/{c['op_day']}"
            if not expected_revealed:
                assert c["reveal"] is None
            else:
                assert c["reveal"]["bids_raw_url"].startswith("https://raw.githubusercontent.com/")
                assert len(c["reveal"]["salt_hex"]) == 64
            auths = {t["authority"] for t in c["tsas"]}
            assert auths >= {"DigiCert", "Sectigo", "GitHub", "Sigstore"}, f"Unexpected TSA names: {auths}"

    # Verify clean parsed tearsheet fields (no raw markdown backticks/asterisks or '$-')
    for hub in data["books"]["caiso"]["tearsheet_summary"]["hubs"]:
        for k, v in hub.items():
            assert "`" not in v and "*" not in v and "$-" not in v, f"Dirty markdown in {k}: {v}"
