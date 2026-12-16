/* Sophos Glass-Box Static Terminal — Zero external runtime dependencies, zero GitHub REST API calls. */

const $ = (sel) => document.querySelector(sel);
let LEDGER = null;

function fmtUsd(v, digits = 0) {
  if (v === null || v === undefined || Number.isNaN(Number(v))) return "—";
  const n = Number(v);
  const sign = n < 0 ? "-" : "";
  return `${sign}$${Math.abs(n).toLocaleString("en-US", { minimumFractionDigits: digits, maximumFractionDigits: digits })}`;
}

function fmtSignedUsd(v, digits = 0) {
  const n = Number(v || 0);
  const sign = n > 0 ? "+" : (n < 0 ? "-" : "");
  return `${sign}$${Math.abs(n).toLocaleString("en-US", { minimumFractionDigits: digits, maximumFractionDigits: digits })}`;
}

function fmtMargin(sec) {
  if (sec === null || sec === undefined) return "—";
  const s = Math.max(0, Math.round(sec));
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  return h > 0 ? `${h}h ${m}m pre-gate` : `${m}m pre-gate`;
}

function shortHash(h, n = 12) {
  return h ? `${String(h).slice(0, n)}…` : "—";
}

function copyText(text, btnEl) {
  navigator.clipboard?.writeText(text).then(() => {
    if (!btnEl) return;
    const prev = btnEl.textContent;
    btnEl.textContent = "Copied";
    setTimeout(() => { btnEl.textContent = prev; }, 1200);
  });
}

function esc(str) {
  return String(str ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

/* ============================================================================
 * 40-LOC Live Browser WebCrypto Verifier (SHA-256 chain + salted reveal check)
 * ========================================================================== */
async function sha256Buf(arrayBuf) {
  const digest = await crypto.subtle.digest("SHA-256", arrayBuf);
  return Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, "0")).join("");
}

function hexToBytes(hex) {
  const clean = hex.trim();
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  return out;
}

async function runBrowserWebCryptoCheck(bookKey, commitIdx, logEl, btnEl) {
  const book = LEDGER.books[bookKey];
  const c = book.commits[commitIdx];
  const expectedPrev = commitIdx === 0 ? book.h0 : book.commits[commitIdx - 1].commit_sha256;
  btnEl.disabled = true;
  logEl.classList.remove("hidden");
  logEl.textContent = "Fetching immutable raw artifacts from raw.githubusercontent.com…";

  const lines = [];
  try {
    const cResp = await fetch(c.commit_raw_url, { cache: "no-store" });
    if (!cResp.ok) throw new Error(`commit.json HTTP ${cResp.status}`);
    const cBuf = await cResp.arrayBuffer();
    const gotCommitSha = await sha256Buf(cBuf);
    const cJson = JSON.parse(new TextDecoder().decode(cBuf));

    const shaOk = gotCommitSha === c.commit_sha256;
    const chainOk = cJson.prev_hash === expectedPrev;
    lines.push(`[${shaOk ? "PASS" : "FAIL"}] SHA-256(commit.json) == ${gotCommitSha}`);
    lines.push(`[${chainOk ? "PASS" : "FAIL"}] prev_hash chain == ${shortHash(expectedPrev, 20)} (${commitIdx === 0 ? "Genesis H0" : book.commits[commitIdx - 1].op_day})`);

    if (c.revealed && c.reveal) {
      const [bResp, sResp] = await Promise.all([
        fetch(c.reveal.bids_raw_url, { cache: "no-store" }),
        fetch(c.reveal.salt_raw_url, { cache: "no-store" }),
      ]);
      if (!bResp.ok || !sResp.ok) throw new Error(`reveal HTTP bids=${bResp.status} salt=${sResp.status}`);
      const bBuf = await bResp.arrayBuffer();
      const saltHex = (await sResp.text()).trim();
      const bInnerDigest = new Uint8Array(await crypto.subtle.digest("SHA-256", bBuf));
      const saltBytes = hexToBytes(saltHex);
      const concat = new Uint8Array(saltBytes.length + bInnerDigest.length);
      concat.set(saltBytes, 0);
      concat.set(bInnerDigest, saltBytes.length);
      const gotLeaf = await sha256Buf(concat.buffer);
      const leafOk = gotLeaf === cJson.leaf_hash;
      lines.push(`[${leafOk ? "PASS" : "FAIL"}] salted_leaf(bids.csv [${bBuf.byteLength} B], salt) == ${gotLeaf}`);
    } else {
      lines.push(`[SEALED] Pre-settlement reveal is intentionally withheld until operating day closes.`);
    }
    lines.push(`[NOTE] Run \`python3 verify.py ${bookKey}\` locally with OpenSSL 3 for zero-trust CMS/X.509 TSA root verification.`);
    logEl.textContent = lines.join("\n");
  } catch (err) {
    logEl.textContent = `[ERROR] Live fetch failed (${err.message}). If previewing an unpushed local commit, push to GitHub or run \`python3 verify.py ${bookKey}\`.`;
  } finally {
    btnEl.disabled = false;
  }
}

/* ============================================================================
 * Clean Inline SVG Line Chart (Zero external chart bundle)
 * ========================================================================== */
function renderEquitySvg(container, rows, seriesDefs, onPointClick) {
  if (!rows.length) {
    container.innerHTML = `<div style="padding:36px;text-align:center;color:var(--dim)" class="mono">No settled days yet.</div>`;
    return;
  }
  const W = 900, H = 220, padL = 68, padR = 24, padT = 18, padB = 34;
  const allVals = [0];
  for (const r of rows) for (const s of seriesDefs) allVals.push(Number(r[s.key] || 0));
  let minY = Math.min(...allVals);
  let maxY = Math.max(...allVals);
  if (Math.abs(maxY - minY) < 1) { minY -= 100; maxY += 100; }
  const padY = (maxY - minY) * 0.12;
  minY -= padY; maxY += padY;

  const xOf = (i) => rows.length === 1
    ? padL + (W - padL - padR) * 0.5
    : padL + (i / (rows.length - 1)) * (W - padL - padR);
  const yOf = (v) => padT + (1 - (v - minY) / (maxY - minY)) * (H - padT - padB);

  const gridLines = [];
  for (let k = 0; k <= 4; k++) {
    const val = minY + (k / 4) * (maxY - minY);
    const y = yOf(val);
    gridLines.push(`<line x1="${padL}" y1="${y}" x2="${W - padR}" y2="${y}" stroke="#1c2533" stroke-dasharray="3 3" />`);
    gridLines.push(`<text x="${padL - 8}" y="${y + 4}" text-anchor="end" fill="#6d7f99" font-size="10.5" font-family="var(--mono)">${esc(fmtUsd(val, 0))}</text>`);
  }
  const zeroY = yOf(0);
  const zeroLine = `<line x1="${padL}" y1="${zeroY}" x2="${W - padR}" y2="${zeroY}" stroke="#334155" stroke-width="1.2" />`;

  const paths = seriesDefs.map((s) => {
    const pts = rows.map((r, i) => `${xOf(i).toFixed(1)},${yOf(Number(r[s.key] || 0)).toFixed(1)}`).join(" ");
    const dots = rows.map((r, i) => {
      const cx = xOf(i).toFixed(1);
      const cy = yOf(Number(r[s.key] || 0)).toFixed(1);
      return `<circle class="pt-dot" data-day="${esc(r.op_day)}" cx="${cx}" cy="${cy}" r="4.5" fill="${s.color}" stroke="#080b10" stroke-width="1.5" style="cursor:pointer"><title>${esc(r.op_day)} · ${esc(s.label)}: ${esc(fmtSignedUsd(r[s.key], 2))}</title></circle>`;
    }).join("");
    return `<polyline fill="none" stroke="${s.color}" stroke-width="${s.width || 2.2}" ${s.dash ? `stroke-dasharray="${s.dash}"` : ""} points="${pts}" />${dots}`;
  }).join("");

  const step = Math.max(1, Math.ceil(rows.length / 8));
  const xLabels = rows.map((r, i) => {
    if (i % step !== 0 && i !== rows.length - 1) return "";
    return `<text x="${xOf(i).toFixed(1)}" y="${H - 10}" text-anchor="middle" fill="#6d7f99" font-size="10.5" font-family="var(--mono)">${esc(r.op_day.slice(5))}</text>`;
  }).join("");

  container.innerHTML = `<svg class="chart-svg" viewBox="0 0 ${W} ${H}" preserveAspectRatio="none">${gridLines.join("")}${zeroLine}${paths}${xLabels}</svg>`;
  container.querySelectorAll(".pt-dot").forEach((el) => {
    el.addEventListener("click", () => onPointClick(el.dataset.day));
  });
}

/* ============================================================================
 * Render Views 1-4
 * ========================================================================== */
function renderHeader() {
  const { meta, books } = LEDGER;
  const caiso = books.caiso;
  const nyiso = books.nyiso;

  const badge = $("#ci-badge-link");
  badge.href = meta.ci_workflow_url;
  badge.classList.remove("status-loading", "status-pass", "status-fail");
  badge.classList.add(meta.verify_status === "PASS" ? "status-pass" : "status-fail");
  $("#verify-status-text").textContent = meta.verify_status === "PASS"
    ? "VERIFIED PASS · 4× RFC 3161 TSA"
    : "VERIFICATION FAILED";

  const committedMax = Math.max(caiso.committed_count, nyiso.committed_count);
  const totalDays = caiso.total_window_days || 91;
  $("#window-progress").textContent = `Day ${committedMax} / ${totalDays} (${caiso.live_window_start} → ${caiso.live_window_end})`;
  $("#window-bar").style.width = `${Math.min(100, (committedMax / totalDays) * 100).toFixed(1)}%`;

  $("#head-sha").textContent = meta.ledger_head_sha.slice(0, 12);
  $("#built-at").textContent = `Compiled ${meta.built_at_utc}`;

  const cH0 = $("#caiso-h0");
  cH0.textContent = shortHash(caiso.h0, 18);
  cH0.onclick = () => copyText(caiso.h0, cH0);
  $("#caiso-code-sha").textContent = `SHA ${String(caiso.active_code_sha || "").slice(0, 8)} · ${caiso.addenda.length} addenda`;

  const nH0 = $("#nyiso-h0");
  nH0.textContent = shortHash(nyiso.h0, 18);
  nH0.onclick = () => copyText(nyiso.h0, nH0);
  $("#nyiso-code-sha").textContent = `SHA ${String(nyiso.active_code_sha || "").slice(0, 8)} · ${nyiso.addenda.length} addenda`;

  $("#cli-cmd").textContent = meta.cli_verify_cmd;
  $("#copy-cli-btn").onclick = () => copyText(meta.cli_verify_cmd, $("#copy-cli-btn"));

  const allAddenda = [
    ...caiso.addenda.map((a) => ({ iso: "CAISO", ...a })),
    ...nyiso.addenda.map((a) => ({ iso: "NYISO", ...a })),
  ];
  $("#addenda-count").textContent = String(allAddenda.length);
  $("#addenda-grid").innerHTML = allAddenda.map((a) => `
    <div class="addendum-item">
      <div class="addendum-top">
        <span class="badge badge-cyan">${esc(a.iso)}</span>
        <span class="badge ${a.h0_bound ? "badge-green" : "badge-red"}">${a.h0_bound ? "H0-BOUND" : "UNBOUND"} · ${a.tsas.length}× TSA</span>
      </div>
      <div style="font-weight:600;margin-bottom:4px;"><a href="${esc(a.raw_url)}" target="_blank" rel="noopener">${esc(a.filename)}</a></div>
      <div class="mono" style="font-size:11px;color:var(--muted);">
        Pinned SHA: ${esc((a.pinned_code_shas || []).map((s) => s.slice(0, 10)).join(", ") || "—")}
      </div>
    </div>
  `).join("");

  $("#tab-caiso-pill").textContent = `${caiso.settled_count}d settled`;
  $("#tab-nyiso-pill").textContent = `${nyiso.settled_count}d settled`;
  $("#tab-commits-pill").textContent = `${caiso.committed_count + nyiso.committed_count} commits`;
}

function renderCaiso() {
  const caiso = LEDGER.books.caiso;
  const ts = caiso.tearsheet_summary;
  const settled = caiso.daily_pnl || [];
  $("#caiso-settled-n").textContent = String(settled.length);

  if (settled.length < 20) {
    const note = $("#caiso-short-window-note");
    note.classList.remove("hidden");
    note.innerHTML = `<strong>Short-Window Transparency (N = ${settled.length} settled days):</strong> Early multi-day windows are sensitive to terminal State-of-Charge (Inv MTM) relative to a small Oracle denominator (e.g., NP15). MTM-adjusted capture intentionally prevents boundary-SoC gaming and stabilizes as settled days exceed 20+.`;
  }

  const hubs = (ts && ts.hubs) ? ts.hubs : [];
  $("#caiso-hub-cards").innerHTML = hubs.map((h) => {
    const isNeg = h.mtm_adj_capture.includes("-");
    const bench = h.hub.includes("SP15") ? "60.26% holdout" : "58.44% holdout";
    return `
      <div class="card hub-card">
        <div class="hub-header">
          <div>
            <div class="hub-name mono">${esc(h.hub)}</div>
            <div class="card-sub">MTM-Adj Capture vs. Window MILP Oracle (${bench})</div>
          </div>
          <div class="hub-capture mono ${isNeg ? "neg" : "pos"}">${esc(h.mtm_adj_capture.split("(")[0].trim())}</div>
        </div>
        <div class="hub-metrics">
          <div class="hm-item"><span class="hm-k">Gross Net P&amp;L</span><span class="hm-v mono">${esc(h.gross_pnl)}</span></div>
          <div class="hm-item"><span class="hm-k">Rate ($/kW-mo)</span><span class="hm-v mono">${esc(h.kw_mo)}</span></div>
          <div class="hm-item"><span class="hm-k">Window Oracle</span><span class="hm-v mono">${esc(h.window_oracle_kw_mo)}/kW-mo</span></div>
          <div class="hm-item"><span class="hm-k">After $0.50 GMC</span><span class="hm-v mono">${esc(h.after_gmc)}</span></div>
          <div class="hm-item"><span class="hm-k">Avg Cycles / End SoC</span><span class="hm-v mono">${esc(h.avg_cyc_d)} · ${esc(h.end_soc)}</span></div>
          <div class="hm-item"><span class="hm-k">Inventory MTM</span><span class="hm-v mono">${esc(h.inv_mtm)}</span></div>
        </div>
      </div>
    `;
  }).join("");

  renderEquitySvg(
    $("#caiso-chart"),
    settled,
    [
      { key: "cum_net_pnl_$", label: "Cum Net P&L", color: "#22c55e", width: 2.4 },
      { key: "cum_after_gmc_$", label: "Cum After GMC", color: "#38bdf8", width: 2.0, dash: "5 4" },
    ],
    (day) => openDrawerByDay("caiso", day)
  );

  const tbody = $("#caiso-table tbody");
  tbody.innerHTML = [...settled].reverse().map((r) => `
    <tr data-day="${esc(r.op_day)}">
      <td class="mono" style="font-weight:600">${esc(r.op_day)}</td>
      <td><span class="badge badge-green">${esc(r.status || "ACTIVE")}</span></td>
      <td class="num ${r["sp15_net_pnl_$"] >= 0 ? "pos" : "neg"}">${esc(fmtSignedUsd(r["sp15_net_pnl_$"], 2))}</td>
      <td class="num">${Number(r.sp15_cyc).toFixed(2)}c · ${(Number(r.sp15_end_soc) * 100).toFixed(1)}%</td>
      <td class="num ${r["np15_net_pnl_$"] >= 0 ? "pos" : "neg"}">${esc(fmtSignedUsd(r["np15_net_pnl_$"], 2))}</td>
      <td class="num">${Number(r.np15_cyc).toFixed(2)}c · ${(Number(r.np15_end_soc) * 100).toFixed(1)}%</td>
      <td class="num ${r["total_net_pnl_$"] >= 0 ? "pos" : "neg"}">${esc(fmtSignedUsd(r["total_net_pnl_$"], 2))}</td>
      <td class="num">${esc(fmtSignedUsd(r["cum_after_gmc_$"], 2))}</td>
      <td class="mono" style="color:var(--muted)" title="${esc(r.fmm_sha256)}">${esc(shortHash(r.fmm_sha256, 8))}</td>
      <td><button class="inspect-btn" type="button">Inspect</button></td>
    </tr>
  `).join("");
  tbody.querySelectorAll("tr").forEach((tr) => {
    tr.addEventListener("click", () => openDrawerByDay("caiso", tr.dataset.day));
  });
}

function renderNyiso() {
  const nyiso = LEDGER.books.nyiso;
  const settled = nyiso.daily_pnl || [];
  $("#nyiso-settled-n").textContent = String(settled.length);
  $("#nyiso-seasonality-note").innerHTML = `<strong>Disciplined No-Overtrading:</strong> ${esc(LEDGER.benchmarks.nyiso_holdout.note)}`;

  let cum = 0, totMw = 0, totFric = 0, activeDays = 0;
  const chartRows = settled.map((r) => {
    cum += Number(r.net_pnl || 0);
    totMw += Number(r.cleared_mw || 0);
    totFric += Number(r.friction_cost || 0);
    if (Number(r.cleared_mw || 0) > 0) activeDays += 1;
    return { ...r, cum_net_pnl: cum };
  });

  $("#nyiso-kpis").innerHTML = `
    <div class="kpi-card"><span class="meta-label">CUMULATIVE NET P&amp;L</span><div class="kpi-val mono ${cum > 0 ? "pos" : (cum < 0 ? "neg" : "flat")}">${esc(fmtSignedUsd(cum, 2))}</div></div>
    <div class="kpi-card"><span class="meta-label">ACTIVE / NO_TRADE DAYS</span><div class="kpi-val mono">${activeDays} / ${settled.length - activeDays}</div></div>
    <div class="kpi-card"><span class="meta-label">TOTAL CLEARED VOLUME</span><div class="kpi-val mono">${totMw.toFixed(1)} MW</div></div>
    <div class="kpi-card"><span class="meta-label">CUM FRICTION / UPLIFT</span><div class="kpi-val mono">${esc(fmtUsd(totFric, 2))}</div></div>
  `;

  renderEquitySvg(
    $("#nyiso-chart"),
    chartRows,
    [{ key: "cum_net_pnl", label: "Cum Net P&L", color: "#38bdf8", width: 2.2 }],
    (day) => openDrawerByDay("nyiso", day)
  );

  const tbody = $("#nyiso-table tbody");
  tbody.innerHTML = [...settled].reverse().map((r) => `
    <tr data-day="${esc(r.op_day)}">
      <td class="mono" style="font-weight:600">${esc(r.op_day)}</td>
      <td class="num">${Number(r.cleared_mw).toFixed(1)}</td>
      <td class="num">${esc(fmtSignedUsd(r.gross_pnl, 2))}</td>
      <td class="num">${esc(fmtSignedUsd(r.cong_pnl, 2))}</td>
      <td class="num">${esc(fmtSignedUsd(r.loss_pnl, 2))}</td>
      <td class="num">${esc(fmtUsd(r.friction_cost, 2))}</td>
      <td class="num ${r.net_pnl > 0 ? "pos" : (r.net_pnl < 0 ? "neg" : "flat")}">${esc(fmtSignedUsd(r.net_pnl, 2))}</td>
      <td class="mono" style="color:var(--muted)">${esc(shortHash(r.price_sha256, 12))}</td>
      <td><button class="inspect-btn" type="button">Inspect</button></td>
    </tr>
  `).join("");
  tbody.querySelectorAll("tr").forEach((tr) => {
    tr.addEventListener("click", () => openDrawerByDay("nyiso", tr.dataset.day));
  });
}

function renderCommitsMatrix() {
  const wrap = $("#commits-matrix");
  wrap.innerHTML = ["caiso", "nyiso"].map((bookKey) => {
    const book = LEDGER.books[bookKey];
    const items = [...book.commits].reverse().map((c) => {
      const badgeCls = c.revealed ? "badge-green" : "badge-amber";
      const badgeTxt = c.revealed ? (c.is_no_trade ? "REVEALED · NO_TRADE" : "SETTLED & REVEALED") : "SEALED PRE-GATE";
      return `
        <div class="commit-row" data-book="${bookKey}" data-day="${esc(c.op_day)}">
          <div>
            <div class="mono" style="font-weight:600">${esc(c.op_day)} <span style="color:var(--dim);font-weight:400">· ${esc(shortHash(c.commit_sha256, 10))}</span></div>
            <div class="mono" style="font-size:11px;color:var(--muted)">${c.tsas.length}× TSA · ${esc(fmtMargin(c.min_pre_gate_margin_sec))}</div>
          </div>
          <span class="badge ${badgeCls}">${badgeTxt}</span>
        </div>
      `;
    }).join("");
    return `
      <div class="card">
        <div class="card-head">
          <h3>${esc(book.iso)} Commitment Chain (${book.committed_count} days)</h3>
          <span class="card-sub mono">Gate D-1 ${esc(book.gate_closure_local)}</span>
        </div>
        <div class="commit-list">${items}</div>
      </div>
    `;
  }).join("");

  wrap.querySelectorAll(".commit-row").forEach((el) => {
    el.addEventListener("click", () => openDrawerByDay(el.dataset.book, el.dataset.day));
  });
}

function openDrawerByDay(bookKey, opDay) {
  const book = LEDGER.books[bookKey];
  const idx = book.commits.findIndex((c) => c.op_day === opDay);
  if (idx < 0) return;
  const c = book.commits[idx];
  const pnlRow = (book.daily_pnl || []).find((r) => r.op_day === opDay);
  const priceHash = pnlRow ? (pnlRow.fmm_sha256 || pnlRow.price_sha256 || "—") : "Pending settlement";

  $("#drawer-kicker").textContent = `${book.iso} CRYPTOGRAPHIC DAY AUDIT`;
  $("#drawer-title").textContent = `${c.op_day} · ${c.revealed ? (c.is_no_trade ? "NO_TRADE Revealed" : "Settled & Revealed") : "Sealed Pre-Gate Commitment"}`;

  const tsaRows = c.tsas.map((t) => `
    <div class="tsa-item">
      <div>
        <div class="mono" style="font-weight:600">${esc(t.authority.toUpperCase())} <span class="badge badge-green">${esc(fmtMargin(t.pre_gate_margin_sec))}</span></div>
        <div class="mono" style="font-size:11px;color:var(--muted)">${esc(t.gen_time_utc || "—")} · ${t.bytes} B</div>
      </div>
      <a class="inspect-btn" href="${esc(t.raw_url)}" target="_blank" rel="noopener">.tsr ↗</a>
    </div>
  `).join("");

  const firstTsrName = (c.tsas && c.tsas.length) ? c.tsas[0].filename : "commit.timestamp.digicert.com.tsr";
  const opensslCmd = `openssl ts -reply -in ${bookKey}/commits/${c.op_day}/${firstTsrName} -text && python3 verify.py ${bookKey}`;

  $("#drawer-body").innerHTML = `
    <div class="drawer-section">
      <h4>1. Browser WebCrypto Verification (Live SHA-256 Chain &amp; Reveal)</h4>
      <button class="verify-btn" id="run-webcrypto-btn" type="button">Verify SHA-256 Chain &amp; Salted Reveal in Browser</button>
      <div class="webcrypto-log hidden" id="webcrypto-log"></div>
    </div>

    <div class="drawer-section">
      <h4>2. Pre-Gate Cryptographic Hashes</h4>
      <div class="kv-list mono">
        <div class="kv-row"><span class="kv-k">Gate Closure (UTC)</span><span class="kv-v">${esc(c.gate_utc)}</span></div>
        <div class="kv-row"><span class="kv-k">Min Pre-Gate Margin</span><span class="kv-v pos">${esc(fmtMargin(c.min_pre_gate_margin_sec))}</span></div>
        <div class="kv-row"><span class="kv-k">commit.json SHA-256</span><span class="kv-v">${esc(c.commit_sha256)}</span></div>
        <div class="kv-row"><span class="kv-k">prev_hash</span><span class="kv-v">${esc(c.prev_hash)}</span></div>
        <div class="kv-row"><span class="kv-k">salted leaf_hash</span><span class="kv-v">${esc(c.leaf_hash)}</span></div>
        <div class="kv-row"><span class="kv-k">Pinned Code SHA</span><span class="kv-v">${esc(c.code_git_sha)}</span></div>
        <div class="kv-row"><span class="kv-k">ISO Price Vintage SHA</span><span class="kv-v">${esc(priceHash)}</span></div>
        <div class="kv-row"><span class="kv-k">Raw Artifacts</span><span class="kv-v">
          <a href="${esc(c.commit_raw_url)}" target="_blank" rel="noopener">commit.json</a>
          ${c.ots_raw_url ? ` · <a href="${esc(c.ots_raw_url)}" target="_blank" rel="noopener">commit.ots</a>` : ""}
          ${c.reveal ? ` · <a href="${esc(c.reveal.bids_raw_url)}" target="_blank" rel="noopener">bids.csv</a> · <a href="${esc(c.reveal.salt_raw_url)}" target="_blank" rel="noopener">salt.txt</a>` : ""}
        </span></div>
      </div>
    </div>

    <div class="drawer-section">
      <h4>3. Independent RFC 3161 TSA Proofs (${c.tsas.length} Authorities)</h4>
      ${tsaRows}
      <div class="cli-box" style="margin-top:10px;">
        <code class="mono">${esc(opensslCmd)}</code>
        <button class="copy-btn" id="copy-openssl-btn" type="button">Copy</button>
      </div>
    </div>
  `;

  $("#run-webcrypto-btn").onclick = () =>
    runBrowserWebCryptoCheck(bookKey, idx, $("#webcrypto-log"), $("#run-webcrypto-btn"));
  $("#copy-openssl-btn").onclick = () => copyText(opensslCmd, $("#copy-openssl-btn"));

  $("#drawer-backdrop").classList.remove("hidden");
  $("#audit-drawer").classList.remove("hidden");
}

function closeDrawer() {
  $("#drawer-backdrop").classList.add("hidden");
  $("#audit-drawer").classList.add("hidden");
}

function bindTabs() {
  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".tab-btn").forEach((b) => {
        b.classList.remove("active");
        b.setAttribute("aria-selected", "false");
      });
      document.querySelectorAll(".book-panel").forEach((p) => p.classList.remove("active"));
      btn.classList.add("active");
      btn.setAttribute("aria-selected", "true");
      $(`#panel-${btn.dataset.tab}`).classList.add("active");
    });
  });
  $("#close-drawer-btn").addEventListener("click", closeDrawer);
  $("#drawer-backdrop").addEventListener("click", closeDrawer);
  document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeDrawer(); });
}

async function init() {
  bindTabs();
  try {
    const resp = await fetch("./data/ledger.json", { cache: "no-store" });
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    LEDGER = await resp.json();
    renderHeader();
    renderCaiso();
    renderNyiso();
    renderCommitsMatrix();
  } catch (err) {
    $("#verify-status-text").textContent = `LOAD ERROR: ${err.message}`;
    $("#ci-badge-link").classList.add("status-fail");
  }
}

init();
