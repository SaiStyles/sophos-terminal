/* Sophos Glass-Box Static Terminal — Zero external runtime dependencies, zero GitHub REST API calls. */

const $ = (sel) => document.querySelector(sel);
const REPO_RAW_PREFIX = "https://raw.githubusercontent.com/SaiStyles/Sophos-Live-Ledger/";
const ALLOWED_LINK_HOSTS = new Set(["github.com", "raw.githubusercontent.com"]);
const THEME_STORAGE_KEY = "sophos_glassbox_theme_v2";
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

function fmtMarginInfo(sec) {
  if (sec === null || sec === undefined || Number.isNaN(Number(sec))) {
    return { text: "—", late: false };
  }
  const r = Math.round(Number(sec));
  const late = r < 0;
  const s = Math.abs(r);
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const dur = h > 0 ? `${h}h ${m}m` : `${m}m`;
  return late
    ? { text: `POST-GATE (+${dur} LATE)`, late: true }
    : { text: `${dur} pre-gate`, late: false };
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

function safeGithubHttpsUrl(rawUrl) {
  try {
    const u = new URL(String(rawUrl || ""));
    if (u.protocol !== "https:" || !ALLOWED_LINK_HOSTS.has(u.hostname)) return "#";
    return u.href;
  } catch {
    return "#";
  }
}

function assertPinnedRawUrl(rawUrl, headSha) {
  if (!/^[0-9a-f]{40}$/i.test(String(headSha || ""))) {
    throw new Error("Invalid non-40-hex ledger HEAD SHA");
  }
  const u = new URL(String(rawUrl || ""));
  const expectedPrefix = `${REPO_RAW_PREFIX}${headSha}/`;
  if (u.protocol !== "https:" || !u.href.startsWith(expectedPrefix)) {
    throw new Error(`Refused unpinned URL origin/commit: ${u.href}`);
  }
  return u.href;
}

function parsePctNumber(rawStr) {
  const m = String(rawStr || "").match(/-?\d+(?:\.\d+)?/);
  return m ? Number(m[0]) : null;
}

/* ============================================================================
 * Theme Switcher (Sovereign Pine & Brushed Brass default | Geneva Limestone)
 * ========================================================================== */
function applyTheme(themeName) {
  const clean = themeName === "geneva" ? "geneva" : "pine";
  document.documentElement.setAttribute("data-theme", clean);
  document.querySelectorAll(".theme-btn").forEach((btn) => {
    const active = btn.dataset.themeSet === clean;
    btn.classList.toggle("active", active);
    btn.setAttribute("aria-pressed", active ? "true" : "false");
  });
  try { localStorage.setItem(THEME_STORAGE_KEY, clean); } catch { /* ignore storage errors */ }
}

function initTheme() {
  let saved = "pine";
  try { saved = localStorage.getItem(THEME_STORAGE_KEY) || "pine"; } catch { saved = "pine"; }
  applyTheme(saved);
  document.querySelectorAll(".theme-btn").forEach((btn) => {
    btn.addEventListener("click", () => applyTheme(btn.dataset.themeSet));
  });
}

/* ============================================================================
 * Anchored Live Browser WebCrypto Verifier (SHA-256 chain + metadata + reveal)
 * ========================================================================== */
async function sha256Buf(arrayBuf) {
  const digest = await crypto.subtle.digest("SHA-256", arrayBuf);
  return Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, "0")).join("");
}

function hexToBytesStrict(hex) {
  const clean = String(hex || "").trim();
  if (!/^[0-9a-fA-F]{64}$/.test(clean)) {
    throw new Error(`Malformed salt.txt: expected 64 hex chars, got length ${clean.length}`);
  }
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function isoDayDiff(prevIso, curIso) {
  const a = Date.parse(`${prevIso}T00:00:00Z`);
  const b = Date.parse(`${curIso}T00:00:00Z`);
  return Math.round((b - a) / 86400000);
}

async function runBrowserWebCryptoCheck(bookKey, commitIdx, logEl, btnEl) {
  const headSha = LEDGER.meta.ledger_head_sha;
  const book = LEDGER.books[bookKey];
  const c = book.commits[commitIdx];
  btnEl.disabled = true;
  logEl.classList.remove("hidden");
  logEl.textContent = "Fetching pinned immutable raw artifacts from raw.githubusercontent.com…";

  const lines = [];
  try {
    const commitUrl = assertPinnedRawUrl(c.commit_raw_url, headSha);
    const prevUrl = commitIdx === 0
      ? assertPinnedRawUrl(book.prereg_raw_url, headSha)
      : assertPinnedRawUrl(book.commits[commitIdx - 1].commit_raw_url, headSha);

    const [cResp, pResp] = await Promise.all([
      fetch(commitUrl, { cache: "no-store" }),
      fetch(prevUrl, { cache: "no-store" }),
    ]);
    if (!cResp.ok) throw new Error(`commit.json HTTP ${cResp.status}`);
    if (!pResp.ok) throw new Error(`previous anchor HTTP ${pResp.status}`);

    const [cBuf, pBuf] = await Promise.all([cResp.arrayBuffer(), pResp.arrayBuffer()]);
    const [gotCommitSha, gotPrevSha] = await Promise.all([sha256Buf(cBuf), sha256Buf(pBuf)]);
    const cJson = JSON.parse(new TextDecoder().decode(cBuf));

    const shaOk = gotCommitSha === c.commit_sha256;
    const chainOk = cJson.prev_hash === gotPrevSha;
    const anchorLabel = commitIdx === 0 ? "live prereg.json (H0)" : `live ${book.commits[commitIdx - 1].op_day}/commit.json`;
    const anchorMatchLedger = commitIdx === 0
      ? gotPrevSha === book.h0
      : gotPrevSha === book.commits[commitIdx - 1].commit_sha256;

    lines.push(`[${shaOk ? "PASS" : "FAIL"}] SHA-256(commit.json) == ${gotCommitSha}`);
    lines.push(`[${chainOk && anchorMatchLedger ? "PASS" : "FAIL"}] prev_hash == SHA-256(${anchorLabel}) == ${shortHash(gotPrevSha, 20)}`);

    if (commitIdx > 0) {
      const gap = isoDayDiff(book.commits[commitIdx - 1].op_day, c.op_day);
      lines.push(`[${gap === 1 ? "PASS" : "FAIL"}] calendar contiguity (${book.commits[commitIdx - 1].op_day} -> ${c.op_day}, delta=${gap}d)`);
    }

    const metaOk = (
      cJson.operating_day === c.op_day
      && String(cJson.iso || "").toUpperCase() === String(book.iso || "").toUpperCase()
      && cJson.leaf_hash === c.leaf_hash
      && cJson.code_git_sha === c.code_git_sha
      && Boolean(cJson.is_no_trade) === Boolean(c.is_no_trade)
      && (c.n_orders === null || c.n_orders === undefined || Number(cJson.n_orders) === Number(c.n_orders))
    );
    lines.push(`[${metaOk ? "PASS" : "FAIL"}] metadata cross-check (op_day, iso, leaf_hash, code_sha, n_orders, is_no_trade)`);

    if (c.revealed && c.reveal) {
      const bidsUrl = assertPinnedRawUrl(c.reveal.bids_raw_url, headSha);
      const saltUrl = assertPinnedRawUrl(c.reveal.salt_raw_url, headSha);
      const [bResp, sResp] = await Promise.all([
        fetch(bidsUrl, { cache: "no-store" }),
        fetch(saltUrl, { cache: "no-store" }),
      ]);
      if (!bResp.ok || !sResp.ok) throw new Error(`reveal HTTP bids=${bResp.status} salt=${sResp.status}`);
      const bBuf = await bResp.arrayBuffer();
      const saltHex = (await sResp.text()).trim();
      const saltBytes = hexToBytesStrict(saltHex);
      const bInnerDigest = new Uint8Array(await crypto.subtle.digest("SHA-256", bBuf));
      const concat = new Uint8Array(saltBytes.length + bInnerDigest.length);
      concat.set(saltBytes, 0);
      concat.set(bInnerDigest, saltBytes.length);
      const gotLeaf = await sha256Buf(concat.buffer);
      const leafOk = gotLeaf === cJson.leaf_hash;
      lines.push(`[${leafOk ? "PASS" : "FAIL"}] salted_leaf(bids.csv [${bBuf.byteLength} B], 64-hex salt) == ${gotLeaf}`);
    } else {
      lines.push(`[SEALED] Pre-settlement reveal is intentionally withheld until operating day closes.`);
    }
    lines.push(`[NOTE] Run \`python3 verify.py ${bookKey}\` locally with OpenSSL 3 for zero-trust CMS/X.509 TSA root verification.`);
    logEl.textContent = lines.join("\n");
  } catch (err) {
    logEl.textContent = `[FAIL] Verification error (${err.message}). If previewing an unpushed commit, push to GitHub or run \`python3 verify.py ${bookKey}\`.`;
  } finally {
    btnEl.disabled = false;
  }
}

/* ============================================================================
 * Publication-Grade Theme-Aware Inline SVG Charts (Zero external chart libs)
 * ========================================================================== */
function renderEquitySvg(container, rows, seriesDefs, onPointClick) {
  if (!rows.length) {
    container.innerHTML = `<div style="padding:36px;text-align:center;color:var(--dim)" class="mono">No settled days yet.</div>`;
    return;
  }
  const W = 960, H = 232, padL = 76, padR = 24, padT = 18, padB = 34;
  const allVals = [0];
  for (const r of rows) for (const s of seriesDefs) allVals.push(Number(r[s.key] || 0));
  let minY = Math.min(...allVals);
  let maxY = Math.max(...allVals);
  if (Math.abs(maxY - minY) < 1) { minY -= 100; maxY += 100; }
  const padY = (maxY - minY) * 0.14;
  minY -= padY; maxY += padY;

  const xOf = (i) => rows.length === 1
    ? padL + (W - padL - padR) * 0.5
    : padL + (i / (rows.length - 1)) * (W - padL - padR);
  const yOf = (v) => padT + (1 - (v - minY) / (maxY - minY)) * (H - padT - padB);

  const gridLines = [];
  for (let k = 0; k <= 4; k++) {
    const val = minY + (k / 4) * (maxY - minY);
    const y = yOf(val);
    gridLines.push(`<line x1="${padL}" y1="${y.toFixed(1)}" x2="${W - padR}" y2="${y.toFixed(1)}" stroke="var(--chart-grid)" stroke-width="1" />`);
    gridLines.push(`<text x="${padL - 10}" y="${(y + 4).toFixed(1)}" text-anchor="end" fill="var(--dim)" font-size="11" font-family="var(--mono)">${esc(fmtUsd(val, 0))}</text>`);
  }
  const zeroY = yOf(0);
  const zeroLine = `<line x1="${padL}" y1="${zeroY.toFixed(1)}" x2="${W - padR}" y2="${zeroY.toFixed(1)}" stroke="var(--chart-zero)" stroke-width="1.2" stroke-dasharray="4 3" />`;

  // Crisp vertical fade under primary equity curve (zero muddy haze)
  const gradId = `eqGrad_${Math.random().toString(36).slice(2, 8)}`;
  const defs = `
    <defs>
      <linearGradient id="${gradId}" x1="0" y1="0" x2="0" y2="1">
        <stop offset="0%" stop-color="var(--chart-area-top)" />
        <stop offset="100%" stop-color="var(--chart-area-bot)" />
      </linearGradient>
    </defs>
  `;
  let areaPath = "";
  if (rows.length >= 2 && seriesDefs.length > 0) {
    const primary = seriesDefs[0];
    const pts = rows.map((r, i) => `${xOf(i).toFixed(1)},${yOf(Number(r[primary.key] || 0)).toFixed(1)}`).join(" ");
    areaPath = `<polygon points="${xOf(0).toFixed(1)},${zeroY.toFixed(1)} ${pts} ${xOf(rows.length - 1).toFixed(1)},${zeroY.toFixed(1)}" fill="url(#${gradId})" />`;
  }

  const paths = seriesDefs.map((s) => {
    const pts = rows.map((r, i) => `${xOf(i).toFixed(1)},${yOf(Number(r[s.key] || 0)).toFixed(1)}`).join(" ");
    const dots = rows.map((r, i) => {
      const cx = xOf(i).toFixed(1);
      const cy = yOf(Number(r[s.key] || 0)).toFixed(1);
      return `<circle class="pt-dot" data-day="${esc(r.op_day)}" cx="${cx}" cy="${cy}" r="4.2" fill="${s.color}" stroke="var(--surface)" stroke-width="1.8" style="cursor:pointer"><title>${esc(r.op_day)} · ${esc(s.label)}: ${esc(fmtSignedUsd(r[s.key], 2))}</title></circle>`;
    }).join("");
    return `<polyline fill="none" stroke="${s.color}" stroke-width="${s.width || 2.2}" ${s.dash ? `stroke-dasharray="${s.dash}"` : ""} points="${pts}" />${dots}`;
  }).join("");

  const step = Math.max(1, Math.ceil(rows.length / 8));
  const lastIdx = rows.length - 1;
  const lastX = xOf(lastIdx);
  const xLabels = rows.map((r, i) => {
    const isLast = i === lastIdx;
    const isStep = i % step === 0;
    if (!isLast && !isStep) return "";
    if (!isLast && Math.abs(lastX - xOf(i)) < 54) return "";
    return `<text x="${xOf(i).toFixed(1)}" y="${H - 10}" text-anchor="middle" fill="var(--dim)" font-size="11" font-family="var(--mono)">${esc(r.op_day.slice(5))}</text>`;
  }).join("");

  container.innerHTML = `<svg class="chart-svg" viewBox="0 0 ${W} ${H}">${defs}${gridLines.join("")}${areaPath}${zeroLine}${paths}${xLabels}</svg>`;
  container.querySelectorAll(".pt-dot").forEach((el) => {
    el.addEventListener("click", () => onPointClick(el.dataset.day));
  });
}

function renderSocTrajectorySvg(container, rows, onPointClick) {
  if (!rows.length) {
    container.innerHTML = `<div style="padding:24px;text-align:center;color:var(--dim)" class="mono">No settled days yet.</div>`;
    return;
  }
  const W = 960, H = 166, padL = 76, padR = 24, padT = 16, padB = 30;
  const xOf = (i) => rows.length === 1
    ? padL + (W - padL - padR) * 0.5
    : padL + (i / (rows.length - 1)) * (W - padL - padR);
  const yOf = (pct) => padT + (1 - pct / 100) * (H - padT - padB);

  const grid = [0, 25, 50, 75, 100].map((v) => {
    const y = yOf(v);
    const isMid = v === 50;
    return `
      <line x1="${padL}" y1="${y.toFixed(1)}" x2="${W - padR}" y2="${y.toFixed(1)}"
        stroke="${isMid ? "var(--chart-zero)" : "var(--chart-grid)"}"
        stroke-width="${isMid ? "1.2" : "1"}"
        ${isMid ? 'stroke-dasharray="4 3"' : ""} />
      <text x="${padL - 10}" y="${(y + 4).toFixed(1)}" text-anchor="end" fill="var(--dim)" font-size="10.5" font-family="var(--mono)">${v}%</text>
    `;
  }).join("");

  const series = [
    { key: "sp15_end_soc", label: "SP15 End SoC", color: "var(--pos)", dash: "" },
    { key: "np15_end_soc", label: "NP15 End SoC", color: "var(--accent)", dash: "5 3" },
  ];

  const lines = series.map((s) => {
    const pts = rows.map((r, i) => `${xOf(i).toFixed(1)},${yOf(Number(r[s.key] || 0) * 100).toFixed(1)}`).join(" ");
    const dots = rows.map((r, i) => {
      const pct = Number(r[s.key] || 0) * 100;
      return `<circle class="pt-dot" data-day="${esc(r.op_day)}" cx="${xOf(i).toFixed(1)}" cy="${yOf(pct).toFixed(1)}" r="3.6" fill="${s.color}" stroke="var(--surface)" stroke-width="1.5" style="cursor:pointer"><title>${esc(r.op_day)} · ${esc(s.label)}: ${pct.toFixed(1)}%</title></circle>`;
    }).join("");
    return `<polyline fill="none" stroke="${s.color}" stroke-width="2" ${s.dash ? `stroke-dasharray="${s.dash}"` : ""} points="${pts}" />${dots}`;
  }).join("");

  const step = Math.max(1, Math.ceil(rows.length / 8));
  const lastIdx = rows.length - 1;
  const lastX = xOf(lastIdx);
  const xLabels = rows.map((r, i) => {
    const isLast = i === lastIdx;
    const isStep = i % step === 0;
    if (!isLast && !isStep) return "";
    if (!isLast && Math.abs(lastX - xOf(i)) < 54) return "";
    return `<text x="${xOf(i).toFixed(1)}" y="${H - 8}" text-anchor="middle" fill="var(--dim)" font-size="10.5" font-family="var(--mono)">${esc(r.op_day.slice(5))}</text>`;
  }).join("");

  container.innerHTML = `<svg class="chart-svg" viewBox="0 0 ${W} ${H}">${grid}${lines}${xLabels}</svg>`;
  container.querySelectorAll(".pt-dot").forEach((el) => {
    el.addEventListener("click", () => onPointClick(el.dataset.day));
  });
}

function renderPolicyCurveSvg(container, curveData) {
  if (!curveData || !Array.isArray(curveData.hours) || !curveData.hours.length) {
    container.innerHTML = `<div style="padding:18px;text-align:center;color:var(--dim)" class="mono">No policy curve data available.</div>`;
    return;
  }
  const { hours, dam, chg_bid: chg, dis_ask: dis } = curveData;
  const n = hours.length;
  const W = 540, H = 200, padL = 52, padR = 14, padT = 16, padB = 28;
  const vals = [...dam, ...chg, ...dis].filter((v) => Number.isFinite(v));
  let minY = Math.min(...vals, 0);
  let maxY = Math.max(...vals, 40);
  const span = Math.max(15, maxY - minY);
  minY -= span * 0.1;
  maxY += span * 0.12;

  const xOf = (i) => n === 1 ? padL + (W - padL - padR) * 0.5 : padL + (i / (n - 1)) * (W - padL - padR);
  const yOf = (v) => padT + (1 - (v - minY) / (maxY - minY)) * (H - padT - padB);

  const grid = [];
  for (let k = 0; k <= 4; k++) {
    const v = minY + (k / 4) * (maxY - minY);
    const y = yOf(v);
    grid.push(`<line x1="${padL}" y1="${y.toFixed(1)}" x2="${W - padR}" y2="${y.toFixed(1)}" stroke="var(--chart-grid)" stroke-width="1" />`);
    grid.push(`<text x="${padL - 7}" y="${(y + 3.5).toFixed(1)}" text-anchor="end" fill="var(--dim)" font-size="10" font-family="var(--mono)">$${Math.round(v)}</text>`);
  }

  // Shaded Bellman deadband polygon between chg_bid (lower) and dis_ask (upper)
  const upperPts = dis.map((v, i) => `${xOf(i).toFixed(1)},${yOf(v).toFixed(1)}`);
  const lowerPtsRev = [...chg].reverse().map((v, idx) => {
    const i = n - 1 - idx;
    return `${xOf(i).toFixed(1)},${yOf(v).toFixed(1)}`;
  });
  const deadbandPoly = `<polygon points="${upperPts.join(" ")} ${lowerPtsRev.join(" ")}" fill="var(--chart-deadband)" />`;

  const mkLine = (arr, color, width, dash = "") => {
    const pts = arr.map((v, i) => `${xOf(i).toFixed(1)},${yOf(v).toFixed(1)}`).join(" ");
    return `<polyline fill="none" stroke="${color}" stroke-width="${width}" ${dash ? `stroke-dasharray="${dash}"` : ""} points="${pts}" />`;
  };

  // Highlight hours where DAM clears below Charge Bid (emerald dot) or above Discharge Ask (crimson dot)
  const regimeDots = dam.map((v, i) => {
    const cx = xOf(i).toFixed(1);
    const cy = yOf(v).toFixed(1);
    const isChg = v <= chg[i];
    const isDis = v >= dis[i];
    const fill = isChg ? "var(--pos)" : (isDis ? "var(--neg)" : "var(--ink)");
    const regime = isChg ? "CHARGE REGIME" : (isDis ? "DISCHARGE REGIME" : "HOLD / DEADBAND");
    return `<circle cx="${cx}" cy="${cy}" r="${isChg || isDis ? "3.4" : "2.1"}" fill="${fill}" stroke="var(--surface)" stroke-width="1"><title>${esc(hours[i])} PT · ${regime} · DAM $${v.toFixed(2)} | Bid $${chg[i].toFixed(2)} | Ask $${dis[i].toFixed(2)}</title></circle>`;
  }).join("");

  const xTicks = hours.map((h, i) => {
    if (i % 4 !== 0 && i !== n - 1) return "";
    if (i !== n - 1 && (n - 1 - i) < 2) return "";
    return `<text x="${xOf(i).toFixed(1)}" y="${H - 8}" text-anchor="middle" fill="var(--dim)" font-size="10" font-family="var(--mono)">${esc(h)}</text>`;
  }).join("");

  container.innerHTML = `
    <svg class="chart-svg" viewBox="0 0 ${W} ${H}">
      ${grid.join("")}
      ${deadbandPoly}
      ${mkLine(dis, "var(--neg)", 1.6, "4 3")}
      ${mkLine(chg, "var(--pos)", 1.6, "4 3")}
      ${mkLine(dam, "var(--ink)", 2.2)}
      ${regimeDots}
      ${xTicks}
    </svg>
  `;
}

/* ============================================================================
 * Render Header, Books & Drawer
 * ========================================================================== */
function renderHeader() {
  const { meta, books } = LEDGER;
  const caiso = books.caiso;
  const nyiso = books.nyiso;

  const badge = $("#ci-badge-link");
  badge.href = safeGithubHttpsUrl(meta.ci_workflow_url);
  badge.classList.remove("status-loading", "status-pass", "status-fail");
  badge.classList.add(meta.verify_status === "PASS" ? "status-pass" : "status-fail");
  const minTsa = Number(meta.min_tsa_count || 0);
  $("#verify-status-text").textContent = meta.verify_status === "PASS"
    ? `VERIFIED PASS · ${minTsa}× RFC 3161 TSA`
    : "VERIFICATION FAILED";

  const totalDays = Number(caiso.total_window_days || 91);
  const startMs = Date.parse(`${caiso.live_window_start}T00:00:00Z`);
  const builtDateStr = String(meta.built_at_utc || "").slice(0, 10);
  const builtMs = Date.parse(`${builtDateStr}T00:00:00Z`);
  const elapsedDay = (!Number.isNaN(startMs) && !Number.isNaN(builtMs))
    ? Math.max(1, Math.min(totalDays, Math.floor((builtMs - startMs) / 86400000) + 1))
    : Math.max(caiso.settled_count, nyiso.settled_count, 1);
  const committedMax = Math.max(Number(caiso.committed_count || 0), Number(nyiso.committed_count || 0));
  $("#window-progress").textContent = `Day ${elapsedDay} / ${totalDays} · ${committedMax} committed`;
  $("#window-bar").style.width = `${Math.min(100, (elapsedDay / totalDays) * 100).toFixed(1)}%`;
  $("#window-dates").textContent = `${caiso.live_window_start} → ${caiso.live_window_end}`;

  $("#head-sha").textContent = String(meta.ledger_head_sha || "").slice(0, 12);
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
  $("#cli-cmd").title = meta.cli_verify_cmd;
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
        <span class="badge ${a.h0_bound ? "badge-green" : "badge-red"}">${a.h0_bound ? "H0-BOUND" : "UNBOUND"} · ${Number(a.tsas.length)}× TSA</span>
      </div>
      <div style="font-weight:600;margin-bottom:4px;"><a href="${esc(safeGithubHttpsUrl(a.raw_url))}" target="_blank" rel="noopener">${esc(a.filename)}</a></div>
      <div class="mono" style="font-size:11px;color:var(--muted);">
        Pinned SHA: ${esc((a.pinned_code_shas || []).map((s) => s.slice(0, 10)).join(", ") || "—")}
      </div>
    </div>
  `).join("");

  $("#tab-caiso-pill").textContent = `${Number(caiso.settled_count)}d settled`;
  $("#tab-nyiso-pill").textContent = `${Number(nyiso.settled_count)}d settled`;
  $("#tab-commits-pill").textContent = `${Number(caiso.committed_count) + Number(nyiso.committed_count)} commits`;
}

function renderCaiso() {
  const caiso = LEDGER.books.caiso;
  const ts = caiso.tearsheet_summary;
  const rows = caiso.daily_pnl || [];
  const settledN = Number(caiso.settled_count || 0);
  const unscoredN = Number(caiso.unscored_count || 0);
  $("#caiso-settled-n").textContent = String(settledN);
  const uTag = $("#caiso-unscored-tag");
  if (uTag) {
    uTag.textContent = `UNSCORED=${unscoredN}`;
    uTag.className = unscoredN > 0 ? "mono neg" : "mono";
  }

  if (settledN < 20) {
    const note = $("#caiso-short-window-note");
    note.classList.remove("hidden");
    note.innerHTML = `<strong>Short-Window Transparency (N = ${settledN} settled days):</strong> Early multi-day windows are sensitive to terminal battery charge (Inv MTM) relative to a small Oracle denominator. Asymmetric MTM prevents boundary-SoC gaming and converges toward holdout capture above 20+ settled days.`;
  }

  const hubs = (ts && ts.hubs) ? ts.hubs : [];
  $("#caiso-hub-cards").innerHTML = hubs.map((h) => {
    const rawStr = String(h.mtm_adj_capture || "");
    const mtmHeadline = rawStr.split("(")[0].trim();
    const rawParen = rawStr.includes("(") ? `Raw cash ${rawStr.slice(rawStr.indexOf("("))}` : "";
    const pctNum = parsePctNumber(mtmHeadline);
    const isNeg = mtmHeadline.startsWith("-");
    const isSp15 = h.hub.includes("SP15");
    const benchPct = isSp15 ? 60.26 : 58.44;
    const fillWidth = pctNum === null ? 0 : Math.min(100, Math.max(0, Math.abs(pctNum)));

    return `
      <div class="hub-card">
        <div class="hub-top-bar">
          <span class="hub-code mono">${esc(h.hub)}</span>
          <span class="hub-region">${isSp15 ? "SP15 · Southern California" : "NP15 · Northern California"}</span>
        </div>
        <div class="hub-hero">
          <div>
            <div class="hub-capture ${isNeg ? "neg" : "pos"}">${esc(mtmHeadline)}</div>
            <div class="hub-capture-label">MTM-Adj Oracle Capture</div>
          </div>
          <div class="hub-capture-raw mono">${esc(rawParen)}</div>
        </div>
        <div class="gauge-wrap">
          <div class="gauge-track" title="MTM-Adj Capture vs. ${benchPct}% 2-year holdout reference">
            <div class="gauge-fill ${isNeg ? "neg-fill" : ""}" style="width:${fillWidth.toFixed(1)}%"></div>
            <div class="gauge-segments" aria-hidden="true"></div>
            <div class="gauge-bench" style="left:${benchPct}%" title="2-yr holdout benchmark: ${benchPct}%"></div>
          </div>
          <div class="gauge-labels mono">
            <span>0%</span>
            <span class="gauge-bench-lbl">Holdout ${benchPct}%</span>
            <span>100% Oracle</span>
          </div>
        </div>
        <div class="hub-metrics">
          <div class="hm-item"><span class="hm-k mono">Gross Net P&amp;L</span><span class="hm-v mono">${esc(h.gross_pnl)}</span></div>
          <div class="hm-item"><span class="hm-k mono">Rate ($/kW-mo)</span><span class="hm-v mono">${esc(h.kw_mo)}</span></div>
          <div class="hm-item"><span class="hm-k mono">Window Oracle</span><span class="hm-v mono">${esc(h.window_oracle_kw_mo)}/kW-mo</span></div>
          <div class="hm-item"><span class="hm-k mono">After $0.50 GMC</span><span class="hm-v mono">${esc(h.after_gmc)}</span></div>
          <div class="hm-item"><span class="hm-k mono">Avg Cyc / End SoC</span><span class="hm-v mono">${esc(h.avg_cyc_d)} · ${esc(h.end_soc)}</span></div>
          <div class="hm-item"><span class="hm-k mono">Inventory MTM</span><span class="hm-v mono ${String(h.inv_mtm || "").includes("+") ? "pos" : (String(h.inv_mtm || "").startsWith("-") ? "neg" : "")}">${esc(h.inv_mtm)}</span></div>
        </div>
      </div>
    `;
  }).join("");

  renderEquitySvg(
    $("#caiso-chart"),
    rows,
    [
      { key: "cum_net_pnl_$", label: "Cum Net P&L", color: "var(--pos)", width: 2.3 },
      { key: "cum_after_gmc_$", label: "Cum After GMC", color: "var(--accent)", width: 1.9, dash: "5 4" },
    ],
    (day) => openDrawerByDay("caiso", day)
  );

  renderSocTrajectorySvg($("#caiso-soc-chart"), rows, (day) => openDrawerByDay("caiso", day));

  const tbody = $("#caiso-table tbody");
  tbody.innerHTML = [...rows].reverse().map((r) => {
    const st = String(r.status || "ACTIVE").toUpperCase();
    const stBadge = st === "UNSCORED" ? "badge-red" : (st === "NO_TRADE" ? "badge-amber" : "badge-green");
    const spSoc = Math.max(0, Math.min(100, Number(r.sp15_end_soc) * 100));
    const npSoc = Math.max(0, Math.min(100, Number(r.np15_end_soc) * 100));
    return `
      <tr data-day="${esc(r.op_day)}">
        <td class="mono" style="font-weight:700">${esc(r.op_day)}</td>
        <td><span class="badge ${stBadge}">${esc(st)}</span></td>
        <td class="num ${r["sp15_net_pnl_$"] >= 0 ? "pos" : "neg"}" title="${esc(fmtSignedUsd(r["sp15_net_pnl_$"], 2))}">${esc(fmtSignedUsd(r["sp15_net_pnl_$"], 0))}</td>
        <td class="num">
          <span class="soc-cell">
            <span>${Number(r.sp15_cyc).toFixed(2)}c · ${spSoc.toFixed(0)}%</span>
            <span class="soc-micro" title="SP15 End SoC ${spSoc.toFixed(1)}%"><span class="soc-micro-fill" style="width:${spSoc.toFixed(0)}%"></span></span>
          </span>
        </td>
        <td class="num ${r["np15_net_pnl_$"] >= 0 ? "pos" : "neg"}" title="${esc(fmtSignedUsd(r["np15_net_pnl_$"], 2))}">${esc(fmtSignedUsd(r["np15_net_pnl_$"], 0))}</td>
        <td class="num">
          <span class="soc-cell">
            <span>${Number(r.np15_cyc).toFixed(2)}c · ${npSoc.toFixed(0)}%</span>
            <span class="soc-micro" title="NP15 End SoC ${npSoc.toFixed(1)}%"><span class="soc-micro-fill" style="width:${npSoc.toFixed(0)}%"></span></span>
          </span>
        </td>
        <td class="num ${r["total_net_pnl_$"] >= 0 ? "pos" : "neg"}" style="font-weight:700" title="${esc(fmtSignedUsd(r["total_net_pnl_$"], 2))}">${esc(fmtSignedUsd(r["total_net_pnl_$"], 0))}</td>
        <td class="num" title="${esc(fmtSignedUsd(r["cum_after_gmc_$"], 2))}">${esc(fmtSignedUsd(r["cum_after_gmc_$"], 0))}</td>
        <td class="mono col-hash" style="color:var(--muted)" title="${esc(r.fmm_sha256)}">${esc(shortHash(r.fmm_sha256, 8))}</td>
        <td class="num"><button class="inspect-btn" type="button">Audit</button></td>
      </tr>
    `;
  }).join("");
  tbody.querySelectorAll("tr").forEach((tr) => {
    tr.addEventListener("click", () => openDrawerByDay("caiso", tr.dataset.day));
  });
}

function renderNyiso() {
  const nyiso = LEDGER.books.nyiso;
  const settled = nyiso.daily_pnl || [];
  $("#nyiso-settled-n").textContent = String(Number(nyiso.settled_count || 0));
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
    <div class="kpi-card"><span class="filing-label mono">CUMULATIVE NET P&amp;L</span><div class="kpi-val ${cum > 0 ? "pos" : (cum < 0 ? "neg" : "flat")}">${esc(fmtSignedUsd(cum, 2))}</div></div>
    <div class="kpi-card"><span class="filing-label mono">ACTIVE / NO_TRADE DAYS</span><div class="kpi-val">${activeDays} / ${settled.length - activeDays}</div></div>
    <div class="kpi-card"><span class="filing-label mono">TOTAL CLEARED VOLUME</span><div class="kpi-val">${totMw.toFixed(1)} MW</div></div>
    <div class="kpi-card"><span class="filing-label mono">CUM FRICTION / UPLIFT</span><div class="kpi-val">${esc(fmtUsd(totFric, 2))}</div></div>
  `;

  renderEquitySvg(
    $("#nyiso-chart"),
    chartRows,
    [{ key: "cum_net_pnl", label: "Cum Net P&L", color: "var(--accent)", width: 2.2 }],
    (day) => openDrawerByDay("nyiso", day)
  );

  const tbody = $("#nyiso-table tbody");
  tbody.innerHTML = [...settled].reverse().map((r) => `
    <tr data-day="${esc(r.op_day)}">
      <td class="mono" style="font-weight:700">${esc(r.op_day)}</td>
      <td class="num">${Number(r.cleared_mw).toFixed(1)}</td>
      <td class="num">${esc(fmtSignedUsd(r.gross_pnl, 2))}</td>
      <td class="num">${esc(fmtSignedUsd(r.cong_pnl, 2))}</td>
      <td class="num">${esc(fmtSignedUsd(r.loss_pnl, 2))}</td>
      <td class="num">${esc(fmtUsd(r.friction_cost, 2))}</td>
      <td class="num ${r.net_pnl > 0 ? "pos" : (r.net_pnl < 0 ? "neg" : "flat")}" style="font-weight:700">${esc(fmtSignedUsd(r.net_pnl, 2))}</td>
      <td class="mono col-hash" style="color:var(--muted)" title="${esc(r.price_sha256)}">${esc(shortHash(r.price_sha256, 8))}</td>
      <td class="num"><button class="inspect-btn" type="button">Audit</button></td>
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
      const m = fmtMarginInfo(c.min_pre_gate_margin_sec);
      const badgeCls = m.late ? "badge-red" : (c.revealed ? "badge-green" : "badge-amber");
      const badgeTxt = m.late
        ? "POST-GATE VIOLATION"
        : (c.revealed ? (c.is_no_trade ? "REVEALED · NO_TRADE" : "SETTLED & REVEALED") : "SEALED PRE-GATE");
      return `
        <div class="commit-row" data-book="${bookKey}" data-day="${esc(c.op_day)}">
          <div>
            <div class="mono" style="font-weight:700">${esc(c.op_day)} <span style="color:var(--dim);font-weight:400">· ${esc(shortHash(c.commit_sha256, 10))}</span></div>
            <div class="mono ${m.late ? "neg" : ""}" style="font-size:11px;${m.late ? "" : "color:var(--muted)"}">${Number(c.tsas.length)}× TSA · ${esc(m.text)}</div>
          </div>
          <span class="badge ${badgeCls}">${badgeTxt}</span>
        </div>
      `;
    }).join("");
    return `
      <div class="ledger-frame">
        <div class="frame-head">
          <div>
            <h3>${esc(book.iso)} Commitment Chain (${Number(book.committed_count)} days)</h3>
            <span class="frame-sub mono">Pre-gate cutoff: Day D-1 ${esc(book.gate_closure_local)} (${esc(book.market_tz)})</span>
          </div>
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
  const pnlRow = (book.daily_pnl || []).find((r) => r.op_day === opDay);

  if (idx < 0) {
    if (pnlRow && String(pnlRow.status || "").toUpperCase() === "UNSCORED") {
      $("#drawer-kicker").textContent = `${book.iso} CRYPTOGRAPHIC DAY AUDIT`;
      $("#drawer-title").textContent = `${opDay} · UNSCORED (No Commitment)`;
      $("#drawer-body").innerHTML = `
        <div class="drawer-section">
          <h4>Unscored Operating Day Notice</h4>
          <p style="margin:0;color:var(--muted);font-size:12.5px;">
            Operating day <span class="mono">${esc(opDay)}</span> has no pre-gate cryptographic commitment in <span class="mono">${esc(bookKey)}/commits/</span> and is recorded as <span class="badge badge-red">UNSCORED</span> with strictly zero P&amp;L per ledger anti-cherry-picking rules.
          </p>
        </div>
      `;
      $("#drawer-backdrop").classList.remove("hidden");
      $("#audit-drawer").classList.remove("hidden");
    }
    return;
  }

  const c = book.commits[idx];
  const priceHash = pnlRow ? (pnlRow.fmm_sha256 || pnlRow.price_sha256 || "—") : "Pending settlement";
  const minMargin = fmtMarginInfo(c.min_pre_gate_margin_sec);

  $("#drawer-kicker").textContent = `${book.iso} CRYPTOGRAPHIC DAY AUDIT`;
  $("#drawer-title").textContent = `${c.op_day} · ${c.revealed ? (c.is_no_trade ? "NO_TRADE Revealed" : "Settled & Revealed") : "Sealed Pre-Gate Commitment"}`;

  const pcurves = (bookKey === "caiso" && c.revealed && c.reveal && c.reveal.policy_curves) ? c.reveal.policy_curves : null;
  const policySectionHtml = pcurves ? `
    <div class="drawer-section">
      <div class="drawer-section-head">
        <h4>2. Committed 24h Bellman Policy Curve (50% SoC Midpoint)</h4>
        <div class="hub-toggle" id="policy-hub-toggle">
          <button class="hub-toggle-btn active" data-hub="TH_SP15_GEN-APND" type="button">SP15</button>
          <button class="hub-toggle-btn" data-hub="TH_NP15_GEN-APND" type="button">NP15</button>
        </div>
      </div>
      <div class="legend mono" style="margin-bottom:8px;font-size:10.5px;">
        <span class="leg-item"><i class="swatch sw-ink"></i>Cleared DAM</span>
        <span class="leg-item"><i class="swatch sw-neg"></i>Discharge Ask</span>
        <span class="leg-item"><i class="swatch sw-pos"></i>Charge Bid</span>
      </div>
      <div class="policy-chart-box" id="drawer-policy-chart"></div>
      <div class="policy-meta-row mono" id="drawer-policy-meta"></div>
    </div>
  ` : "";

  const secHashesNum = pcurves ? 3 : 2;
  const secTsaNum = pcurves ? 4 : 3;

  const tsaRows = c.tsas.map((t) => {
    const tm = fmtMarginInfo(t.pre_gate_margin_sec);
    return `
      <div class="tsa-item">
        <div>
          <div class="mono" style="font-weight:700">${esc(t.authority.toUpperCase())} <span class="badge ${tm.late ? "badge-red" : "badge-green"}">${esc(tm.text)}</span></div>
          <div class="mono" style="font-size:11px;color:var(--muted)">${esc(t.gen_time_utc || "—")} · ${Number(t.bytes)} B</div>
        </div>
        <a class="inspect-btn" href="${esc(safeGithubHttpsUrl(t.raw_url))}" target="_blank" rel="noopener">.tsr ↗</a>
      </div>
    `;
  }).join("");

  const firstTsrName = (c.tsas && c.tsas.length) ? c.tsas[0].filename : "commit.timestamp.digicert.com.tsr";
  const safeTsrArg = `${bookKey}/commits/${c.op_day}/${firstTsrName}`.replaceAll("'", "");
  const opensslCmd = `openssl ts -reply -in '${safeTsrArg}' -text && python3 verify.py ${bookKey}`;

  $("#drawer-body").innerHTML = `
    <div class="drawer-section">
      <h4>1. Anchored Browser WebCrypto Verification (Live Raw GitHub)</h4>
      <button class="verify-btn" id="run-webcrypto-btn" type="button">Verify SHA-256 Chain, Metadata &amp; Salted Reveal in Browser</button>
      <div class="webcrypto-log hidden" id="webcrypto-log"></div>
    </div>

    ${policySectionHtml}

    <div class="drawer-section">
      <h4>${secHashesNum}. Pre-Gate Cryptographic Hashes</h4>
      <div class="kv-list mono">
        <div class="kv-row"><span class="kv-k">Gate Closure (UTC)</span><span class="kv-v">${esc(c.gate_utc)}</span></div>
        <div class="kv-row"><span class="kv-k">Committed At (UTC)</span><span class="kv-v">${esc(c.committed_at_utc || "—")}</span></div>
        <div class="kv-row"><span class="kv-k">Min Pre-Gate Margin</span><span class="kv-v ${minMargin.late ? "neg" : "pos"}">${esc(minMargin.text)}</span></div>
        <div class="kv-row"><span class="kv-k">commit.json SHA-256</span><span class="kv-v">${esc(c.commit_sha256)}</span></div>
        <div class="kv-row"><span class="kv-k">prev_hash</span><span class="kv-v">${esc(c.prev_hash)}</span></div>
        <div class="kv-row"><span class="kv-k">salted leaf_hash</span><span class="kv-v">${esc(c.leaf_hash)}</span></div>
        <div class="kv-row"><span class="kv-k">Pinned Code SHA</span><span class="kv-v">${esc(c.code_git_sha)}</span></div>
        <div class="kv-row"><span class="kv-k">ISO Price Vintage SHA</span><span class="kv-v">${esc(priceHash)}</span></div>
        <div class="kv-row"><span class="kv-k">Raw Artifacts</span><span class="kv-v">
          <a href="${esc(safeGithubHttpsUrl(c.commit_raw_url))}" target="_blank" rel="noopener">commit.json</a>
          ${c.ots_raw_url ? ` · <a href="${esc(safeGithubHttpsUrl(c.ots_raw_url))}" target="_blank" rel="noopener">commit.ots</a>` : ""}
          ${c.reveal ? ` · <a href="${esc(safeGithubHttpsUrl(c.reveal.bids_raw_url))}" target="_blank" rel="noopener">bids.csv</a> · <a href="${esc(safeGithubHttpsUrl(c.reveal.salt_raw_url))}" target="_blank" rel="noopener">salt.txt</a>` : ""}
        </span></div>
      </div>
    </div>

    <div class="drawer-section">
      <h4>${secTsaNum}. Independent RFC 3161 TSA Proofs (${Number(c.tsas.length)} Authorities)</h4>
      ${tsaRows}
      <div class="cli-box" style="margin-top:10px;">
        <code class="mono">${esc(opensslCmd)}</code>
        <button class="copy-btn mono" id="copy-openssl-btn" type="button">Copy</button>
      </div>
    </div>
  `;

  if (pcurves) {
    const drawHubPolicy = (hubKey) => {
      const hc = pcurves[hubKey] || Object.values(pcurves)[0];
      renderPolicyCurveSvg($("#drawer-policy-chart"), hc);
      const isSp = hubKey.includes("SP15");
      const dayPnl = pnlRow ? Number(pnlRow[isSp ? "sp15_net_pnl_$" : "np15_net_pnl_$"]) : null;
      const dayOra = pnlRow ? Number(pnlRow[isSp ? "sp15_day_oracle_$" : "np15_day_oracle_$"]) : null;
      const dayCyc = pnlRow ? Number(pnlRow[isSp ? "sp15_cyc" : "np15_cyc"]) : null;
      const daySoc = pnlRow ? Number(pnlRow[isSp ? "sp15_end_soc" : "np15_end_soc"]) * 100 : null;
      const muVal = hc && hc.mu_cyc !== undefined ? `$${Number(hc.mu_cyc).toFixed(2)}/MWh` : "—";
      $("#drawer-policy-meta").innerHTML = `
        <div class="pm-cell"><span class="pm-k">Realized Net</span><span class="pm-v ${dayPnl !== null && dayPnl < 0 ? "neg" : "pos"}">${dayPnl !== null ? esc(fmtSignedUsd(dayPnl, 0)) : "—"}</span></div>
        <div class="pm-cell"><span class="pm-k">Day Oracle</span><span class="pm-v">${dayOra !== null ? esc(fmtUsd(dayOra, 0)) : "—"}</span></div>
        <div class="pm-cell"><span class="pm-k">Cycles / SoC</span><span class="pm-v">${dayCyc !== null ? `${dayCyc.toFixed(2)}c · ${daySoc.toFixed(1)}%` : "—"}</span></div>
        <div class="pm-cell"><span class="pm-k">Cycle Shadow <span class="no-upper">μ</span></span><span class="pm-v">${esc(muVal)}</span></div>
      `;
    };
    drawHubPolicy("TH_SP15_GEN-APND");
    $("#policy-hub-toggle").querySelectorAll(".hub-toggle-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        $("#policy-hub-toggle").querySelectorAll(".hub-toggle-btn").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        drawHubPolicy(btn.dataset.hub);
      });
    });
  }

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
  initTheme();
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
