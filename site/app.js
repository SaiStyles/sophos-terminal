/* Sophos Glass-Box Static Terminal — Zero external runtime dependencies, zero GitHub REST API calls. */

const $ = (sel) => document.querySelector(sel);
const REPO_RAW_PREFIX = "https://raw.githubusercontent.com/SaiStyles/Sophos-Live-Ledger/";
const ALLOWED_LINK_HOSTS = new Set(["github.com", "raw.githubusercontent.com"]);
const THEME_STORAGE_KEY = "sophos_glassbox_theme_v3";

let LEDGER = null;
let EQUITY_SCOPE = "combined"; // "combined" | "sp15" | "np15"
let CAISO_SORT = { key: "op_day", dir: "desc" };
let ACTIVE_DRAWER = null; // { bookKey, opDay }

/* ============================================================================
 * Formatting, Escaping & Security Helpers
 * ========================================================================== */
function esc(str) {
  return String(str ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function fmtUsd(v, digits = 0) {
  if (v === null || v === undefined || Number.isNaN(Number(v))) return "—";
  const n = Number(v);
  const sign = n < 0 ? "-" : "";
  return `${sign}$${Math.abs(n).toLocaleString("en-US", { minimumFractionDigits: digits, maximumFractionDigits: digits })}`;
}

function fmtSignedUsd(v, digits = 0) {
  if (v === null || v === undefined || Number.isNaN(Number(v))) return "—";
  const n = Number(v);
  const sign = n > 0 ? "+" : (n < 0 ? "-" : "");
  return `${sign}$${Math.abs(n).toLocaleString("en-US", { minimumFractionDigits: digits, maximumFractionDigits: digits })}`;
}

function fmtCompactUsd(v, signed = false) {
  const n = Number(v || 0);
  const sign = n < 0 ? "-" : (signed && n > 0 ? "+" : "");
  const abs = Math.abs(n);
  if (abs === 0) return "$0";
  if (abs >= 1_000_000) return `${sign}$${(abs / 1_000_000).toFixed(abs % 1_000_000 === 0 ? 0 : 1)}M`;
  if (abs >= 1_000) return `${sign}$${(abs / 1_000).toFixed(abs % 1_000 === 0 ? 0 : (abs >= 10_000 ? 0 : 1))}k`;
  return `${sign}$${Math.round(abs)}`;
}

function cleanSignedMoneyStr(raw) {
  const s = String(raw || "").trim();
  if (s.startsWith("$+")) return `+$${s.slice(2)}`;
  if (s.startsWith("$-")) return `-$${s.slice(2)}`;
  return s || "—";
}

function parseMoneyNumber(raw) {
  const cleaned = String(raw || "").replaceAll(",", "").replaceAll("$", "").trim();
  const m = cleaned.match(/[+-]?\d+(?:\.\d+)?/);
  return m ? Number(m[0]) : null;
}

function parsePctNumber(raw) {
  const m = String(raw || "").match(/-?\d+(?:\.\d+)?/);
  return m ? Number(m[0]) : null;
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

function shortHash(h, head = 10, tail = 0) {
  const s = String(h || "");
  if (!s) return "—";
  if (tail > 0 && s.length > head + tail + 2) return `${s.slice(0, head)}…${s.slice(-tail)}`;
  return s.length > head ? `${s.slice(0, head)}…` : s;
}

function pnlClass(n) {
  const v = Number(n || 0);
  if (Math.abs(v) < 0.005) return "flat";
  return v > 0 ? "pos" : "neg";
}

function copyText(text, btnEl) {
  navigator.clipboard?.writeText(text).then(() => {
    if (!btnEl) return;
    const prev = btnEl.textContent;
    btnEl.textContent = "Copied";
    setTimeout(() => { btnEl.textContent = prev; }, 1200);
  });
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

/* ============================================================================
 * Wilkinson / Heckbert Nice-Tick Generator (Zero grotesque arbitrary decimals)
 * ========================================================================== */
function niceNum(range, round) {
  const exp = Math.floor(Math.log10(Math.max(1e-9, range)));
  const frac = range / (10 ** exp);
  let nice;
  if (round) {
    if (frac < 1.5) nice = 1;
    else if (frac < 3) nice = 2;
    else if (frac < 7) nice = 5;
    else nice = 10;
  } else {
    if (frac <= 1) nice = 1;
    else if (frac <= 2) nice = 2;
    else if (frac <= 5) nice = 5;
    else nice = 10;
  }
  return nice * (10 ** exp);
}

function niceScale(rawMin, rawMax, targetTicks = 5) {
  let lo = Number(rawMin);
  let hi = Number(rawMax);
  if (!Number.isFinite(lo) || !Number.isFinite(hi)) return { min: 0, max: 100, ticks: [0, 25, 50, 75, 100] };
  if (Math.abs(hi - lo) < 1e-6) {
    lo -= 10;
    hi += 10;
  }
  const range = niceNum(hi - lo, false);
  const step = niceNum(range / Math.max(2, targetTicks - 1), true);
  const min = Math.floor(lo / step) * step;
  const max = Math.ceil(hi / step) * step;
  const ticks = [];
  for (let v = min; v <= max + step * 0.25; v += step) {
    ticks.push(Math.abs(v) < step * 1e-6 ? 0 : Number(v.toFixed(6)));
  }
  return { min, max, step, ticks };
}

/* ============================================================================
 * Theme Switcher (Obsidian Dark default | Swiss Mineral Paper Light)
 * ========================================================================== */
function applyTheme(themeName) {
  const clean = themeName === "paper" ? "paper" : "obsidian";
  document.documentElement.setAttribute("data-theme", clean);
  document.querySelectorAll(".theme-btn").forEach((btn) => {
    const active = btn.dataset.themeSet === clean;
    btn.classList.toggle("active", active);
    btn.setAttribute("aria-pressed", active ? "true" : "false");
  });
  try { localStorage.setItem(THEME_STORAGE_KEY, clean); } catch { /* ignore */ }
}

function initTheme() {
  let saved = "obsidian";
  try { saved = localStorage.getItem(THEME_STORAGE_KEY) || "obsidian"; } catch { saved = "obsidian"; }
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
 * Interactive Tooltip Placement Helper
 * ========================================================================== */
function positionTooltip(stageEl, tooltipEl, xRatio) {
  const stageW = stageEl.clientWidth || 800;
  const ttW = tooltipEl.offsetWidth || 210;
  let left = xRatio * stageW + 16;
  if (left + ttW > stageW - 12) left = Math.max(12, xRatio * stageW - ttW - 16);
  tooltipEl.style.left = `${left.toFixed(0)}px`;
}

/* ============================================================================
 * Synchronized Two-Pane CAISO Equity + End-of-Day SoC Instrument
 * ========================================================================== */
function buildCaisoChartRows(rows, scope) {
  let cumPre = 0;
  let cumNet = 0;
  return rows.map((r) => {
    if (scope === "sp15") {
      cumPre += Number(r["sp15_net_pnl_$"] || 0);
      cumNet += Number(r["sp15_after_gmc_$"] || 0);
      return {
        op_day: r.op_day,
        day_pre: Number(r["sp15_net_pnl_$"] || 0),
        day_net: Number(r["sp15_after_gmc_$"] || 0),
        cum_pre: cumPre,
        cum_net: cumNet,
        sp15_soc: Number(r.sp15_end_soc || 0) * 100,
        np15_soc: null,
      };
    }
    if (scope === "np15") {
      cumPre += Number(r["np15_net_pnl_$"] || 0);
      cumNet += Number(r["np15_after_gmc_$"] || 0);
      return {
        op_day: r.op_day,
        day_pre: Number(r["np15_net_pnl_$"] || 0),
        day_net: Number(r["np15_after_gmc_$"] || 0),
        cum_pre: cumPre,
        cum_net: cumNet,
        sp15_soc: null,
        np15_soc: Number(r.np15_end_soc || 0) * 100,
      };
    }
    return {
      op_day: r.op_day,
      day_pre: Number(r["total_net_pnl_$"] || 0),
      day_net: Number(r["total_after_gmc_$"] || 0),
      cum_pre: Number(r["cum_net_pnl_$"] || 0),
      cum_net: Number(r["cum_after_gmc_$"] || 0),
      sp15_soc: Number(r.sp15_end_soc || 0) * 100,
      np15_soc: Number(r.np15_end_soc || 0) * 100,
    };
  });
}

function renderSyncedCaisoChart(hostEl, stageEl, tooltipEl, rawRows, scope, onDayClick) {
  const rows = buildCaisoChartRows(rawRows, scope);
  if (!rows.length) {
    hostEl.innerHTML = `<div style="padding:36px;text-align:center;color:var(--dim)" class="mono">No settled days yet.</div>`;
    return;
  }

  const W = 1140, H = 310;
  const padL = 72, padR = 72, padT = 18;
  const eqTop = padT, eqBot = 204;
  const socTop = 224, socBot = 282;
  const barPad = 14;
  const plotW = W - padL - padR;

  const vals = [0];
  for (const r of rows) vals.push(r.cum_net, r.cum_pre);
  const sc = niceScale(Math.min(...vals), Math.max(...vals), 5);
  const n = rows.length;

  const xOf = (i) => n === 1 ? padL + plotW * 0.5 : padL + barPad + (i / (n - 1)) * (plotW - barPad * 2);
  const yEq = (v) => eqTop + (1 - (v - sc.min) / (sc.max - sc.min)) * (eqBot - eqTop);
  const ySoc = (pct) => socTop + (1 - pct / 100) * (socBot - socTop);

  // Top pane grid + crisp nice-round ticks
  const eqGrid = sc.ticks.map((v) => {
    const y = yEq(v);
    const isZero = v === 0;
    return `
      <line x1="${padL}" y1="${y.toFixed(1)}" x2="${W - padR}" y2="${y.toFixed(1)}"
        stroke="${isZero ? "var(--chart-zero)" : "var(--chart-grid)"}"
        stroke-width="${isZero ? "1.2" : "1"}"
        ${isZero ? 'stroke-dasharray="4 3"' : ""} />
      <text x="${padL - 10}" y="${(y + 4).toFixed(1)}" text-anchor="end" fill="${isZero ? "var(--muted)" : "var(--dim)"}" font-size="11" font-family="var(--mono)">${esc(fmtCompactUsd(v))}</text>
    `;
  }).join("");

  const gradId = `caisoArea_${scope}`;
  const zeroY = Math.min(eqBot, Math.max(eqTop, yEq(0)));
  const netPts = rows.map((r, i) => `${xOf(i).toFixed(1)},${yEq(r.cum_net).toFixed(1)}`).join(" ");
  const prePts = rows.map((r, i) => `${xOf(i).toFixed(1)},${yEq(r.cum_pre).toFixed(1)}`).join(" ");
  const areaPoly = n >= 2
    ? `<polygon points="${xOf(0).toFixed(1)},${zeroY.toFixed(1)} ${netPts} ${xOf(n - 1).toFixed(1)},${zeroY.toFixed(1)}" fill="url(#${gradId})" />`
    : "";

  // Right-edge endpoint value badge
  const last = rows[n - 1];
  const lastX = xOf(n - 1);
  const lastY = yEq(last.cum_net);
  const endpointCallout = `
    <circle cx="${lastX.toFixed(1)}" cy="${lastY.toFixed(1)}" r="3.8" fill="var(--pos)" stroke="var(--surface)" stroke-width="1.6" />
    <text x="${(lastX + 9).toFixed(1)}" y="${(lastY + 4).toFixed(1)}" fill="var(--pos)" font-size="11.5" font-weight="600" font-family="var(--mono)">${esc(fmtCompactUsd(last.cum_net, true))}</text>
  `;

  // Bottom synced SoC pane (compact paired bars against 50% start baseline)
  const soc50Y = ySoc(50);
  const socGrid = `
    <line x1="${padL}" y1="${socTop}" x2="${W - padR}" y2="${socTop}" stroke="var(--chart-grid)" stroke-width="1" />
    <line x1="${padL}" y1="${soc50Y.toFixed(1)}" x2="${W - padR}" y2="${soc50Y.toFixed(1)}" stroke="var(--chart-zero)" stroke-width="1" stroke-dasharray="3 3" />
    <line x1="${padL}" y1="${socBot}" x2="${W - padR}" y2="${socBot}" stroke="var(--chart-grid)" stroke-width="1" />
    <text x="${padL - 10}" y="${socTop + 8}" text-anchor="end" fill="var(--dim)" font-size="9.5" font-family="var(--mono)">SoC 100%</text>
    <text x="${padL - 10}" y="${(soc50Y + 3.5).toFixed(1)}" text-anchor="end" fill="var(--dim)" font-size="9.5" font-family="var(--mono)">50%</text>
    <text x="${padL - 10}" y="${socBot}" text-anchor="end" fill="var(--dim)" font-size="9.5" font-family="var(--mono)">0%</text>
  `;

  const slotW = n > 1 ? plotW / (n - 1) : 40;
  const barW = Math.max(3, Math.min(11, slotW * 0.24));
  const socBars = rows.map((r, i) => {
    const cx = xOf(i);
    let out = "";
    if (scope === "combined") {
      const h1 = Math.max(1.5, socBot - ySoc(r.sp15_soc));
      const h2 = Math.max(1.5, socBot - ySoc(r.np15_soc));
      out += `<rect x="${(cx - barW - 1).toFixed(1)}" y="${(socBot - h1).toFixed(1)}" width="${barW.toFixed(1)}" height="${h1.toFixed(1)}" rx="1.5" fill="var(--pos)" opacity="0.72" />`;
      out += `<rect x="${(cx + 1).toFixed(1)}" y="${(socBot - h2).toFixed(1)}" width="${barW.toFixed(1)}" height="${h2.toFixed(1)}" rx="1.5" fill="var(--accent)" opacity="0.72" />`;
    } else {
      const pct = scope === "sp15" ? r.sp15_soc : r.np15_soc;
      const h = Math.max(1.5, socBot - ySoc(pct));
      const bw = Math.min(16, barW * 1.45);
      out += `<rect x="${(cx - bw / 2).toFixed(1)}" y="${(socBot - h).toFixed(1)}" width="${bw.toFixed(1)}" height="${h.toFixed(1)}" rx="1.5" fill="${scope === "sp15" ? "var(--pos)" : "var(--accent)"}" opacity="0.75" />`;
    }
    return out;
  }).join("");

  // Shared X-axis labels
  const step = Math.max(1, Math.ceil(n / 9));
  const xLabels = rows.map((r, i) => {
    const isLast = i === n - 1;
    if (!isLast && i % step !== 0) return "";
    if (!isLast && Math.abs(lastX - xOf(i)) < 56) return "";
    return `<text x="${xOf(i).toFixed(1)}" y="${H - 6}" text-anchor="middle" fill="var(--dim)" font-size="10.5" font-family="var(--mono)">${esc(r.op_day.slice(5))}</text>`;
  }).join("");

  // Interactive hover crosshair + active point indicator + full-column hit overlay
  const hoverLayer = `
    <g class="hover-layer" style="display:none" pointer-events="none">
      <line class="crosshair-line" x1="0" y1="${eqTop}" x2="0" y2="${socBot}" stroke="var(--chart-crosshair)" stroke-width="1" stroke-dasharray="3 3" />
      <circle class="hover-dot-net" cx="0" cy="0" r="4.8" fill="var(--pos)" stroke="var(--surface)" stroke-width="2" />
      <circle class="hover-dot-pre" cx="0" cy="0" r="3.2" fill="var(--muted)" stroke="var(--surface)" stroke-width="1.5" />
    </g>
    <rect class="chart-hit-rect" x="${padL}" y="${eqTop}" width="${plotW}" height="${socBot - eqTop}" fill="transparent" style="cursor:pointer" />
  `;

  hostEl.innerHTML = `
    <svg class="chart-svg" viewBox="0 0 ${W} ${H}">
      <defs>
        <linearGradient id="${gradId}" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stop-color="var(--chart-area-top)" />
          <stop offset="100%" stop-color="var(--chart-area-bot)" />
        </linearGradient>
      </defs>
      ${eqGrid}
      ${areaPoly}
      <polyline fill="none" stroke="var(--muted)" stroke-width="1.4" stroke-dasharray="4 4" opacity="0.72" points="${prePts}" />
      <polyline fill="none" stroke="var(--pos)" stroke-width="2.2" stroke-linejoin="round" stroke-linecap="round" points="${netPts}" />
      ${endpointCallout}
      ${socGrid}
      ${socBars}
      ${xLabels}
      ${hoverLayer}
    </svg>
  `;

  const svg = hostEl.querySelector("svg");
  const hit = svg.querySelector(".chart-hit-rect");
  const hLayer = svg.querySelector(".hover-layer");
  const hLine = svg.querySelector(".crosshair-line");
  const hDotNet = svg.querySelector(".hover-dot-net");
  const hDotPre = svg.querySelector(".hover-dot-pre");
  let hoveredIdx = -1;

  const idxFromEvent = (ev) => {
    const rect = svg.getBoundingClientRect();
    const relX = ((ev.clientX - rect.left) / Math.max(1, rect.width)) * W;
    if (n === 1) return 0;
    const innerW = Math.max(1, plotW - barPad * 2);
    const t = Math.max(0, Math.min(1, (relX - (padL + barPad)) / innerW));
    return Math.round(t * (n - 1));
  };

  hit.addEventListener("mousemove", (ev) => {
    const idx = idxFromEvent(ev);
    hoveredIdx = idx;
    const r = rows[idx];
    const cx = xOf(idx);
    hLayer.style.display = "";
    hLine.setAttribute("x1", cx.toFixed(1));
    hLine.setAttribute("x2", cx.toFixed(1));
    hDotNet.setAttribute("cx", cx.toFixed(1));
    hDotNet.setAttribute("cy", yEq(r.cum_net).toFixed(1));
    hDotPre.setAttribute("cx", cx.toFixed(1));
    hDotPre.setAttribute("cy", yEq(r.cum_pre).toFixed(1));

    const socLines = scope === "combined"
      ? `<div class="tt-row"><span>SP15 / NP15 SoC</span><strong>${r.sp15_soc.toFixed(0)}% · ${r.np15_soc.toFixed(0)}%</strong></div>`
      : `<div class="tt-row"><span>End SoC</span><strong>${(scope === "sp15" ? r.sp15_soc : r.np15_soc).toFixed(1)}%</strong></div>`;

    tooltipEl.innerHTML = `
      <div class="tt-head">${esc(r.op_day)} <span style="color:var(--dim);font-weight:400">· click to audit</span></div>
      <div class="tt-row"><span>Day After GMC</span><strong class="${pnlClass(r.day_net)}">${esc(fmtSignedUsd(r.day_net, 0))}</strong></div>
      <div class="tt-row"><span>Cum After GMC</span><strong class="${pnlClass(r.cum_net)}">${esc(fmtSignedUsd(r.cum_net, 0))}</strong></div>
      <div class="tt-row"><span>Cum Pre-GMC</span><strong>${esc(fmtSignedUsd(r.cum_pre, 0))}</strong></div>
      ${socLines}
    `;
    tooltipEl.classList.remove("hidden");
    positionTooltip(stageEl, tooltipEl, cx / W);
  });

  hit.addEventListener("mouseleave", () => {
    hLayer.style.display = "none";
    tooltipEl.classList.add("hidden");
  });

  hit.addEventListener("click", (ev) => {
    const idx = hoveredIdx >= 0 ? hoveredIdx : idxFromEvent(ev);
    if (rows[idx]) onDayClick(rows[idx].op_day);
  });
}

/* ============================================================================
 * Simple Interactive Single-Pane Equity Curve (NYISO)
 * ========================================================================== */
function renderNyisoEquityChart(hostEl, stageEl, tooltipEl, rows, onDayClick) {
  if (!rows.length) {
    hostEl.innerHTML = `<div style="padding:36px;text-align:center;color:var(--dim)" class="mono">No settled days yet.</div>`;
    return;
  }
  const W = 1140, H = 220, padL = 62, padR = 72, padT = 18, padB = 30;
  const plotW = W - padL - padR;
  const vals = [0, ...rows.map((r) => r.cum_net_pnl)];
  const sc = niceScale(Math.min(...vals), Math.max(...vals), 5);
  const n = rows.length;
  const xOf = (i) => n === 1 ? padL + plotW * 0.5 : padL + (i / (n - 1)) * plotW;
  const yOf = (v) => padT + (1 - (v - sc.min) / (sc.max - sc.min)) * (H - padT - padB);

  const grid = sc.ticks.map((v) => {
    const y = yOf(v);
    const isZero = v === 0;
    return `
      <line x1="${padL}" y1="${y.toFixed(1)}" x2="${W - padR}" y2="${y.toFixed(1)}"
        stroke="${isZero ? "var(--chart-zero)" : "var(--chart-grid)"}"
        stroke-width="${isZero ? "1.2" : "1"}" ${isZero ? 'stroke-dasharray="4 3"' : ""} />
      <text x="${padL - 10}" y="${(y + 4).toFixed(1)}" text-anchor="end" fill="${isZero ? "var(--muted)" : "var(--dim)"}" font-size="11" font-family="var(--mono)">${esc(fmtCompactUsd(v))}</text>
    `;
  }).join("");

  const pts = rows.map((r, i) => `${xOf(i).toFixed(1)},${yOf(r.cum_net_pnl).toFixed(1)}`).join(" ");
  const zeroY = Math.min(H - padB, Math.max(padT, yOf(0)));
  const area = n >= 2
    ? `<polygon points="${xOf(0).toFixed(1)},${zeroY.toFixed(1)} ${pts} ${xOf(n - 1).toFixed(1)},${zeroY.toFixed(1)}" fill="url(#nyisoArea)" />`
    : "";

  const last = rows[n - 1];
  const lastX = xOf(n - 1);
  const lastY = yOf(last.cum_net_pnl);
  const step = Math.max(1, Math.ceil(n / 9));
  const xLabels = rows.map((r, i) => {
    const isLast = i === n - 1;
    if (!isLast && i % step !== 0) return "";
    if (!isLast && Math.abs(lastX - xOf(i)) < 56) return "";
    return `<text x="${xOf(i).toFixed(1)}" y="${H - 8}" text-anchor="middle" fill="var(--dim)" font-size="10.5" font-family="var(--mono)">${esc(r.op_day.slice(5))}</text>`;
  }).join("");

  hostEl.innerHTML = `
    <svg class="chart-svg" viewBox="0 0 ${W} ${H}">
      <defs>
        <linearGradient id="nyisoArea" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stop-color="var(--chart-area-top)" />
          <stop offset="100%" stop-color="var(--chart-area-bot)" />
        </linearGradient>
      </defs>
      ${grid}
      ${area}
      <polyline fill="none" stroke="var(--pos)" stroke-width="2.2" stroke-linejoin="round" points="${pts}" />
      <circle cx="${lastX.toFixed(1)}" cy="${lastY.toFixed(1)}" r="3.6" fill="var(--pos)" stroke="var(--surface)" stroke-width="1.5" />
      <text x="${(lastX + 9).toFixed(1)}" y="${(lastY + 4).toFixed(1)}" fill="var(--pos)" font-size="11.5" font-weight="600" font-family="var(--mono)">${esc(fmtSignedUsd(last.cum_net_pnl, 0))}</text>
      ${xLabels}
      <g class="hover-layer" style="display:none" pointer-events="none">
        <line class="crosshair-line" x1="0" y1="${padT}" x2="0" y2="${H - padB}" stroke="var(--chart-crosshair)" stroke-width="1" stroke-dasharray="3 3" />
        <circle class="hover-dot" cx="0" cy="0" r="4.6" fill="var(--pos)" stroke="var(--surface)" stroke-width="2" />
      </g>
      <rect class="chart-hit-rect" x="${padL}" y="${padT}" width="${plotW}" height="${H - padT - padB}" fill="transparent" style="cursor:pointer" />
    </svg>
  `;

  const svg = hostEl.querySelector("svg");
  const hit = svg.querySelector(".chart-hit-rect");
  const hLayer = svg.querySelector(".hover-layer");
  const hLine = svg.querySelector(".crosshair-line");
  const hDot = svg.querySelector(".hover-dot");
  let hoveredIdx = -1;

  const idxFromEvent = (ev) => {
    const rect = svg.getBoundingClientRect();
    const relX = ((ev.clientX - rect.left) / Math.max(1, rect.width)) * W;
    if (n === 1) return 0;
    return Math.round(Math.max(0, Math.min(1, (relX - padL) / plotW)) * (n - 1));
  };

  hit.addEventListener("mousemove", (ev) => {
    const idx = idxFromEvent(ev);
    hoveredIdx = idx;
    const r = rows[idx];
    const cx = xOf(idx);
    hLayer.style.display = "";
    hLine.setAttribute("x1", cx.toFixed(1));
    hLine.setAttribute("x2", cx.toFixed(1));
    hDot.setAttribute("cx", cx.toFixed(1));
    hDot.setAttribute("cy", yOf(r.cum_net_pnl).toFixed(1));
    tooltipEl.innerHTML = `
      <div class="tt-head">${esc(r.op_day)}</div>
      <div class="tt-row"><span>Cleared MW</span><strong>${Number(r.cleared_mw).toFixed(1)} MW</strong></div>
      <div class="tt-row"><span>Day Net P&amp;L</span><strong class="${pnlClass(r.net_pnl)}">${esc(fmtSignedUsd(r.net_pnl, 2))}</strong></div>
      <div class="tt-row"><span>Cum Net P&amp;L</span><strong class="${pnlClass(r.cum_net_pnl)}">${esc(fmtSignedUsd(r.cum_net_pnl, 2))}</strong></div>
    `;
    tooltipEl.classList.remove("hidden");
    positionTooltip(stageEl, tooltipEl, cx / W);
  });
  hit.addEventListener("mouseleave", () => { hLayer.style.display = "none"; tooltipEl.classList.add("hidden"); });
  hit.addEventListener("click", (ev) => {
    const idx = hoveredIdx >= 0 ? hoveredIdx : idxFromEvent(ev);
    if (rows[idx]) onDayClick(rows[idx].op_day);
  });
}

/* ============================================================================
 * Interactive Step-Line 24h Committed Bellman Policy Curve (Drawer & Showcase)
 * ========================================================================== */
function buildStepPolylinePoints(arr, xLeftOf, xRightOf, yOf) {
  const pts = [];
  for (let i = 0; i < arr.length; i++) {
    const y = yOf(arr[i]).toFixed(1);
    pts.push(`${xLeftOf(i).toFixed(1)},${y}`);
    pts.push(`${xRightOf(i).toFixed(1)},${y}`);
  }
  return pts.join(" ");
}

function renderPolicyCurveSvg(hostEl, stageEl, tooltipEl, curveData, wide = false) {
  if (!curveData || !Array.isArray(curveData.hours) || !curveData.hours.length) {
    hostEl.innerHTML = `<div style="padding:22px;text-align:center;color:var(--dim)" class="mono">No policy curve data available.</div>`;
    return;
  }
  const { hours, dam, chg_bid: chg, dis_ask: dis } = curveData;
  const n = hours.length;
  const W = wide ? 1140 : 560;
  const H = wide ? 218 : 208;
  const padL = 58, padR = 20, padT = 24, padB = 30;
  const plotW = W - padL - padR;

  const vals = [0, ...dam, ...chg, ...dis].filter((v) => Number.isFinite(v));
  const sc = niceScale(Math.min(...vals), Math.max(...vals), 5);

  const slotW = plotW / n;
  const xLeft = (i) => padL + i * slotW;
  const xRight = (i) => padL + (i + 1) * slotW;
  const xMid = (i) => padL + (i + 0.5) * slotW;
  const yOf = (v) => padT + (1 - (v - sc.min) / (sc.max - sc.min)) * (H - padT - padB);

  const grid = sc.ticks.map((v) => {
    const y = yOf(v);
    const isZero = v === 0;
    return `
      <line x1="${padL}" y1="${y.toFixed(1)}" x2="${W - padR}" y2="${y.toFixed(1)}"
        stroke="${isZero ? "var(--chart-zero)" : "var(--chart-grid)"}"
        stroke-width="${isZero ? "1.2" : "1"}" ${isZero ? 'stroke-dasharray="4 3"' : ""} />
      <text x="${padL - 8}" y="${(y + 3.5).toFixed(1)}" text-anchor="end" fill="${isZero ? "var(--muted)" : "var(--dim)"}" font-size="10.5" font-family="var(--mono)">${esc(fmtUsd(v, 0))}</text>
    `;
  }).join("");

  const yUnitLabel = `<text x="${padL - 8}" y="11" text-anchor="end" fill="var(--dim)" font-size="9.5" font-family="var(--mono)">$/MWh</text>`;

  // Deadband step polygon between chg_bid (lower) and dis_ask (upper)
  const upperStep = [];
  const lowerStepRev = [];
  for (let i = 0; i < n; i++) {
    upperStep.push(`${xLeft(i).toFixed(1)},${yOf(dis[i]).toFixed(1)}`, `${xRight(i).toFixed(1)},${yOf(dis[i]).toFixed(1)}`);
  }
  for (let i = n - 1; i >= 0; i--) {
    lowerStepRev.push(`${xRight(i).toFixed(1)},${yOf(chg[i]).toFixed(1)}`, `${xLeft(i).toFixed(1)},${yOf(chg[i]).toFixed(1)}`);
  }
  const deadbandPoly = `<polygon points="${upperStep.join(" ")} ${lowerStepRev.join(" ")}" fill="var(--chart-deadband)" />`;

  const disStep = buildStepPolylinePoints(dis, xLeft, xRight, yOf);
  const chgStep = buildStepPolylinePoints(chg, xLeft, xRight, yOf);
  const damStep = buildStepPolylinePoints(dam, xLeft, xRight, yOf);

  // Regime dots on hours where DAM crosses committed thresholds (brass = discharge revenue, emerald = charge)
  const regimeDots = dam.map((v, i) => {
    const isChg = v <= chg[i];
    const isDis = v >= dis[i];
    if (!isChg && !isDis) return "";
    const fill = isDis ? "var(--accent)" : "var(--pos)";
    return `<circle cx="${xMid(i).toFixed(1)}" cy="${yOf(v).toFixed(1)}" r="3.4" fill="${fill}" stroke="var(--surface)" stroke-width="1.3" />`;
  }).join("");

  // Even 4-hour PT ticks + timezone suffix
  const xTicks = hours.map((h, i) => {
    if (i % 4 !== 0) return "";
    return `<text x="${xMid(i).toFixed(1)}" y="${H - 8}" text-anchor="middle" fill="var(--dim)" font-size="10" font-family="var(--mono)">${esc(h)}</text>`;
  }).join("") + `<text x="${W - padR}" y="${H - 8}" text-anchor="end" fill="var(--dim)" font-size="9.5" font-family="var(--mono)">PT</text>`;

  hostEl.innerHTML = `
    <svg class="chart-svg" viewBox="0 0 ${W} ${H}">
      ${yUnitLabel}
      ${grid}
      ${deadbandPoly}
      <polyline fill="none" stroke="var(--accent)" stroke-width="1.6" stroke-dasharray="4 3" points="${disStep}" />
      <polyline fill="none" stroke="var(--pos)" stroke-width="1.6" stroke-dasharray="4 3" points="${chgStep}" />
      <polyline fill="none" stroke="var(--ink)" stroke-width="2.1" points="${damStep}" />
      ${regimeDots}
      <g class="hover-layer" style="display:none" pointer-events="none">
        <rect class="hover-band" x="0" y="${padT}" width="${slotW.toFixed(1)}" height="${H - padT - padB}" fill="var(--chart-crosshair)" opacity="0.22" />
        <circle class="hover-dam-dot" cx="0" cy="0" r="4.4" fill="var(--ink)" stroke="var(--surface)" stroke-width="1.8" />
      </g>
      <rect class="chart-hit-rect" x="${padL}" y="${padT}" width="${plotW}" height="${H - padT - padB}" fill="transparent" style="cursor:crosshair" />
      ${xTicks}
    </svg>
  `;

  if (!stageEl || !tooltipEl) return;
  const svg = hostEl.querySelector("svg");
  const hit = svg.querySelector(".chart-hit-rect");
  const hLayer = svg.querySelector(".hover-layer");
  const hBand = svg.querySelector(".hover-band");
  const hDot = svg.querySelector(".hover-dam-dot");

  hit.addEventListener("mousemove", (ev) => {
    const rect = svg.getBoundingClientRect();
    const relX = ((ev.clientX - rect.left) / Math.max(1, rect.width)) * W;
    const idx = Math.max(0, Math.min(n - 1, Math.floor((relX - padL) / slotW)));
    const v = dam[idx], cb = chg[idx], da = dis[idx];
    const regime = v >= da ? "DISCHARGE REGIME" : (v <= cb ? "CHARGE REGIME" : "DEADBAND (HOLD)");
    const regCls = v >= da ? "accent" : (v <= cb ? "pos" : "");

    hLayer.style.display = "";
    hBand.setAttribute("x", xLeft(idx).toFixed(1));
    hDot.setAttribute("cx", xMid(idx).toFixed(1));
    hDot.setAttribute("cy", yOf(v).toFixed(1));

    tooltipEl.innerHTML = `
      <div class="tt-head">${esc(hours[idx])} PT · <span class="${regCls}">${regime}</span></div>
      <div class="tt-row"><span>Cleared DAM</span><strong>${esc(fmtUsd(v, 2))}/MWh</strong></div>
      <div class="tt-row"><span>Discharge Ask</span><strong class="accent">${esc(fmtUsd(da, 2))}/MWh</strong></div>
      <div class="tt-row"><span>Charge Bid</span><strong class="pos">${esc(fmtUsd(cb, 2))}/MWh</strong></div>
    `;
    tooltipEl.classList.remove("hidden");
    positionTooltip(stageEl, tooltipEl, xMid(idx) / W);
  });

  hit.addEventListener("mouseleave", () => {
    hLayer.style.display = "none";
    tooltipEl.classList.add("hidden");
  });
}

/* ============================================================================
 * Render Top Bar & Cryptographic Provenance Modal
 * ========================================================================== */
function renderTopBar() {
  const { meta, books } = LEDGER;
  const caiso = books.caiso;
  const nyiso = books.nyiso;

  const pill = $("#open-provenance-btn");
  pill.classList.remove("status-loading", "status-pass", "status-fail");
  pill.classList.add(meta.verify_status === "PASS" ? "status-pass" : "status-fail");
  const minTsa = Number(meta.min_tsa_count || 0);
  $("#verify-status-text").textContent = meta.verify_status === "PASS"
    ? `Verified · ${minTsa}× TSA`
    : "Verification Failed";

  const totalDays = Number(caiso.total_window_days || 91);
  const startMs = Date.parse(`${caiso.live_window_start}T00:00:00Z`);
  const builtDateStr = String(meta.built_at_utc || "").slice(0, 10);
  const builtMs = Date.parse(`${builtDateStr}T00:00:00Z`);
  const elapsedDay = (!Number.isNaN(startMs) && !Number.isNaN(builtMs))
    ? Math.max(1, Math.min(totalDays, Math.floor((builtMs - startMs) / 86400000) + 1))
    : Math.max(caiso.settled_count, nyiso.settled_count, 1);

  $("#window-progress-pill").textContent = `Day ${elapsedDay}/${totalDays}`;
  $("#caiso-window-range").textContent = `${caiso.live_window_start} → ${caiso.live_window_end}`;
  $("#tab-caiso-pill").textContent = `${Number(caiso.settled_count)}d`;
  $("#tab-nyiso-pill").textContent = `${Number(nyiso.settled_count)}d`;
  $("#tab-commits-pill").textContent = `${Number(caiso.committed_count) + Number(nyiso.committed_count)}`;
  $("#footer-compiled").textContent = `HEAD ${String(meta.ledger_head_sha || "").slice(0, 10)} · Compiled ${meta.built_at_utc}`;
}

function openProvenanceModal() {
  const { meta, books } = LEDGER;
  const caiso = books.caiso;
  const nyiso = books.nyiso;
  const allAddenda = [
    ...caiso.addenda.map((a) => ({ iso: "CAISO", ...a })),
    ...nyiso.addenda.map((a) => ({ iso: "NYISO", ...a })),
  ];

  $("#prov-modal-body").innerHTML = `
    <div class="drawer-block">
      <h4 class="block-title">Build Gate &amp; Immutable Ledger Anchors</h4>
      <div class="kv-list">
        <div class="kv-row">
          <span class="kv-k">OpenSSL 3 Build Gate</span>
          <span class="kv-v ${meta.verify_status === "PASS" ? "pos" : "neg"}">
            ${esc(meta.verify_status)} · ${Number(meta.min_tsa_count || 0)}× RFC 3161 TSA (${esc((meta.tsa_authorities || []).join(", "))})
          </span>
        </div>
        <div class="kv-row">
          <span class="kv-k">Pinned Ledger HEAD</span>
          <span class="kv-v mono">
            <span title="${esc(meta.ledger_head_sha)}">${esc(shortHash(meta.ledger_head_sha, 12, 8))}</span>
            <button class="copy-mini" data-copy="${esc(meta.ledger_head_sha)}" type="button">Copy</button>
          </span>
        </div>
        <div class="kv-row">
          <span class="kv-k">CAISO Genesis H0</span>
          <span class="kv-v mono">
            <span title="${esc(caiso.h0)}">${esc(shortHash(caiso.h0, 12, 8))}</span>
            <button class="copy-mini" data-copy="${esc(caiso.h0)}" type="button">Copy</button>
          </span>
        </div>
        <div class="kv-row">
          <span class="kv-k">NYISO Genesis H0</span>
          <span class="kv-v mono">
            <span title="${esc(nyiso.h0)}">${esc(shortHash(nyiso.h0, 12, 8))}</span>
            <button class="copy-mini" data-copy="${esc(nyiso.h0)}" type="button">Copy</button>
          </span>
        </div>
        <div class="kv-row">
          <span class="kv-k">Pinned Live Code SHAs</span>
          <span class="kv-v mono">CAISO ${esc(String(caiso.active_code_sha || "").slice(0, 8))} · NYISO ${esc(String(nyiso.active_code_sha || "").slice(0, 8))}</span>
        </div>
        <div class="kv-row">
          <span class="kv-k">CI Verification Logs</span>
          <span class="kv-v"><a href="${esc(safeGithubHttpsUrl(meta.ci_workflow_url))}" target="_blank" rel="noopener">GitHub Actions verify.yml ↗</a></span>
        </div>
      </div>
    </div>

    <div class="drawer-block">
      <h4 class="block-title">Zero-Dependency Offline Verification (Python 3 + OpenSSL 3)</h4>
      <div class="cli-box">
        <code class="mono">${esc(meta.cli_verify_cmd)}</code>
        <button class="copy-mini" data-copy="${esc(meta.cli_verify_cmd)}" type="button">Copy</button>
      </div>
      <div style="font-size:12px;color:var(--muted)">
        Verifies Genesis H0, unbroken daily chains, 4 hardcoded public TSA root certificates (zero trust in repo .pem files), pre-gate margins, and reveal schemas strictly from <span class="mono">git archive HEAD</span>.
      </div>
    </div>

    <div class="drawer-block">
      <h4 class="block-title">TSA-Stamped Operational Addenda (${allAddenda.length})</h4>
      <div class="addenda-list">
        ${allAddenda.map((a) => `
          <div class="addendum-row">
            <div>
              <span class="badge badge-brass" style="margin-right:6px">${esc(a.iso)}</span>
              <a href="${esc(safeGithubHttpsUrl(a.raw_url))}" target="_blank" rel="noopener">${esc(a.filename)}</a>
              <div class="mono" style="font-size:11px;color:var(--dim);margin-top:2px">
                Pinned SHA: ${esc((a.pinned_code_shas || []).map((s) => s.slice(0, 10)).join(", ") || "—")}
              </div>
            </div>
            <span class="badge ${a.h0_bound ? "badge-green" : "badge-red"}">${a.h0_bound ? "H0-BOUND" : "UNBOUND"} · ${Number(a.tsas.length)}× TSA</span>
          </div>
        `).join("")}
      </div>
    </div>

    <div class="drawer-block">
      <h4 class="block-title">Append-Only Transparency Note</h4>
      <div style="font-size:12px;color:var(--muted)">
        Legacy root <span class="mono">prereg.json</span> (PJM, 2026-12-11) is preserved append-only in the ledger repository; it was aborted prior to Day-1 execution (0 commitments, 0 trades) due to third-party API row caps. Inspect explicitly via <span class="mono">python3 verify.py pjm</span>.
      </div>
    </div>
  `;

  $("#prov-modal-body").querySelectorAll("[data-copy]").forEach((btn) => {
    btn.addEventListener("click", () => copyText(btn.dataset.copy, btn));
  });

  $("#prov-backdrop").classList.remove("hidden");
  $("#prov-modal").classList.remove("hidden");
  document.body.classList.add("modal-open");
}

function closeProvenanceModal() {
  $("#prov-backdrop").classList.add("hidden");
  $("#prov-modal").classList.add("hidden");
  if ($("#audit-drawer").classList.contains("hidden")) {
    document.body.classList.remove("modal-open");
  }
}

/* ============================================================================
 * Book I: CAISO 4h Physical BESS
 * ========================================================================== */
function renderCaisoPortfolioStrip(caiso, rows) {
  const ts = caiso.tearsheet_summary;
  const hubs = (ts && ts.hubs) ? ts.hubs : [];
  const lastRow = rows.length ? rows[rows.length - 1] : null;
  const cumPre = lastRow ? Number(lastRow["cum_net_pnl_$"] || 0) : 0;
  const cumAfter = lastRow ? Number(lastRow["cum_after_gmc_$"] || 0) : 0;
  const totalInvMtm = hubs.reduce((acc, h) => acc + (parseMoneyNumber(h.inv_mtm) || 0), 0);
  const econAfterGmc = cumAfter + totalInvMtm;
  const settledN = Number(caiso.settled_count || 0);
  const unscoredN = Number(caiso.unscored_count || 0);
  const totalDays = Number(caiso.total_window_days || 91);

  $("#caiso-portfolio-strip").innerHTML = `
    <div class="kpi-cell">
      <span class="kpi-label">Combined Net (After $0.50 GMC)</span>
      <span class="kpi-val ${pnlClass(cumAfter)}">${esc(fmtSignedUsd(cumAfter, 0))}</span>
      <span class="kpi-sub mono">SP15 + NP15 realized cash after fees</span>
    </div>
    <div class="kpi-cell">
      <span class="kpi-label">Pre-GMC Dispatch Net</span>
      <span class="kpi-val">${esc(fmtSignedUsd(cumPre, 0))}</span>
      <span class="kpi-sub mono">GMC drag: ${esc(fmtUsd(cumPre - cumAfter, 0))} (2026 real rate ~$0.36/MWh)</span>
    </div>
    <div class="kpi-cell">
      <span class="kpi-label">Economic Net (incl. Inv MTM)</span>
      <span class="kpi-val ${pnlClass(econAfterGmc)}">${esc(fmtSignedUsd(econAfterGmc, 0))}</span>
      <span class="kpi-sub mono">Stored battery MTM: ${esc(fmtSignedUsd(totalInvMtm, 0))}</span>
    </div>
    <div class="kpi-cell">
      <span class="kpi-label">Settled Forward Window</span>
      <span class="kpi-val">${settledN} <span style="font-size:16px;font-weight:400;color:var(--dim)">/ ${totalDays}d</span></span>
      <span class="kpi-sub mono ${unscoredN > 0 ? "neg" : "pos"}">UNSCORED=${unscoredN} · ${Number(caiso.committed_count)} committed</span>
    </div>
  `;
}

function renderCaisoHubCards(caiso) {
  const ts = caiso.tearsheet_summary;
  const rawHubs = (ts && ts.hubs) ? [...ts.hubs] : [];
  // Put SP15 (primary star hub) FIRST on the left!
  rawHubs.sort((a, b) => (a.hub.includes("SP15") ? -1 : (b.hub.includes("SP15") ? 1 : 0)));

  $("#caiso-hub-cards").innerHTML = rawHubs.map((h) => {
    const isSp15 = h.hub.includes("SP15");
    const regionTitle = isSp15 ? "Southern California (SP15)" : "Northern California (NP15)";
    const rawStr = String(h.mtm_adj_capture || "");
    const mtmHeadline = rawStr.split("(")[0].trim();
    const rawMatch = rawStr.match(/\(([^)]+)\)/);
    const rawCashSub = rawMatch ? `Raw cash ${rawMatch[1]}` : "";
    const pctNum = parsePctNumber(mtmHeadline);
    const benchPct = isSp15 ? 60.26 : 58.44;

    // Honest capture color semantics: don't celebrate <50%-of-holdout with bright profit green
    let capCls = "pos";
    let fillCls = "";
    if (pctNum !== null && pctNum < 0) {
      capCls = "neg";
      fillCls = "neg-fill";
    } else if (pctNum !== null && pctNum < benchPct * 0.65) {
      capCls = "warn";
      fillCls = "warn-fill";
    }
    const barWidth = pctNum === null ? 0 : Math.min(100, Math.max(0, pctNum));

    // Split "$1.746 (52.85% MTM)" cleanly so nothing wraps awkwardly mid-parenthesis
    const afterGmcRaw = String(h.after_gmc || "");
    const afterRate = afterGmcRaw.split("(")[0].trim();
    const afterSubMatch = afterGmcRaw.match(/\(([^)]+)\)/);
    const afterSub = afterSubMatch ? afterSubMatch[1] : "";

    const invClean = cleanSignedMoneyStr(h.inv_mtm);
    const invCls = invClean.startsWith("+") ? "pos" : (invClean.startsWith("-") ? "neg" : "");

    return `
      <div class="hub-card">
        <div class="hub-head">
          <div>
            <div class="hub-title">${esc(regionTitle)}</div>
            <span class="hub-node mono">${esc(h.hub)}</span>
          </div>
          <div class="hub-capture-wrap">
            <div class="hub-capture ${capCls}">${esc(mtmHeadline)}</div>
            <div class="hub-capture-sub mono">MTM-Adj Oracle · ${esc(rawCashSub)}</div>
          </div>
        </div>

        <div class="gauge-wrap">
          <div class="gauge-track" title="MTM-Adj Capture (${esc(mtmHeadline)}) vs ${benchPct}% 2-year holdout reference">
            <div class="gauge-fill ${fillCls}" style="width:${barWidth.toFixed(1)}%"></div>
            <div class="gauge-bench" style="left:${benchPct}%" title="2-yr holdout reference: ${benchPct}%"></div>
          </div>
          <div class="gauge-axis mono">
            <span class="gauge-axis-left">0%</span>
            <span class="gauge-axis-bench" style="left:${benchPct}%">Holdout ${benchPct}%</span>
            <span class="gauge-axis-right">100%</span>
          </div>
        </div>

        <div class="hub-metrics">
          <div class="hm-item">
            <span class="hm-k">Pre-GMC Net P&amp;L</span>
            <span class="hm-v mono">${esc(h.gross_pnl)}</span>
          </div>
          <div class="hm-item">
            <span class="hm-k">Dispatch Rate</span>
            <span class="hm-v mono">${esc(h.kw_mo)}/kW-mo</span>
          </div>
          <div class="hm-item">
            <span class="hm-k">Window Oracle</span>
            <span class="hm-v mono">${esc(h.window_oracle_kw_mo)}/kW-mo</span>
          </div>
          <div class="hm-item">
            <span class="hm-k">After $0.50 GMC</span>
            <span class="hm-v mono">${esc(afterRate)}/kW-mo</span>
            ${afterSub ? `<span class="hm-sub mono">${esc(afterSub)}</span>` : ""}
          </div>
          <div class="hm-item">
            <span class="hm-k">Avg Cyc · End SoC</span>
            <span class="hm-v mono">${esc(h.avg_cyc_d)}c · ${esc(h.end_soc)}</span>
          </div>
          <div class="hm-item">
            <span class="hm-k">Inventory MTM</span>
            <span class="hm-v mono ${invCls}">${esc(invClean)}</span>
          </div>
        </div>
      </div>
    `;
  }).join("");
}

function renderPolicyMetricsStrip(container, pnlRow, curveData, hubKey, compact = false) {
  const isSp = hubKey.includes("SP15");
  const dayPnl = pnlRow ? Number(pnlRow[isSp ? "sp15_net_pnl_$" : "np15_net_pnl_$"]) : null;
  const dayOra = pnlRow ? Number(pnlRow[isSp ? "sp15_day_oracle_$" : "np15_day_oracle_$"]) : null;
  const dayCyc = pnlRow ? Number(pnlRow[isSp ? "sp15_cyc" : "np15_cyc"]) : null;
  const daySoc = pnlRow ? Number(pnlRow[isSp ? "sp15_end_soc" : "np15_end_soc"]) * 100 : null;
  const capPct = (dayPnl !== null && dayOra !== null && dayOra > 1) ? (dayPnl / dayOra) * 100 : null;
  const muVal = curveData && curveData.mu_cyc !== undefined ? `$${Number(curveData.mu_cyc).toFixed(2)}/MWh` : "—";

  container.innerHTML = `
    <div class="sm-cell"><span class="sm-k">Realized Pre-GMC</span><span class="sm-v mono ${dayPnl !== null ? pnlClass(dayPnl) : ""}">${dayPnl !== null ? esc(fmtSignedUsd(dayPnl, 0)) : "—"}</span></div>
    <div class="sm-cell"><span class="sm-k">Day Oracle</span><span class="sm-v mono">${dayOra !== null ? esc(fmtUsd(dayOra, 0)) : "—"}</span></div>
    <div class="sm-cell"><span class="sm-k">Day Capture</span><span class="sm-v mono ${capPct !== null ? (capPct >= 0 ? "pos" : "neg") : ""}">${capPct !== null ? `${capPct.toFixed(1)}%` : "—"}</span></div>
    <div class="sm-cell"><span class="sm-k">Cycles · End SoC</span><span class="sm-v mono">${dayCyc !== null ? `${dayCyc.toFixed(2)}c · ${daySoc.toFixed(0)}%` : "—"}</span></div>
    <div class="sm-cell" title="Lagrangian daily cycle-cap shadow price enforcing the 1.5 cycles/day physical warranty ceiling"><span class="sm-k">Cycle Shadow μ ⓘ</span><span class="sm-v mono">${esc(muVal)}</span></div>
  `;
}

function renderLatestPolicyShowcase(caiso, rows) {
  const card = $("#caiso-policy-showcase");
  // Find latest revealed CAISO commit that has policy_curves
  const revWithCurves = [...caiso.commits].reverse().find(
    (c) => c.revealed && c.reveal && c.reveal.policy_curves
  );
  if (!revWithCurves) {
    card.classList.add("hidden");
    return;
  }
  card.classList.remove("hidden");
  const opDay = revWithCurves.op_day;
  const pcurves = revWithCurves.reveal.policy_curves;
  const pnlRow = rows.find((r) => r.op_day === opDay) || null;
  $("#showcase-op-day").textContent = opDay;

  const draw = (hubKey) => {
    const hc = pcurves[hubKey] || Object.values(pcurves)[0];
    renderPolicyCurveSvg($("#showcase-policy-chart"), $("#showcase-policy-stage"), $("#showcase-policy-tooltip"), hc, true);
    renderPolicyMetricsStrip($("#showcase-policy-meta"), pnlRow, hc, hubKey);
  };
  draw("TH_SP15_GEN-APND");

  $("#showcase-hub-toggle").querySelectorAll(".seg-btn").forEach((btn) => {
    btn.onclick = () => {
      $("#showcase-hub-toggle").querySelectorAll(".seg-btn").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      draw(btn.dataset.hub);
    };
  });
  $("#showcase-audit-btn").onclick = () => openDrawerByDay("caiso", opDay);
}

function renderCaisoTable(caiso, rows) {
  const settledN = Number(caiso.settled_count || 0);
  const unscoredN = Number(caiso.unscored_count || 0);
  const badge = $("#caiso-settled-badge");
  badge.textContent = `${settledN} settled · UNSCORED=${unscoredN}`;
  badge.className = unscoredN > 0 ? "mono muted-tag neg" : "mono muted-tag";

  const enriched = rows.map((r) => {
    const dayOra = Number(r["sp15_day_oracle_$"] || 0) + Number(r["np15_day_oracle_$"] || 0);
    const dayPre = Number(r["total_net_pnl_$"] || 0);
    const dayCap = dayOra > 1 ? (dayPre / dayOra) * 100 : null;
    return { ...r, day_capture_pct: dayCap };
  });

  const { key, dir } = CAISO_SORT;
  enriched.sort((a, b) => {
    const av = a[key], bv = b[key];
    let cmp = 0;
    if (key === "op_day") cmp = String(av).localeCompare(String(bv));
    else cmp = Number(av ?? -1e12) - Number(bv ?? -1e12);
    return dir === "asc" ? cmp : -cmp;
  });

  // Update header sort arrows
  $("#caiso-table thead").querySelectorAll("th.sortable").forEach((th) => {
    th.classList.remove("sort-asc", "sort-desc");
    if (th.dataset.sort === key) th.classList.add(dir === "asc" ? "sort-asc" : "sort-desc");
  });

  const tbody = $("#caiso-table tbody");
  tbody.innerHTML = enriched.map((r) => {
    const st = String(r.status || "ACTIVE").toUpperCase();
    const anomHtml = st === "UNSCORED"
      ? `<span class="anom-tag anom-red">UNSCORED</span>`
      : (st === "NO_TRADE" ? `<span class="anom-tag anom-amber">NO_TRADE</span>` : "");
    const spSoc = Math.max(0, Math.min(100, Number(r.sp15_end_soc) * 100));
    const npSoc = Math.max(0, Math.min(100, Number(r.np15_end_soc) * 100));
    const isSel = ACTIVE_DRAWER && ACTIVE_DRAWER.bookKey === "caiso" && ACTIVE_DRAWER.opDay === r.op_day;
    const capTxt = r.day_capture_pct !== null ? `${r.day_capture_pct.toFixed(0)}%` : "—";
    const capCls = r.day_capture_pct !== null ? (r.day_capture_pct >= 0 ? "pos" : "neg") : "flat";

    return `
      <tr data-day="${esc(r.op_day)}" tabindex="0" class="${isSel ? "row-selected" : ""}">
        <td class="mono"><span class="day-cell">${esc(r.op_day)}${anomHtml}</span></td>
        <td class="num ${pnlClass(r["sp15_net_pnl_$"])}" title="${esc(fmtSignedUsd(r["sp15_net_pnl_$"], 2))}">${esc(fmtSignedUsd(r["sp15_net_pnl_$"], 0))}</td>
        <td class="num">
          <span class="soc-pair">
            <span class="soc-cyc">${Number(r.sp15_cyc).toFixed(2)}c</span>
            <span class="soc-pct">${spSoc.toFixed(0)}%</span>
            <span class="soc-bar" title="SP15 End SoC ${spSoc.toFixed(1)}%"><span class="soc-bar-fill" style="width:${spSoc.toFixed(0)}%"></span></span>
          </span>
        </td>
        <td class="num ${pnlClass(r["np15_net_pnl_$"])}" title="${esc(fmtSignedUsd(r["np15_net_pnl_$"], 2))}">${esc(fmtSignedUsd(r["np15_net_pnl_$"], 0))}</td>
        <td class="num">
          <span class="soc-pair">
            <span class="soc-cyc">${Number(r.np15_cyc).toFixed(2)}c</span>
            <span class="soc-pct">${npSoc.toFixed(0)}%</span>
            <span class="soc-bar" title="NP15 End SoC ${npSoc.toFixed(1)}%"><span class="soc-bar-fill" style="width:${npSoc.toFixed(0)}%"></span></span>
          </span>
        </td>
        <td class="num ${pnlClass(r["total_after_gmc_$"])}" style="font-weight:600" title="Pre-GMC ${esc(fmtSignedUsd(r["total_net_pnl_$"], 2))} · After GMC ${esc(fmtSignedUsd(r["total_after_gmc_$"], 2))}">${esc(fmtSignedUsd(r["total_after_gmc_$"], 0))}</td>
        <td class="num" title="${esc(fmtSignedUsd(r["cum_after_gmc_$"], 2))}">${esc(fmtSignedUsd(r["cum_after_gmc_$"], 0))}</td>
        <td class="num ${capCls}">${capTxt}</td>
        <td class="num col-arrow"><span class="row-arrow" aria-hidden="true">→</span></td>
      </tr>
    `;
  }).join("");

  tbody.querySelectorAll("tr").forEach((tr) => {
    tr.addEventListener("click", () => openDrawerByDay("caiso", tr.dataset.day));
    tr.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") { e.preventDefault(); openDrawerByDay("caiso", tr.dataset.day); }
    });
  });

  // Totals / Averages tfoot
  if (rows.length) {
    const sumSp = rows.reduce((a, r) => a + Number(r["sp15_net_pnl_$"] || 0), 0);
    const sumNp = rows.reduce((a, r) => a + Number(r["np15_net_pnl_$"] || 0), 0);
    const avgSpCyc = rows.reduce((a, r) => a + Number(r.sp15_cyc || 0), 0) / rows.length;
    const avgNpCyc = rows.reduce((a, r) => a + Number(r.np15_cyc || 0), 0) / rows.length;
    const last = rows[rows.length - 1];
    const sumAfter = Number(last["cum_after_gmc_$"] || 0);
    const sumPre = Number(last["cum_net_pnl_$"] || 0);
    const sumOra = rows.reduce((a, r) => a + Number(r["sp15_day_oracle_$"] || 0) + Number(r["np15_day_oracle_$"] || 0), 0);
    const avgCap = sumOra > 1 ? (sumPre / sumOra) * 100 : null;

    $("#caiso-table-foot").innerHTML = `
      <tr>
        <td class="mono">Total / Avg (${rows.length}d)</td>
        <td class="num ${pnlClass(sumSp)}">${esc(fmtSignedUsd(sumSp, 0))}</td>
        <td class="num mono" style="color:var(--muted)">${avgSpCyc.toFixed(2)}c avg</td>
        <td class="num ${pnlClass(sumNp)}">${esc(fmtSignedUsd(sumNp, 0))}</td>
        <td class="num mono" style="color:var(--muted)">${avgNpCyc.toFixed(2)}c avg</td>
        <td class="num ${pnlClass(sumAfter)}">${esc(fmtSignedUsd(sumAfter, 0))}</td>
        <td class="num">${esc(fmtSignedUsd(sumAfter, 0))}</td>
        <td class="num ${avgCap !== null && avgCap >= 0 ? "pos" : "flat"}">${avgCap !== null ? `${avgCap.toFixed(1)}%` : "—"}</td>
        <td></td>
      </tr>
    `;
  }
}

function renderCaiso() {
  const caiso = LEDGER.books.caiso;
  const rows = caiso.daily_pnl || [];
  const settledN = Number(caiso.settled_count || 0);

  // Subtle opt-in Short-Window MTM note trigger instead of giant warning wall
  const trigger = $("#mtm-note-trigger");
  const note = $("#caiso-short-window-note");
  if (settledN < 20) {
    trigger.classList.remove("hidden");
    note.innerHTML = `<strong>Short-Window Transparency (N = ${settledN} settled days):</strong> Early multi-day windows are sensitive to terminal battery charge (Inventory MTM) relative to a small Oracle denominator. Asymmetric MTM liquidation prevents boundary-SoC gaming and converges smoothly toward 2-year holdout capture above 20+ settled days.`;
    trigger.onclick = () => {
      const open = note.classList.toggle("hidden") === false;
      trigger.setAttribute("aria-expanded", open ? "true" : "false");
    };
  }

  renderCaisoPortfolioStrip(caiso, rows);
  renderSyncedCaisoChart($("#caiso-chart"), $("#caiso-chart-stage"), $("#caiso-chart-tooltip"), rows, EQUITY_SCOPE, (day) => openDrawerByDay("caiso", day));
  renderCaisoHubCards(caiso);
  renderLatestPolicyShowcase(caiso, rows);
  renderCaisoTable(caiso, rows);

  // Bind chart scope switcher
  $("#equity-scope-toggle").querySelectorAll(".seg-btn").forEach((btn) => {
    btn.onclick = () => {
      EQUITY_SCOPE = btn.dataset.scope;
      $("#equity-scope-toggle").querySelectorAll(".seg-btn").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      renderSyncedCaisoChart($("#caiso-chart"), $("#caiso-chart-stage"), $("#caiso-chart-tooltip"), rows, EQUITY_SCOPE, (day) => openDrawerByDay("caiso", day));
    };
  });

  // Bind sortable table headers
  $("#caiso-table thead").querySelectorAll("th.sortable").forEach((th) => {
    th.onclick = () => {
      const k = th.dataset.sort;
      if (CAISO_SORT.key === k) CAISO_SORT.dir = CAISO_SORT.dir === "desc" ? "asc" : "desc";
      else CAISO_SORT = { key: k, dir: "desc" };
      renderCaisoTable(caiso, rows);
    };
  });
}

/* ============================================================================
 * Book II: NYISO Hedged Virtual Spreads
 * ========================================================================== */
function renderNyiso() {
  const nyiso = LEDGER.books.nyiso;
  const settled = nyiso.daily_pnl || [];
  $("#nyiso-settled-badge").textContent = `${Number(nyiso.settled_count || 0)} settled`;
  $("#nyiso-seasonality-caption").textContent = LEDGER.benchmarks.nyiso_holdout.note;

  let cum = 0, totMw = 0, totFric = 0, totGross = 0, totCong = 0, totLoss = 0, activeDays = 0;
  const chartRows = settled.map((r) => {
    cum += Number(r.net_pnl || 0);
    totMw += Number(r.cleared_mw || 0);
    totFric += Number(r.friction_cost || 0);
    totGross += Number(r.gross_pnl || 0);
    totCong += Number(r.cong_pnl || 0);
    totLoss += Number(r.loss_pnl || 0);
    if (Number(r.cleared_mw || 0) > 0) activeDays += 1;
    return { ...r, cum_net_pnl: cum };
  });

  const netPerMwh = totMw > 0 ? cum / totMw : 0;
  $("#nyiso-kpis").innerHTML = `
    <div class="kpi-cell">
      <span class="kpi-label">Cumulative Net P&amp;L</span>
      <span class="kpi-val ${pnlClass(cum)}">${esc(fmtSignedUsd(cum, 2))}</span>
      <span class="kpi-sub mono">${totMw > 0 ? `${fmtSignedUsd(netPerMwh, 2)}/MWh realized` : "Disciplined cash stance"}</span>
    </div>
    <div class="kpi-cell">
      <span class="kpi-label">Active / Idle Days</span>
      <span class="kpi-val">${activeDays} <span style="font-size:16px;font-weight:400;color:var(--dim)">/ ${settled.length - activeDays}</span></span>
      <span class="kpi-sub mono">${settled.length} settled operating days</span>
    </div>
    <div class="kpi-cell">
      <span class="kpi-label">Total Cleared Volume</span>
      <span class="kpi-val">${totMw.toFixed(0)} MW</span>
      <span class="kpi-sub mono">Congestion alpha: ${esc(fmtSignedUsd(totCong, 2))}</span>
    </div>
    <div class="kpi-cell">
      <span class="kpi-label">Cumulative Friction</span>
      <span class="kpi-val">${esc(fmtUsd(totFric, 2))}</span>
      <span class="kpi-sub mono">RS1 + conservative OATT Att. T</span>
    </div>
  `;

  renderNyisoEquityChart($("#nyiso-chart"), $("#nyiso-chart-stage"), $("#nyiso-chart-tooltip"), chartRows, (day) => openDrawerByDay("nyiso", day));

  const tbody = $("#nyiso-table tbody");
  tbody.innerHTML = [...settled].reverse().map((r) => {
    const isSel = ACTIVE_DRAWER && ACTIVE_DRAWER.bookKey === "nyiso" && ACTIVE_DRAWER.opDay === r.op_day;
    return `
      <tr data-day="${esc(r.op_day)}" tabindex="0" class="${isSel ? "row-selected" : ""}">
        <td class="mono" style="font-weight:600">${esc(r.op_day)}</td>
        <td class="num">${Number(r.cleared_mw).toFixed(1)}</td>
        <td class="num ${pnlClass(r.gross_pnl)}">${esc(fmtSignedUsd(r.gross_pnl, 2))}</td>
        <td class="num ${pnlClass(r.cong_pnl)}">${esc(fmtSignedUsd(r.cong_pnl, 2))}</td>
        <td class="num ${pnlClass(r.loss_pnl)}">${esc(fmtSignedUsd(r.loss_pnl, 2))}</td>
        <td class="num flat">${esc(fmtUsd(r.friction_cost, 2))}</td>
        <td class="num ${pnlClass(r.net_pnl)}" style="font-weight:600">${esc(fmtSignedUsd(r.net_pnl, 2))}</td>
        <td class="num col-arrow"><span class="row-arrow" aria-hidden="true">→</span></td>
      </tr>
    `;
  }).join("");

  tbody.querySelectorAll("tr").forEach((tr) => {
    tr.addEventListener("click", () => openDrawerByDay("nyiso", tr.dataset.day));
    tr.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") { e.preventDefault(); openDrawerByDay("nyiso", tr.dataset.day); }
    });
  });

  if (settled.length) {
    $("#nyiso-table-foot").innerHTML = `
      <tr>
        <td class="mono">Total (${settled.length}d)</td>
        <td class="num">${totMw.toFixed(1)}</td>
        <td class="num ${pnlClass(totGross)}">${esc(fmtSignedUsd(totGross, 2))}</td>
        <td class="num ${pnlClass(totCong)}">${esc(fmtSignedUsd(totCong, 2))}</td>
        <td class="num ${pnlClass(totLoss)}">${esc(fmtSignedUsd(totLoss, 2))}</td>
        <td class="num">${esc(fmtUsd(totFric, 2))}</td>
        <td class="num ${pnlClass(cum)}">${esc(fmtSignedUsd(cum, 2))}</td>
        <td></td>
      </tr>
    `;
  }
}

/* ============================================================================
 * View III: Commitment Chain & TSA Matrix
 * ========================================================================== */
function renderCommitsMatrix() {
  const wrap = $("#commits-matrix");
  wrap.innerHTML = ["caiso", "nyiso"].map((bookKey) => {
    const book = LEDGER.books[bookKey];
    const items = [...book.commits].reverse().map((c) => {
      const m = fmtMarginInfo(c.min_pre_gate_margin_sec);
      const badgeCls = m.late ? "badge-red" : (c.revealed ? "badge-green" : "badge-amber");
      const badgeTxt = m.late
        ? "POST-GATE"
        : (c.revealed ? (c.is_no_trade ? "NO_TRADE" : "REVEALED") : "SEALED");
      return `
        <div class="commit-row" data-book="${bookKey}" data-day="${esc(c.op_day)}" tabindex="0">
          <div>
            <div class="mono" style="font-weight:600">${esc(c.op_day)} <span style="color:var(--dim);font-weight:400">· ${esc(shortHash(c.commit_sha256, 10))}</span></div>
            <div class="mono ${m.late ? "neg" : ""}" style="font-size:11px;${m.late ? "" : "color:var(--muted)"}">${Number(c.tsas.length)}× TSA · ${esc(m.text)}</div>
          </div>
          <span class="badge ${badgeCls}">${badgeTxt}</span>
        </div>
      `;
    }).join("");
    return `
      <div class="surface-card">
        <div class="card-bar">
          <div>
            <h2>${esc(book.iso)} Commitment Chain <span class="mono muted-tag">${Number(book.committed_count)} days</span></h2>
            <div class="card-caption mono">Gate cutoff: Day D-1 ${esc(book.gate_closure_local)} (${esc(book.market_tz)})</div>
          </div>
        </div>
        <div class="commit-list">${items}</div>
      </div>
    `;
  }).join("");

  wrap.querySelectorAll(".commit-row").forEach((el) => {
    el.addEventListener("click", () => openDrawerByDay(el.dataset.book, el.dataset.day));
    el.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") { e.preventDefault(); openDrawerByDay(el.dataset.book, el.dataset.day); }
    });
  });
}

/* ============================================================================
 * Slide-Over Day Audit Drawer (Prev/Next Stepping, Policy First, Copyable Hashes)
 * ========================================================================== */
function renderHashRow(label, fullHash) {
  const clean = String(fullHash || "");
  if (!clean || clean === "—" || clean === "Pending settlement") {
    return `<div class="kv-row"><span class="kv-k">${esc(label)}</span><span class="kv-v mono">${esc(clean || "—")}</span></div>`;
  }
  return `
    <div class="kv-row">
      <span class="kv-k">${esc(label)}</span>
      <span class="kv-v mono">
        <span title="${esc(clean)}">${esc(shortHash(clean, 12, 8))}</span>
        <button class="copy-mini" data-copy="${esc(clean)}" type="button">Copy</button>
      </span>
    </div>
  `;
}

function openDrawerByDay(bookKey, opDay, updateUrl = true) {
  const book = LEDGER.books[bookKey];
  if (!book) return;
  const idx = book.commits.findIndex((c) => c.op_day === opDay);
  const pnlRow = (book.daily_pnl || []).find((r) => r.op_day === opDay);

  ACTIVE_DRAWER = { bookKey, opDay };
  if (updateUrl) {
    try { history.replaceState(null, "", `#${bookKey}/${opDay}`); } catch { /* ignore */ }
  }
  highlightSelectedRows();

  const prevBtn = $("#drawer-prev-btn");
  const nextBtn = $("#drawer-next-btn");
  prevBtn.disabled = idx <= 0;
  nextBtn.disabled = idx < 0 || idx >= book.commits.length - 1;
  prevBtn.onclick = () => { if (idx > 0) openDrawerByDay(bookKey, book.commits[idx - 1].op_day); };
  nextBtn.onclick = () => { if (idx >= 0 && idx < book.commits.length - 1) openDrawerByDay(bookKey, book.commits[idx + 1].op_day); };

  if (idx < 0) {
    if (pnlRow && String(pnlRow.status || "").toUpperCase() === "UNSCORED") {
      $("#drawer-kicker").textContent = `${book.iso} CRYPTOGRAPHIC DAY AUDIT`;
      $("#drawer-title").textContent = `${opDay} · UNSCORED`;
      $("#drawer-body").innerHTML = `
        <div class="drawer-block">
          <h4 class="block-title">Unscored Operating Day Notice</h4>
          <p style="margin:0;color:var(--muted);font-size:13px;">
            Operating day <span class="mono">${esc(opDay)}</span> has no pre-gate cryptographic commitment in <span class="mono">${esc(bookKey)}/commits/</span> and is recorded as <span class="badge badge-red">UNSCORED</span> with strictly zero P&amp;L.
          </p>
        </div>
      `;
      $("#drawer-backdrop").classList.remove("hidden");
      $("#audit-drawer").classList.remove("hidden");
      document.body.classList.add("modal-open");
    }
    return;
  }

  const c = book.commits[idx];
  const priceHash = pnlRow ? (pnlRow.fmm_sha256 || pnlRow.price_sha256 || "—") : "Pending settlement";
  const minMargin = fmtMarginInfo(c.min_pre_gate_margin_sec);

  $("#drawer-kicker").textContent = `${book.iso} CRYPTOGRAPHIC DAY AUDIT`;
  $("#drawer-title").textContent = `${c.op_day} · ${c.revealed ? (c.is_no_trade ? "NO_TRADE Revealed" : "Settled & Revealed") : "Sealed Pre-Gate"}`;

  const pcurves = (bookKey === "caiso" && c.revealed && c.reveal && c.reveal.policy_curves) ? c.reveal.policy_curves : null;
  const policyBlockHtml = pcurves ? `
    <div class="drawer-block">
      <div class="block-head">
        <h4 class="block-title">Committed 24h Bellman Policy (50% SoC)</h4>
        <div class="seg-toggle" id="policy-hub-toggle">
          <button class="seg-btn active" data-hub="TH_SP15_GEN-APND" type="button">SP15</button>
          <button class="seg-btn" data-hub="TH_NP15_GEN-APND" type="button">NP15</button>
        </div>
      </div>
      <div class="legend" style="font-size:11px;">
        <span class="leg-item"><i class="swatch sw-solid-ink"></i>DAM</span>
        <span class="leg-item"><i class="swatch sw-dash-brass"></i>Discharge Ask</span>
        <span class="leg-item"><i class="swatch sw-dash-pos"></i>Charge Bid</span>
        <span class="leg-item"><i class="swatch sw-band"></i>Deadband</span>
      </div>
      <div class="chart-stage" id="drawer-policy-stage" style="padding:2px 0 4px;">
        <div id="drawer-policy-chart" class="chart-svg-host"></div>
        <div class="chart-tooltip hidden" id="drawer-policy-tooltip"></div>
      </div>
      <div class="drawer-metrics-row" id="drawer-policy-meta"></div>
    </div>
  ` : "";

  const tsaRows = c.tsas.map((t) => {
    const tm = fmtMarginInfo(t.pre_gate_margin_sec);
    return `
      <div class="tsa-item">
        <div>
          <div class="mono" style="font-weight:600">${esc(t.authority)} <span class="badge ${tm.late ? "badge-red" : "badge-green"}" style="margin-left:6px">${esc(tm.text)}</span></div>
          <div class="mono" style="font-size:11px;color:var(--dim);margin-top:2px">${esc(t.gen_time_utc || "—")} · ${Number(t.bytes)} B</div>
        </div>
        <a class="copy-mini" href="${esc(safeGithubHttpsUrl(t.raw_url))}" target="_blank" rel="noopener">.tsr ↗</a>
      </div>
    `;
  }).join("");

  const firstTsrName = (c.tsas && c.tsas.length) ? c.tsas[0].filename : "commit.timestamp.digicert.com.tsr";
  const safeTsrArg = `${bookKey}/commits/${c.op_day}/${firstTsrName}`.replaceAll("'", "");
  const opensslCmd = `openssl ts -reply -in '${safeTsrArg}' -text && python3 verify.py ${bookKey}`;

  $("#drawer-body").innerHTML = `
    ${policyBlockHtml}

    <div class="drawer-block">
      <h4 class="block-title">Live Anchored Browser WebCrypto Verification</h4>
      <button class="verify-btn" id="run-webcrypto-btn" type="button">Verify SHA-256 Chain, Metadata &amp; Salted Reveal in Browser</button>
      <div class="webcrypto-log hidden" id="webcrypto-log"></div>
    </div>

    <div class="drawer-block">
      <h4 class="block-title">Independent RFC 3161 TSA Proofs (${Number(c.tsas.length)} Authorities)</h4>
      <div>${tsaRows}</div>
      <div class="cli-box">
        <code class="mono">${esc(opensslCmd)}</code>
        <button class="copy-mini" data-copy="${esc(opensslCmd)}" type="button">Copy</button>
      </div>
    </div>

    <div class="drawer-block">
      <h4 class="block-title">Pre-Gate Cryptographic Hashes &amp; Raw Artifacts</h4>
      <div class="kv-list">
        <div class="kv-row"><span class="kv-k">Gate Closure (UTC)</span><span class="kv-v mono">${esc(c.gate_utc)}</span></div>
        <div class="kv-row"><span class="kv-k">Committed At (UTC)</span><span class="kv-v mono">${esc(c.committed_at_utc || "—")}</span></div>
        <div class="kv-row"><span class="kv-k">Min Pre-Gate Margin</span><span class="kv-v mono ${minMargin.late ? "neg" : "pos"}">${esc(minMargin.text)}</span></div>
        ${renderHashRow("commit.json SHA-256", c.commit_sha256)}
        ${renderHashRow("prev_hash", c.prev_hash)}
        ${renderHashRow("salted leaf_hash", c.leaf_hash)}
        ${renderHashRow("Pinned Code SHA", c.code_git_sha)}
        ${renderHashRow("ISO Price Vintage SHA", priceHash)}
        <div class="kv-row"><span class="kv-k">Raw Immutable Files</span><span class="kv-v mono" style="font-size:11.5px;">
          <a href="${esc(safeGithubHttpsUrl(c.commit_raw_url))}" target="_blank" rel="noopener">commit.json</a>
          ${c.ots_raw_url ? ` · <a href="${esc(safeGithubHttpsUrl(c.ots_raw_url))}" target="_blank" rel="noopener">commit.ots</a>` : ""}
          ${c.reveal ? ` · <a href="${esc(safeGithubHttpsUrl(c.reveal.bids_raw_url))}" target="_blank" rel="noopener">bids.csv</a> · <a href="${esc(safeGithubHttpsUrl(c.reveal.salt_raw_url))}" target="_blank" rel="noopener">salt.txt</a>` : ""}
        </span></div>
      </div>
    </div>
  `;

  if (pcurves) {
    const drawHubPolicy = (hubKey) => {
      const hc = pcurves[hubKey] || Object.values(pcurves)[0];
      renderPolicyCurveSvg($("#drawer-policy-chart"), $("#drawer-policy-stage"), $("#drawer-policy-tooltip"), hc, false);
      renderPolicyMetricsStrip($("#drawer-policy-meta"), pnlRow, hc, hubKey, true);
    };
    drawHubPolicy("TH_SP15_GEN-APND");
    $("#policy-hub-toggle").querySelectorAll(".seg-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        $("#policy-hub-toggle").querySelectorAll(".seg-btn").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        drawHubPolicy(btn.dataset.hub);
      });
    });
  }

  $("#drawer-body").querySelectorAll("[data-copy]").forEach((btn) => {
    btn.addEventListener("click", () => copyText(btn.dataset.copy, btn));
  });

  $("#run-webcrypto-btn").onclick = () =>
    runBrowserWebCryptoCheck(bookKey, idx, $("#webcrypto-log"), $("#run-webcrypto-btn"));

  $("#drawer-backdrop").classList.remove("hidden");
  $("#audit-drawer").classList.remove("hidden");
  document.body.classList.add("modal-open");
}

function highlightSelectedRows() {
  document.querySelectorAll(".data-table tbody tr").forEach((tr) => tr.classList.remove("row-selected"));
  if (!ACTIVE_DRAWER) return;
  const sel = $(`#${ACTIVE_DRAWER.bookKey}-table tbody tr[data-day="${CSS.escape(ACTIVE_DRAWER.opDay)}"]`);
  if (sel) sel.classList.add("row-selected");
}

function closeDrawer() {
  ACTIVE_DRAWER = null;
  highlightSelectedRows();
  $("#drawer-backdrop").classList.add("hidden");
  $("#audit-drawer").classList.add("hidden");
  if ($("#prov-modal").classList.contains("hidden")) {
    document.body.classList.remove("modal-open");
  }
  const activeTab = $(".tab-btn.active")?.dataset.tab || "caiso";
  try { history.replaceState(null, "", `#${activeTab}`); } catch { /* ignore */ }
}

/* ============================================================================
 * Tabs, Deep-Linking & Keyboard Navigation
 * ========================================================================== */
function activateTab(tabName, updateUrl = true) {
  const valid = ["caiso", "nyiso", "commits"].includes(tabName) ? tabName : "caiso";
  document.querySelectorAll(".tab-btn").forEach((b) => {
    const on = b.dataset.tab === valid;
    b.classList.toggle("active", on);
    b.setAttribute("aria-selected", on ? "true" : "false");
  });
  document.querySelectorAll(".book-panel").forEach((p) => p.classList.remove("active"));
  $(`#panel-${valid}`)?.classList.add("active");
  if (updateUrl && !ACTIVE_DRAWER) {
    try { history.replaceState(null, "", `#${valid}`); } catch { /* ignore */ }
  }
}

function applyHashRoute() {
  const raw = String(location.hash || "").replace(/^#/, "").trim();
  if (!raw) return;
  const [tab, day] = raw.split("/");
  if (["caiso", "nyiso", "commits"].includes(tab)) activateTab(tab, false);
  if ((tab === "caiso" || tab === "nyiso") && day && /^\d{4}-\d{2}-\d{2}$/.test(day)) {
    openDrawerByDay(tab, day, false);
  }
}

function bindEvents() {
  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => activateTab(btn.dataset.tab));
  });
  $("#open-provenance-btn").addEventListener("click", openProvenanceModal);
  $("#commits-open-prov-btn").addEventListener("click", openProvenanceModal);
  $("#close-prov-btn").addEventListener("click", closeProvenanceModal);
  $("#prov-backdrop").addEventListener("click", closeProvenanceModal);
  $("#close-drawer-btn").addEventListener("click", closeDrawer);
  $("#drawer-backdrop").addEventListener("click", closeDrawer);

  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      if (!$("#prov-modal").classList.contains("hidden")) closeProvenanceModal();
      else if (!$("#audit-drawer").classList.contains("hidden")) closeDrawer();
    } else if (ACTIVE_DRAWER && !$("#audit-drawer").classList.contains("hidden")) {
      if (e.key === "ArrowLeft" && !$("#drawer-prev-btn").disabled) $("#drawer-prev-btn").click();
      if (e.key === "ArrowRight" && !$("#drawer-next-btn").disabled) $("#drawer-next-btn").click();
    }
  });
  window.addEventListener("hashchange", applyHashRoute);
}

async function init() {
  initTheme();
  bindEvents();
  try {
    const resp = await fetch("./data/ledger.json", { cache: "no-store" });
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    LEDGER = await resp.json();
    renderTopBar();
    renderCaiso();
    renderNyiso();
    renderCommitsMatrix();
    applyHashRoute();
  } catch (err) {
    $("#verify-status-text").textContent = `Load error: ${err.message}`;
    $("#open-provenance-btn").classList.add("status-fail");
  }
}

init();
