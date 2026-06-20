'use strict';

/* ═══════════════════════════════════════════════════════════
   PhishGuard AI — app.js
   Particles · Themes · Scanner · Results · History
   Analytics (Chart.js) · Favorites · Shortcuts · Toast
   ═══════════════════════════════════════════════════════════ */

// ── STORAGE KEYS ────────────────────────────────────────────
const SK = {
  THEME:     'pg_theme',
  HISTORY:   'pg_history',
  FAVORITES: 'pg_favorites',
};

// ── CONSTANTS ────────────────────────────────────────────────
const GAUGE_CIRC   = 364.4;   // 2π × r(58) for viewBox 140
const MAX_HISTORY  = 50;
const MAX_URL_LEN  = 2048;

const COLOR = {
  safe:        '#22c55e',
  low:         '#84cc16',
  medium:      '#f59e0b',
  high:        '#f97316',
  critical:    '#ef4444',
  phishing:    '#ef4444',
  malware:     '#f97316',
  defacement:  '#f59e0b',
};

const LEVEL_MAP = {
  safe:     { label:'Safe',        char:'✓', cls:'safe'     },
  low:      { label:'Low Risk',    char:'↓', cls:'low'      },
  medium:   { label:'Medium Risk', char:'!', cls:'medium'   },
  high:     { label:'High Risk',   char:'⚠', cls:'high'     },
  critical: { label:'Critical',    char:'✕', cls:'critical' },
};

const FEATURES_LIST = [
  'url_length','domain_length','path_length','query_length',
  'dot_count','hyphen_count','underscore_count','slash_count',
  'question_mark_count','equal_count','ampersand_count','at_count',
  'digit_count','subdomain_count','https','contains_ip',
  'has_at_symbol','suspicious_keyword_count','suspicious_tld','entropy'
];

const REC_MAP = {
  safe:       ['✅ This URL appears safe to visit.','✅ No significant threat indicators detected.','✅ Proceed with normal caution.'],
  low:        ['⚠️ Exercise caution before clicking.','🔍 Verify the domain is what you expect.'],
  medium:     ['⚠️ Avoid entering credentials on this site.','🔍 Verify the sender before following this link.','🛡️ Use a VPN or sandbox if you must visit.'],
  high:       ['🚫 Do not visit this URL.','🔒 Never enter passwords or personal data.','📧 If received by email, report as phishing.'],
  critical:   ['🚨 DANGER: This URL is highly malicious.','🚫 Do not click, visit, or share this link.','📢 Report this URL to your security team.','🔒 If you visited it, change your passwords immediately.'],
};

// ── STATE ────────────────────────────────────────────────────
let currentResult   = null;
let allFactors      = [];
let chartDist       = null;
let chartTrend      = null;
let chartActivity   = null;

// ── DOM ──────────────────────────────────────────────────────
const $ = id => document.getElementById(id);

const urlInput    = $('urlInput');
const scanBtn     = $('scanBtn');
const clearBtn    = $('clearBtn');
const pasteBtn    = $('pasteBtn');
const charCount   = $('charCount');
const scanBox     = $('scanBox');
const scanProg    = $('scanProg');
const scanFill    = $('scanFill');
const results     = $('results');
const errBox      = $('errBox');
const errMsg      = $('errMsg');
const toastCont   = $('toastContainer');

// ════════════════════════════════════════════════════════════
// PARTICLES
// ════════════════════════════════════════════════════════════
function initParticles() {
  const canvas = $('particleCanvas');
  if (!canvas) return;
  const ctx    = canvas.getContext('2d');
  let W, H, particles = [];

  function resize() {
    W = canvas.width  = window.innerWidth;
    H = canvas.height = window.innerHeight;
  }

  function makeParticle() {
    return {
      x: Math.random() * W,
      y: Math.random() * H,
      r: Math.random() * 1.5 + 0.3,
      vx: (Math.random() - .5) * .4,
      vy: (Math.random() - .5) * .4,
      alpha: Math.random() * .5 + .1,
    };
  }

  function init() {
    resize();
    particles = Array.from({ length: 90 }, makeParticle);
  }

  function getAccentColor() {
    return getComputedStyle(document.documentElement)
      .getPropertyValue('--accent').trim() || '#00d4ff';
  }

  function draw() {
    ctx.clearRect(0, 0, W, H);
    const col = getAccentColor();
    particles.forEach(p => {
      p.x += p.vx; p.y += p.vy;
      if (p.x < 0) p.x = W;
      if (p.x > W) p.x = 0;
      if (p.y < 0) p.y = H;
      if (p.y > H) p.y = 0;
      ctx.beginPath();
      ctx.arc(p.x, p.y, p.r, 0, Math.PI * 2);
      ctx.fillStyle = col;
      ctx.globalAlpha = p.alpha;
      ctx.fill();
    });
    // Draw faint connection lines
    ctx.globalAlpha = .06;
    for (let i = 0; i < particles.length; i++) {
      for (let j = i + 1; j < particles.length; j++) {
        const dx = particles[i].x - particles[j].x;
        const dy = particles[i].y - particles[j].y;
        const d  = Math.sqrt(dx*dx + dy*dy);
        if (d < 100) {
          ctx.beginPath();
          ctx.moveTo(particles[i].x, particles[i].y);
          ctx.lineTo(particles[j].x, particles[j].y);
          ctx.strokeStyle = col;
          ctx.lineWidth   = .5;
          ctx.stroke();
        }
      }
    }
    ctx.globalAlpha = 1;
    requestAnimationFrame(draw);
  }

  window.addEventListener('resize', () => { resize(); });
  init(); draw();
}

// ════════════════════════════════════════════════════════════
// TOAST
// ════════════════════════════════════════════════════════════
function toast(msg, type = 'info', dur = 3200) {
  const icons = {
    success: '✅', error: '❌', warn: '⚠️', info: 'ℹ️'
  };
  const el = document.createElement('div');
  el.className = `toast toast--${type}`;
  el.innerHTML = `<span>${icons[type] || 'ℹ️'}</span><span>${esc(msg)}</span>`;
  toastCont.appendChild(el);
  setTimeout(() => {
    el.classList.add('toast--out');
    setTimeout(() => el.remove(), 280);
  }, dur);
}

// ════════════════════════════════════════════════════════════
// THEME
// ════════════════════════════════════════════════════════════
function applyTheme(theme) {
  document.documentElement.setAttribute('data-theme', theme);
  localStorage.setItem(SK.THEME, theme);
  // Mark active in menu
  document.querySelectorAll('.theme-opt').forEach(o => {
    o.classList.toggle('active', o.dataset.theme === theme);
  });
}

function initTheme() {
  const saved = localStorage.getItem(SK.THEME) || 'dark';
  applyTheme(saved);

  const themeBtn  = $('themeBtn');
  const themeMenu = $('themeMenu');

  themeBtn.addEventListener('click', (e) => {
    e.stopPropagation();
    themeMenu.hidden = !themeMenu.hidden;
  });

  document.querySelectorAll('.theme-opt').forEach(btn => {
    btn.addEventListener('click', () => {
      applyTheme(btn.dataset.theme);
      themeMenu.hidden = true;
      toast(`Theme: ${btn.textContent.trim()}`, 'info', 1800);
    });
  });

  document.addEventListener('click', (e) => {
    if (!e.target.closest('.theme-picker')) themeMenu.hidden = true;
  });
}

// ════════════════════════════════════════════════════════════
// NAVBAR / SECTIONS
// ════════════════════════════════════════════════════════════
function initNav() {
  const tabs    = document.querySelectorAll('.ntab, .mobile-tab');
  const sections = document.querySelectorAll('.sec');
  const ham     = $('hamburger');
  const mobMenu = $('mobileMenu');
  const navbar  = $('navbar');

  function switchSection(name) {
    tabs.forEach(t => t.classList.toggle('active', t.dataset.section === name));
    sections.forEach(s => {
      s.hidden = s.id !== `sec-${name}`;
    });
    if (name === 'analytics') renderAnalytics();
    if (name === 'model')     renderModelInfo();
    if (name === 'history')   renderHistory();
    mobMenu.hidden = true;
    ham.classList.remove('open');
    ham.setAttribute('aria-expanded', 'false');
  }

  tabs.forEach(t => t.addEventListener('click', () => switchSection(t.dataset.section)));

  ham.addEventListener('click', () => {
    const open = ham.classList.toggle('open');
    mobMenu.hidden = !open;
    ham.setAttribute('aria-expanded', String(open));
  });

  // Sticky nav shadow
  window.addEventListener('scroll', () => {
    navbar.classList.toggle('navbar--scrolled', window.scrollY > 10);
  });
}

// ════════════════════════════════════════════════════════════
// HEALTH CHECK
// ════════════════════════════════════════════════════════════
async function checkHealth() {
  const dot  = $('apiDot');
  const text = $('apiText');

  dot.className  = 'api-badge__dot api-badge__dot--spin';
  text.textContent = 'Connecting';

  try {
    const res  = await fetch('/api/health');
    const data = await res.json();

    if (data.model_ready) {
      dot.className    = 'api-badge__dot api-badge__dot--ok';
      const acc        = data.model_info?.accuracy ?? '—';
      text.textContent = `Ready · ${acc}%`;

      // Update model section
      const mi = data.model_info;
      if (mi) {
        setTxt('mdAcc',  mi.accuracy ? `${mi.accuracy}%` : '—');
        setTxt('mdData', mi.total_samples ? Number(mi.total_samples).toLocaleString() + ' URLs' : '—');
        setTxt('mdFeat', mi.feature_count || 20);
        setTxt('mdClass', (mi.classes || []).join(', '));
        setTxt('mdDate', mi.trained_at ? new Date(mi.trained_at).toLocaleDateString() : '—');

        const mDot = $('modelDot');
        if (mDot) { mDot.className = 'api-badge__dot api-badge__dot--ok'; }
        setTxt('modelBadgeText', 'Online');
        setTxt('footerMeta', `RandomForest · ${Number(mi.total_samples||707514).toLocaleString()} URLs · ${mi.accuracy || 89.31}% Accuracy`);
      }
    } else {
      dot.className    = 'api-badge__dot api-badge__dot--err';
      text.textContent = 'Model Offline';
    }
  } catch {
    dot.className    = 'api-badge__dot api-badge__dot--err';
    text.textContent = 'Server Offline';
    toast('Cannot connect to server. Make sure Flask is running.', 'error', 5000);
  }
}

// ════════════════════════════════════════════════════════════
// SCANNER INPUT
// ════════════════════════════════════════════════════════════
function initScanner() {
  urlInput.addEventListener('input', onInputChange);
  urlInput.addEventListener('keydown', e => {
    if (e.key === 'Enter')  triggerScan();
    if (e.key === 'Escape') clearInput();
  });

  clearBtn.addEventListener('click', clearInput);
  pasteBtn.addEventListener('click', async () => {
    try {
      const text = await navigator.clipboard.readText();
      urlInput.value = text.slice(0, MAX_URL_LEN);
      onInputChange();
      toast('Pasted from clipboard', 'success', 1600);
    } catch {
      toast('Clipboard access denied', 'warn');
    }
  });

  scanBtn.addEventListener('click', triggerScan);

  document.querySelectorAll('.eg-btn').forEach(btn => {
    btn.addEventListener('click', () => {
      urlInput.value = btn.dataset.url;
      onInputChange();
      triggerScan();
    });
  });
}

function onInputChange() {
  const val = urlInput.value;
  charCount.textContent = val.length;
  charCount.style.color = val.length > 1800 ? 'var(--crit)' : 'var(--text3)';
  clearBtn.style.display = val ? 'flex' : 'none';
}

function clearInput() {
  urlInput.value = '';
  charCount.textContent = '0';
  clearBtn.style.display = 'none';
  hideResults();
  hideError();
  urlInput.focus();
}

// ════════════════════════════════════════════════════════════
// SCAN PROGRESS ANIMATION
// ════════════════════════════════════════════════════════════
let progressTimer = null;

function startProgress() {
  scanProg.hidden = false;
  let step = 0;
  const steps = [0, 25, 60, 85];
  const stepEls = [0,1,2,3].map(i => $(`ps${i}`));

  stepEls.forEach(el => el?.classList.remove('active','done'));

  function advance() {
    if (step < steps.length) {
      scanFill.style.width = steps[step] + '%';
      stepEls.forEach((el, i) => {
        if (el) {
          if (i < step)  el.classList.add('done');
          if (i === step) el.classList.add('active');
          else           el.classList.remove('active');
        }
      });
      step++;
      progressTimer = setTimeout(advance, 400 + step * 200);
    }
  }
  advance();
}

function finishProgress() {
  clearTimeout(progressTimer);
  scanFill.style.width = '100%';
  [0,1,2,3].forEach(i => {
    const el = $(`ps${i}`);
    if (el) { el.classList.add('done'); el.classList.remove('active'); }
  });
  setTimeout(() => { scanProg.hidden = true; scanFill.style.width = '0%'; }, 600);
}

// ════════════════════════════════════════════════════════════
// SCAN TRIGGER
// ════════════════════════════════════════════════════════════
async function triggerScan() {
  const url = urlInput.value.trim();
  if (!url) { showError('Please enter a URL to analyze.'); urlInput.focus(); return; }
  if (url.length > MAX_URL_LEN) { showError(`URL too long (max ${MAX_URL_LEN} chars).`); return; }

  hideError();
  hideResults();
  setScanState(true);
  startProgress();

  try {
    const res  = await fetch('/api/analyze', {
      method:  'POST',
      headers: { 'Content-Type': 'application/json' },
      body:    JSON.stringify({ url }),
    });
    const data = await res.json();

    if (!res.ok || !data.success) {
      const code = data.code || '';
      if (code === 'RATE_LIMITED') showError('Too many requests. Please wait.');
      else if (code === 'INVALID_URL') showError('Invalid URL format. Please check and try again.');
      else showError(data.error || 'Analysis failed. Please try again.');
      return;
    }

    currentResult = data;
    renderResults(data);
    saveToHistory(data);
    toast('Analysis complete!', 'success', 2000);

  } catch (err) {
    showError('Cannot reach server. Make sure Flask is running on port 5000.');
    toast('Server connection failed', 'error');
  } finally {
    setScanState(false);
    finishProgress();
  }
}

function setScanState(loading) {
  scanBtn.disabled  = loading;
  urlInput.disabled = loading;
  scanBtn.classList.toggle('loading', loading);
}

// ════════════════════════════════════════════════════════════
// RENDER RESULTS
// ════════════════════════════════════════════════════════════
function renderResults(data) {
  renderVerdict(data);
  renderKPIs(data);
  renderAICard(data);
  renderProbabilities(data.probabilities);
  renderSeverity(data.explanation);
  renderThreatIntel(data.features);
  renderFactors(data.explanation?.factors || []);

  results.hidden = false;
  results.classList.add('fade-up');
  setTimeout(() => results.classList.remove('fade-up'), 400);
  results.scrollIntoView({ behavior: 'smooth', block: 'start' });
}

// ── Verdict ─────────────────────────────────────────────────
function renderVerdict(data) {
  const lvl    = data.risk_level;
  const cfg    = LEVEL_MAP[lvl] || LEVEL_MAP.medium;
  const color  = COLOR[lvl] || COLOR.medium;

  const verdict = $('verdict');
  verdict.className = `verdict verdict--${cfg.cls} fade-up`;

  $('verdictChar').textContent   = cfg.char;
  $('verdictRisk').textContent   = cfg.label;
  $('verdictClass').textContent  = `Classified as: ${capitalize(data.prediction)}`;
  $('verdictUrl').textContent    = data.url;

  // Gauge
  const arc    = $('gaugeArc');
  const score  = Math.max(0, Math.min(100, data.risk_score));
  const offset = GAUGE_CIRC - (score / 100) * GAUGE_CIRC;
  arc.style.stroke          = color;
  arc.style.strokeDashoffset = offset;

  const numEl = $('gaugeNum');
  numEl.style.color = color;
  animateNum(numEl, 0, Math.round(score), 900);

  // Bind action buttons
  $('favBtn').onclick  = () => addFavorite(currentResult);
  $('copyBtn').onclick = () => copyResult();
  $('dlJsonBtn').onclick = () => downloadReport('json');
  $('dlTxtBtn').onclick  = () => downloadReport('txt');
}

// ── KPIs ────────────────────────────────────────────────────
function renderKPIs(data) {
  setTxt('kpiConf',   `${data.confidence}%`);
  setTxt('kpiThreat', capitalize(data.prediction));
  setTxt('kpiMs',     `${data.elapsed_ms}ms`);
  setTxt('kpiFlags',  data.explanation?.high_count ?? 0);
}

// ── AI Card ─────────────────────────────────────────────────
function renderAICard(data) {
  const lvl   = data.risk_level;
  const color = COLOR[lvl] || '#888';

  const tag = $('aiRiskTag');
  tag.textContent  = lvl.toUpperCase();
  tag.style.background = color + '22';
  tag.style.color      = color;
  tag.style.border     = `1px solid ${color}`;
  tag.style.borderRadius = '100px';
  tag.style.padding    = '2px 10px';

  setTxt('aiSummary', data.explanation?.summary || 'Analysis complete.');

  const recs  = $('aiRecs');
  recs.innerHTML = '';
  const recList = REC_MAP[lvl] || REC_MAP['medium'];
  recList.forEach(r => {
    const isPos = r.startsWith('✅');
    const div   = document.createElement('div');
    div.className = 'ai-rec';
    div.innerHTML = `
      <span class="ai-rec__icon ai-rec__icon--${isPos?'pos':'neg'}">${isPos?'✅':'⚠️'}</span>
      <span>${esc(r.replace(/^[✅🚫⚠️🔍🛡️📧🚨🔒📢]/u,'').trim())}</span>`;
    recs.appendChild(div);
  });
}

// ── Probabilities ────────────────────────────────────────────
function renderProbabilities(probs) {
  const container = $('probBars');
  container.innerHTML = '';

  const sorted = Object.entries(probs).sort(([,a],[,b]) => b-a);
  const topLabel = sorted[0]?.[0] || '';
  setTxt('probTopLabel', capitalize(topLabel));

  sorted.forEach(([label, pct]) => {
    const color = COLOR[label] || '#888';
    const div = document.createElement('div');
    div.className = 'prob-bar';
    div.innerHTML = `
      <div class="prob-bar__top">
        <span class="prob-bar__label">
          <span class="prob-bar__dot" style="background:${color}"></span>
          ${capitalize(label)}
        </span>
        <span class="prob-bar__pct">${pct.toFixed(2)}%</span>
      </div>
      <div class="prob-bar__track">
        <div class="prob-bar__fill prob-bar__fill--${label}" style="width:0%" data-w="${pct}"></div>
      </div>`;
    container.appendChild(div);
    requestAnimationFrame(() => {
      div.querySelector('.prob-bar__fill').style.width = `${pct}%`;
    });
  });
}

// ── Severity ────────────────────────────────────────────────
function renderSeverity(exp) {
  const h = exp?.high_count   ?? 0;
  const m = exp?.medium_count ?? 0;
  const l = exp?.low_count    ?? 0;
  setTxt('sevH', h); setTxt('sevM', m);
  setTxt('sevL', l); setTxt('sevT', h + m + l);
}

// ── Threat Intel ─────────────────────────────────────────────
const TI_META = {
  url_length:               { label:'URL Length',      icon:'📏', unit:'' },
  domain_length:            { label:'Domain Length',   icon:'🌐', unit:'' },
  path_length:              { label:'Path Length',     icon:'📂', unit:'' },
  query_length:             { label:'Query Length',    icon:'🔗', unit:'' },
  dot_count:                { label:'Dot Count',       icon:'⚫', unit:'' },
  hyphen_count:             { label:'Hyphens',         icon:'➖', unit:'' },
  subdomain_count:          { label:'Subdomains',      icon:'🔀', unit:'' },
  digit_count:              { label:'Digits',          icon:'🔢', unit:'' },
  entropy:                  { label:'Entropy',         icon:'🌀', unit:'' },
  https:                    { label:'HTTPS',           icon:'🔒', unit:'', bool: true },
  contains_ip:              { label:'IP in URL',       icon:'📡', unit:'', bool: true, danger_if: 1 },
  has_at_symbol:            { label:'@ Symbol',        icon:'@',  unit:'', bool: true, danger_if: 1 },
  suspicious_keyword_count: { label:'Susp. Keywords',  icon:'⚠️', unit:'' },
  suspicious_tld:           { label:'Susp. TLD',       icon:'🚩', unit:'', bool: true, danger_if: 1 },
};

function renderThreatIntel(features) {
  const grid = $('threatGrid');
  grid.innerHTML = '';
  const wrap = document.createElement('div');
  wrap.className = 'threat-intel-grid';

  Object.entries(TI_META).forEach(([key, meta]) => {
    if (!(key in features)) return;
    const val  = features[key];
    const item = document.createElement('div');
    item.className = 'ti-item';

    let statusHTML = '';
    if (meta.bool) {
      const isGood = meta.danger_if !== undefined ? val !== meta.danger_if : val === 1;
      const statusText = val === 1 ? 'Yes' : 'No';
      const cls = isGood ? 'ok' : 'bad';
      statusHTML = `<div class="ti-item__status ti-item__status--${cls}">${isGood ? '✓' : '✗'} ${statusText}</div>`;
    }

    item.innerHTML = `
      <div class="ti-item__label">${meta.icon} ${meta.label}</div>
      <div class="ti-item__val">${typeof val === 'number' ? (Number.isInteger(val) ? val : val.toFixed(4)) : val}${meta.unit}</div>
      ${statusHTML}`;
    wrap.appendChild(item);
  });

  grid.appendChild(wrap);

  // Raw grid
  const rawGrid = $('rawGrid');
  rawGrid.innerHTML = '';
  const rawWrap = document.createElement('div');
  rawWrap.className = 'raw-grid';

  Object.entries(features).forEach(([k, v]) => {
    const el = document.createElement('div');
    el.className = 'raw-item';
    el.innerHTML = `<div class="raw-item__k">${esc(k)}</div><div class="raw-item__v">${formatVal(v)}</div>`;
    rawWrap.appendChild(el);
  });

  rawGrid.appendChild(rawWrap);

  // Toggle raw
  const toggleRaw = $('toggleRaw');
  toggleRaw.onclick = () => {
    const shown = rawGrid.hidden === false;
    rawGrid.hidden = shown;
    grid.hidden    = !shown;
    toggleRaw.textContent = shown ? 'Show Raw' : 'Hide Raw';
    toggleRaw.setAttribute('aria-expanded', String(!shown));
  };
}

// ── Factor Cards ─────────────────────────────────────────────
function renderFactors(factors) {
  allFactors = factors;
  applyFilter('all');

  document.querySelectorAll('.fpill').forEach(btn => {
    btn.onclick = () => {
      document.querySelectorAll('.fpill').forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      applyFilter(btn.dataset.f);
    };
  });
}

function applyFilter(f) {
  const filtered = f === 'all' ? allFactors : allFactors.filter(x => x.severity === f);
  const container = $('factorGrid');
  container.innerHTML = '';

  if (!filtered.length) {
    container.innerHTML = `<p style="color:var(--text3);font-size:.85rem;padding:8px 0">No factors for this filter.</p>`;
    return;
  }

  const grid = document.createElement('div');
  grid.className = 'factor-list';

  filtered.forEach(f => {
    const card = document.createElement('div');
    card.className = `factor-card factor-card--${f.severity}`;
    card.innerHTML = `
      <div class="factor-card__top">
        <span class="factor-card__name">${esc(f.label)}</span>
        <span class="factor-card__val">${formatVal(f.value)}</span>
        <span class="factor-card__sev factor-card__sev--${f.severity}">${f.severity}</span>
      </div>
      <p class="factor-card__msg">${esc(f.message)}</p>`;
    grid.appendChild(card);
  });

  container.appendChild(grid);
}

// ════════════════════════════════════════════════════════════
// HISTORY
// ════════════════════════════════════════════════════════════
function saveToHistory(data) {
  const hist = getHistory();
  hist.unshift({
    url:        data.url,
    prediction: data.prediction,
    risk_level: data.risk_level,
    risk_score: data.risk_score,
    confidence: data.confidence,
    timestamp:  new Date().toISOString(),
    id:         Date.now(),
  });
  localStorage.setItem(SK.HISTORY, JSON.stringify(hist.slice(0, MAX_HISTORY)));
}

function getHistory() {
  try { return JSON.parse(localStorage.getItem(SK.HISTORY) || '[]'); } catch { return []; }
}

function renderHistory() {
  const hist   = getHistory();
  const search = ($('histSearch')?.value || '').toLowerCase();
  const list   = $('histList');
  const empty  = $('histEmpty');

  list.innerHTML = '';
  const filtered = hist.filter(h => h.url.toLowerCase().includes(search));

  empty.style.display = filtered.length ? 'none' : 'flex';

  filtered.forEach(h => {
    const color = COLOR[h.risk_level] || '#888';
    const item  = document.createElement('div');
    item.className = 'hist-item';
    item.innerHTML = `
      <span class="hist-item__dot" style="background:${color};box-shadow:0 0 6px ${color}"></span>
      <span class="hist-item__url" title="${esc(h.url)}">${esc(h.url)}</span>
      <div class="hist-item__meta">
        <span class="hist-item__class" style="background:${color}22;color:${color};border:1px solid ${color};border-radius:100px;padding:2px 9px">${capitalize(h.prediction)}</span>
        <span class="hist-item__score" style="color:${color}">${h.risk_score}/100</span>
        <span class="hist-item__time">${timeAgo(h.timestamp)}</span>
        <div class="hist-item__actions">
          <button class="hist-action" title="Re-scan" data-url="${esc(h.url)}">
            <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="23 4 23 10 17 10"/><path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"/></svg>
          </button>
          <button class="hist-action hist-action--del" title="Delete" data-id="${h.id}">
            <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/></svg>
          </button>
        </div>
      </div>`;
    list.appendChild(item);

    // Re-scan
    item.querySelector('[data-url]').onclick = (e) => {
      e.stopPropagation();
      urlInput.value = h.url;
      onInputChange();
      switchToSection('scanner');
      triggerScan();
    };

    // Delete
    item.querySelector('[data-id]').onclick = (e) => {
      e.stopPropagation();
      deleteHistory(h.id);
    };
  });
}

function deleteHistory(id) {
  const hist = getHistory().filter(h => h.id !== id);
  localStorage.setItem(SK.HISTORY, JSON.stringify(hist));
  renderHistory();
  toast('Scan removed from history', 'info', 1600);
}

function switchToSection(name) {
  document.querySelectorAll('.ntab').forEach(t => {
    t.classList.toggle('active', t.dataset.section === name);
  });
  document.querySelectorAll('.sec').forEach(s => {
    s.hidden = s.id !== `sec-${name}`;
  });
}

function initHistory() {
  $('clearHistBtn').onclick = () => {
    if (confirm('Clear all scan history?')) {
      localStorage.removeItem(SK.HISTORY);
      renderHistory();
      toast('History cleared', 'info');
    }
  };
  $('histSearch').addEventListener('input', renderHistory);
}

// ════════════════════════════════════════════════════════════
// ANALYTICS
// ════════════════════════════════════════════════════════════
function renderAnalytics() {
  const hist  = getHistory();
  const empty = $('analyticsEmpty');

  if (!hist.length) {
    empty.style.display = 'flex';
    return;
  }

  empty.style.display = 'none';

  const counts = { safe:0, phishing:0, malware:0, defacement:0 };
  let riskSum  = 0;

  hist.forEach(h => {
    if (counts[h.prediction] !== undefined) counts[h.prediction]++;
    else counts['safe']++;
    riskSum += h.risk_score;
  });

  setTxt('aTotal', hist.length);
  setTxt('aSafe',  counts.safe);
  setTxt('aPhish', counts.phishing);
  setTxt('aMal',   counts.malware);
  setTxt('aDef',   counts.defacement);
  setTxt('aAvg',   hist.length ? (riskSum / hist.length).toFixed(1) : '—');

  const isDark = !['light'].includes(document.documentElement.getAttribute('data-theme'));
  const textColor = isDark ? '#7a95b8' : '#475569';
  const gridColor = isDark ? '#1e2f45' : '#e2e8f0';

  Chart.defaults.color = textColor;

  // Destroy old
  [chartDist, chartTrend, chartActivity].forEach(c => c?.destroy());

  // Threat distribution (Doughnut)
  const dCtx = $('chartDist').getContext('2d');
  chartDist = new Chart(dCtx, {
    type: 'doughnut',
    data: {
      labels: ['Safe','Phishing','Malware','Defacement'],
      datasets: [{
        data: [counts.safe, counts.phishing, counts.malware, counts.defacement],
        backgroundColor: ['#22c55e44','#ef444444','#f9731644','#f59e0b44'],
        borderColor:     ['#22c55e','#ef4444','#f97316','#f59e0b'],
        borderWidth: 2,
      }]
    },
    options: {
      plugins: { legend: { position:'bottom', labels:{ padding:14, font:{size:12} } } },
      cutout: '65%',
    }
  });

  // Risk trend (Line)
  const recent = hist.slice(0, 20).reverse();
  const tCtx   = $('chartTrend').getContext('2d');
  chartTrend = new Chart(tCtx, {
    type: 'line',
    data: {
      labels: recent.map(h => timeAgo(h.timestamp)),
      datasets: [{
        label: 'Risk Score',
        data:  recent.map(h => h.risk_score),
        borderColor: '#00d4ff',
        backgroundColor: '#00d4ff18',
        borderWidth: 2,
        fill: true,
        tension: .4,
        pointBackgroundColor: recent.map(h => COLOR[h.risk_level] || '#888'),
        pointRadius: 4,
      }]
    },
    options: {
      scales: {
        y: { min:0, max:100, grid:{color:gridColor} },
        x: { grid:{color:gridColor}, ticks:{maxRotation:30,font:{size:10}} }
      },
      plugins: { legend:{display:false} }
    }
  });

  // Scan activity bar
  const last10 = hist.slice(0, 10).reverse();
  const aCtx   = $('chartActivity').getContext('2d');
  chartActivity = new Chart(aCtx, {
    type: 'bar',
    data: {
      labels: last10.map(h => h.url.slice(0,22) + '…'),
      datasets: [{
        label: 'Risk Score',
        data:  last10.map(h => h.risk_score),
        backgroundColor: last10.map(h => (COLOR[h.risk_level] || '#888') + '88'),
        borderColor:     last10.map(h => COLOR[h.risk_level] || '#888'),
        borderWidth: 1.5,
        borderRadius: 4,
      }]
    },
    options: {
      scales: {
        y: { min:0, max:100, grid:{color:gridColor} },
        x: { grid:{display:false}, ticks:{font:{size:10}} }
      },
      plugins: { legend:{display:false} }
    }
  });
}

// ════════════════════════════════════════════════════════════
// MODEL INFO
// ════════════════════════════════════════════════════════════
function renderModelInfo() {
  const tags = $('featTags');
  if (tags && !tags.children.length) {
    FEATURES_LIST.forEach(f => {
      const tag = document.createElement('span');
      tag.className = 'feat-tag';
      tag.textContent = f;
      tags.appendChild(tag);
    });
  }
}

// ════════════════════════════════════════════════════════════
// FAVORITES
// ════════════════════════════════════════════════════════════
function getFavorites() {
  try { return JSON.parse(localStorage.getItem(SK.FAVORITES) || '[]'); } catch { return []; }
}

function addFavorite(data) {
  if (!data) return;
  const favs = getFavorites();
  if (favs.find(f => f.url === data.url)) {
    toast('Already in favorites', 'warn'); return;
  }
  favs.unshift({ url: data.url, prediction: data.prediction, risk_level: data.risk_level, risk_score: data.risk_score, id: Date.now() });
  localStorage.setItem(SK.FAVORITES, JSON.stringify(favs.slice(0, 50)));
  renderFavorites();
  toast('Saved to favorites ⭐', 'success');
}

function renderFavorites() {
  const favs   = getFavorites();
  const list   = $('favList');
  const empty  = $('favEmpty');

  list.innerHTML = '';
  if (!favs.length) { list.appendChild(empty); empty.style.display = 'flex'; return; }

  favs.forEach(f => {
    const color = COLOR[f.risk_level] || '#888';
    const item  = document.createElement('div');
    item.className = 'fav-item';
    item.innerHTML = `
      <div class="fav-item__url" title="${esc(f.url)}">${esc(f.url)}</div>
      <div class="fav-item__meta">
        <span class="fav-item__class" style="color:${color}">${capitalize(f.prediction)}</span>
        <div class="fav-item__btns">
          <button class="fav-item__btn" data-url="${esc(f.url)}">Scan</button>
          <button class="fav-item__btn fav-item__btn--del" data-id="${f.id}">✕</button>
        </div>
      </div>`;
    list.appendChild(item);

    item.querySelector('[data-url]').onclick = () => {
      urlInput.value = f.url;
      onInputChange();
      switchToSection('scanner');
      $('favPanel').hidden = true;
      triggerScan();
    };
    item.querySelector('[data-id]').onclick = () => {
      const all = getFavorites().filter(x => x.id !== f.id);
      localStorage.setItem(SK.FAVORITES, JSON.stringify(all));
      renderFavorites();
    };
  });
}

function initFavorites() {
  const fab   = $('favFab');
  const panel = $('favPanel');
  const close = $('favClose');

  if (!fab || !panel || !close) {
    console.error('Favorites elements not found');
    return;
  }

  fab.addEventListener('click', () => {
    panel.hidden = !panel.hidden;
    if (!panel.hidden) renderFavorites();
  });

  close.addEventListener('click', () => {
    panel.hidden = true;
  });

  // Click outside panel to close
  document.addEventListener('click', (e) => {
    if (!panel.hidden && !panel.contains(e.target) && e.target !== fab) {
      panel.hidden = true;
    }
  });
}

// ════════════════════════════════════════════════════════════
// DOWNLOAD REPORTS
// ════════════════════════════════════════════════════════════
function downloadReport(format) {
  if (!currentResult) { toast('No result to download', 'warn'); return; }

  let content, filename, mime;

  if (format === 'json') {
    content  = JSON.stringify(currentResult, null, 2);
    filename = `phishguard-report-${Date.now()}.json`;
    mime     = 'application/json';
  } else {
    const d = currentResult;
    content = [
      '============================',
      '  PhishGuard AI Report',
      '============================',
      `URL        : ${d.url}`,
      `Prediction : ${d.prediction.toUpperCase()}`,
      `Risk Level : ${d.risk_level.toUpperCase()}`,
      `Risk Score : ${d.risk_score} / 100`,
      `Confidence : ${d.confidence}%`,
      `Analyzed   : ${new Date(d.analyzed_at).toLocaleString()}`,
      '',
      'AI Summary:',
      d.explanation?.summary || '—',
      '',
      'Class Probabilities:',
      ...Object.entries(d.probabilities).map(([k,v]) => `  ${k}: ${v}%`),
      '',
      'High-Risk Factors:',
      ...(d.explanation?.factors?.filter(f => f.severity === 'high').map(f => `  [${f.severity.toUpperCase()}] ${f.label}: ${f.message}`) || []),
      '',
      'Generated by PhishGuard AI',
    ].join('\n');
    filename = `phishguard-report-${Date.now()}.txt`;
    mime     = 'text/plain';
  }

  const blob = new Blob([content], { type: mime });
  const a    = document.createElement('a');
  a.href     = URL.createObjectURL(blob);
  a.download = filename;
  a.click();
  toast(`Downloaded ${filename}`, 'success');
}

// ════════════════════════════════════════════════════════════
// COPY RESULT
// ════════════════════════════════════════════════════════════
async function copyResult() {
  if (!currentResult) return;
  const d    = currentResult;
  const text = `PhishGuard AI Result\nURL: ${d.url}\nPrediction: ${d.prediction.toUpperCase()}\nRisk: ${d.risk_score}/100\nConfidence: ${d.confidence}%`;
  try {
    await navigator.clipboard.writeText(text);
    toast('Result copied to clipboard', 'success');
  } catch {
    toast('Copy failed — try manually', 'error');
  }
}

// ════════════════════════════════════════════════════════════
// KEYBOARD SHORTCUTS
// ════════════════════════════════════════════════════════════
function initShortcuts() {
  const overlay = $('shortcutsOverlay');

  function openModal()  { overlay.hidden = false; }
  function closeModal() { overlay.hidden = true; }

  // Footer "Shortcuts" link
  const openBtn = $('openShortcuts');
  if (openBtn) openBtn.addEventListener('click', openModal);

  // ✕ close button inside modal
  const closeBtn = $('closeShortcuts');
  if (closeBtn) closeBtn.addEventListener('click', closeModal);

  // Click outside modal box to close
  overlay.addEventListener('click', e => {
    if (e.target === overlay) closeModal();
  });

  // Keyboard shortcuts
  document.addEventListener('keydown', e => {
    const tag    = document.activeElement?.tagName;
    const typing = tag === 'INPUT' || tag === 'TEXTAREA';

    // '?' = Shift+/ — must check shiftKey to avoid firing on plain '/'
    if (!typing && e.key === '?' && e.shiftKey) {
      e.preventDefault();
      overlay.hidden ? openModal() : closeModal();
      return;
    }

    if (e.key === 'Escape') {
      closeModal();
      // also close favorites panel
      const favPanel = $('favPanel');
      if (favPanel) favPanel.hidden = true;
      return;
    }

    if ((e.ctrlKey || e.metaKey) && e.key === 'k') {
      e.preventDefault();
      urlInput.focus();
      switchToSection('scanner');
    }

    if ((e.ctrlKey || e.metaKey) && e.key === 'd') {
      e.preventDefault();
      downloadReport('json');
    }

    if ((e.ctrlKey || e.metaKey) && e.key === 'c' && !typing) {
      e.preventDefault();
      copyResult();
    }
  });
}

// ════════════════════════════════════════════════════════════
// HELPERS
// ════════════════════════════════════════════════════════════
function hideResults()   { results.hidden = true; }
function hideError()     { errBox.hidden  = true; }
function showError(msg)  { errMsg.textContent = msg; errBox.hidden = false; errBox.scrollIntoView({ block:'nearest' }); }
function setTxt(id, v)   { const el = $(id); if (el) el.textContent = v; }
function capitalize(s)   { return s ? s.charAt(0).toUpperCase() + s.slice(1) : ''; }
function esc(s)          { const d = document.createElement('div'); d.textContent = String(s); return d.innerHTML; }
function formatVal(v)    { return typeof v === 'number' ? (Number.isInteger(v) ? v : v.toFixed(4)) : String(v); }

function timeAgo(iso) {
  const d = Math.round((Date.now() - new Date(iso)) / 1000);
  if (d < 60) return `${d}s ago`;
  if (d < 3600) return `${Math.round(d/60)}m ago`;
  if (d < 86400) return `${Math.round(d/3600)}h ago`;
  return new Date(iso).toLocaleDateString();
}

function animateNum(el, from, to, ms) {
  const step = 16;
  const inc  = (to - from) / (ms / step);
  let cur    = from;
  const t    = setInterval(() => {
    cur = Math.min(cur + inc, to);
    el.textContent = Math.round(cur);
    if (cur >= to) clearInterval(t);
  }, step);
}

function onInputChange() {
  const val = urlInput.value;
  charCount.textContent = val.length;
  charCount.style.color = val.length > 1800 ? 'var(--crit)' : 'var(--text3)';
  clearBtn.style.display = val ? 'flex' : 'none';
}

// keep section switching reachable from history rescan
function switchToSection(name) {
  document.querySelectorAll('.ntab,.mobile-tab').forEach(t => t.classList.toggle('active', t.dataset.section === name));
  document.querySelectorAll('.sec').forEach(s => { s.hidden = s.id !== `sec-${name}`; });
}

// ════════════════════════════════════════════════════════════
// INIT
// ════════════════════════════════════════════════════════════
document.addEventListener('DOMContentLoaded', () => {
  initParticles();
  initTheme();
  initNav();
  initScanner();
  initHistory();
  initFavorites();
  initShortcuts();
  renderModelInfo();
  checkHealth();
  urlInput.focus();
});