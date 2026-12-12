let csrfToken = '';
let activeFuzzRunId = null;
const MAX_DOM_HISTORY_ROWS = 500;
let cursorStack = [0];
let currentCursor = 0;
let nextCursor = null;
let selectedHistoryId = null;
let selectedHistoryDetail = null;
let selectedDetailView = 'meta';
const interceptDrafts = new Map();

function b64EncodeBytes(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

function b64EncodeUtf8(str) {
  return b64EncodeBytes(new TextEncoder().encode(str));
}

function b64ToBytes(b64) {
  if (!b64) return new Uint8Array(0);
  try {
    const bin = atob(b64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) {
      bytes[i] = bin.charCodeAt(i);
    }
    return bytes;
  } catch {
    return new Uint8Array(0);
  }
}

function b64DecodeUtf8(b64) {
  return new TextDecoder().decode(b64ToBytes(b64));
}

function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join(' ');
}

function hexToBytes(hexStr) {
  const clean = hexStr.replace(/\s+/g, '');
  if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(clean)) {
    return null;
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

async function bootstrapAuth() {
  const hash = window.location.hash || '';
  const match = hash.match(/bootstrap=([a-f0-9]+)/i);
  if (match) {
    history.replaceState(null, '', window.location.pathname);
    const res = await fetch('/api/auth/session', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ code: match[1] }),
    });
    if (res.ok) {
      const data = await res.json();
      csrfToken = data.csrf_token || '';
    }
  } else {
    const res = await fetch('/api/auth/session');
    if (res.ok) {
      const data = await res.json();
      csrfToken = data.csrf_token || '';
    } else if (res.status === 401) {
      document.getElementById('metrics-bar').textContent =
        'Session expired — re-open printed bootstrap URL';
    }
  }
}

async function apiFetch(url, opts = {}) {
  const headers = Object.assign({}, opts.headers || {});
  if (opts.method && !['GET', 'HEAD'].includes(opts.method) && csrfToken) {
    headers['X-CSRF-Token'] = csrfToken;
  }
  return fetch(url, Object.assign({}, opts, { headers }));
}

document.querySelectorAll('#nav-tabs button').forEach((btn) => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('#nav-tabs button').forEach((b) => b.classList.remove('active'));
    document.querySelectorAll('.panel').forEach((p) => p.classList.remove('active'));
    btn.classList.add('active');
    document.getElementById(`tab-${btn.dataset.tab}`).classList.add('active');
  });
});

function createHistoryRow(item) {
  const tr = document.createElement('tr');
  const fields = [
    item.id,
    item.method,
    item.host,
    item.path,
    item.status ?? '-',
    item.latency_ms,
    item.capture_state || 'complete',
  ];
  for (const val of fields) {
    const td = document.createElement('td');
    td.textContent = String(val);
    tr.appendChild(td);
  }
  tr.addEventListener('click', () => loadHistoryDetail(item.id));
  return tr;
}

function updatePaginationControls() {
  document.getElementById('btn-history-prev').disabled = cursorStack.length <= 1;
  document.getElementById('btn-history-next').disabled = nextCursor === null;
  document.getElementById('history-page-info').textContent = `Page ${cursorStack.length}`;
}

async function loadHistory(cursor = 0) {
  currentCursor = cursor;
  const q = encodeURIComponent(document.getElementById('history-q').value || '');
  const mode = encodeURIComponent(document.getElementById('history-search-mode').value || 'literal');
  const host = encodeURIComponent(document.getElementById('history-host').value || '');
  const errEl = document.getElementById('history-error');
  errEl.textContent = '';

  const res = await apiFetch(
    `/api/history?limit=50&cursor=${cursor}&host=${host}&q=${q}&search_mode=${mode}`,
  );
  if (!res.ok) {
    errEl.textContent = `Search error (${res.status}): ${await res.text()}`;
    return;
  }
  const data = await res.json();
  const items = data.items || [];
  nextCursor = items.length === 50 ? (data.next_cursor ?? null) : null;
  const tbody = document.querySelector('#history-table tbody');
  tbody.replaceChildren();
  if (items.length === 0) {
    const tr = document.createElement('tr');
    tr.dataset.empty = '1';
    const td = document.createElement('td');
    td.colSpan = 7;
    td.textContent = 'No matching records';
    tr.appendChild(td);
    tbody.appendChild(tr);
  } else {
    for (const item of items) {
      tbody.appendChild(createHistoryRow(item));
    }
  }
  updatePaginationControls();
}

function renderHistoryDetailView() {
  const pre = document.getElementById('history-req-meta');
  const frame = document.getElementById('history-preview-frame');
  if (!selectedHistoryDetail) {
    pre.textContent = '';
    frame.style.display = 'none';
    return;
  }
  if (selectedDetailView === 'preview') {
    pre.style.display = 'none';
    frame.style.display = 'block';
    frame.srcdoc = b64DecodeUtf8(selectedHistoryDetail.resp_body_b64);
    return;
  }
  frame.style.display = 'none';
  pre.style.display = 'block';
  if (selectedDetailView === 'meta') {
    pre.textContent = JSON.stringify(selectedHistoryDetail.record, null, 2);
  } else if (selectedDetailView === 'req') {
    pre.textContent = b64DecodeUtf8(selectedHistoryDetail.req_body_b64) || '(empty request body)';
  } else if (selectedDetailView === 'resp') {
    pre.textContent = b64DecodeUtf8(selectedHistoryDetail.resp_body_b64) || '(empty response body)';
  } else if (selectedDetailView === 'hex') {
    const reqHex = bytesToHex(b64ToBytes(selectedHistoryDetail.req_body_b64));
    const respHex = bytesToHex(b64ToBytes(selectedHistoryDetail.resp_body_b64));
    pre.textContent = `=== REQUEST HEX ===\n${reqHex || '(empty)'}\n\n=== RESPONSE HEX ===\n${respHex || '(empty)'}`;
  }
}

document.querySelectorAll('#history-detail-tabs button[data-view]').forEach((btn) => {
  btn.addEventListener('click', () => {
    document
      .querySelectorAll('#history-detail-tabs button[data-view]')
      .forEach((b) => b.classList.remove('active'));
    btn.classList.add('active');
    selectedDetailView = btn.dataset.view;
    renderHistoryDetailView();
  });
});

async function loadHistoryDetail(id) {
  const res = await apiFetch(`/api/history/${id}`);
  if (!res.ok) return;
  selectedHistoryId = id;
  selectedHistoryDetail = await res.json();
  document.getElementById('btn-history-delete').disabled = false;
  renderHistoryDetailView();
}

async function loadIntercept() {
  const res = await apiFetch('/api/intercept');
  if (!res.ok) return;
  const data = await res.json();
  document.getElementById('chk-intercept-req').checked = Boolean(data.intercept_requests);
  document.getElementById('chk-intercept-resp').checked = Boolean(data.intercept_responses);
  if (data.max_pending) document.getElementById('intercept-max-pending').value = data.max_pending;
  if (data.timeout_secs) document.getElementById('intercept-timeout').value = data.timeout_secs;
  if (data.overflow_action) document.getElementById('intercept-overflow').value = data.overflow_action;

  const activeIds = new Set((data.pending || []).map((p) => p.id));
  for (const key of interceptDrafts.keys()) {
    if (!activeIds.has(key)) interceptDrafts.delete(key);
  }

  const list = document.getElementById('intercept-list');
  list.replaceChildren();
  for (const item of data.pending || []) {
    if (!interceptDrafts.has(item.id)) {
      const rawBytes = b64ToBytes(item.raw_b64);
      const rawText = b64DecodeUtf8(item.raw_b64);
      interceptDrafts.set(item.id, {
        rawB64: item.raw_b64,
        text: rawText,
        textSynced: rawText,
        hex: bytesToHex(rawBytes),
        mode: 'text',
        dirty: false,
      });
    }
    const draft = interceptDrafts.get(item.id);
    const card = document.createElement('div');
    card.className = 'intercept-card';

    const title = document.createElement('div');
    title.textContent = `[${item.kind}] #${item.id} ${item.method || ''} ${item.url || ''} ${draft.dirty ? '(edited)' : '(unedited original)'}`;
    card.appendChild(title);

    const ta = document.createElement('textarea');
    ta.rows = 8;
    ta.value = draft.mode === 'hex' ? draft.hex : draft.text;
    ta.addEventListener('input', () => {
      draft.dirty = true;
      if (draft.mode === 'hex') {
        draft.hex = ta.value;
      } else {
        draft.text = ta.value;
      }
      title.textContent = `[${item.kind}] #${item.id} ${item.method || ''} ${item.url || ''} (edited)`;
    });
    card.appendChild(ta);

    const actions = document.createElement('div');
    const modeBtn = document.createElement('button');
    modeBtn.textContent = draft.mode === 'hex' ? 'Switch to Text' : 'Switch to Hex';
    modeBtn.addEventListener('click', () => {
      // Sync edits across modes before switching, so neither view goes stale.
      // Text is a lossy UTF-8 view: only re-derive hex from it when the user
      // actually edited the text since the last sync — otherwise keep the
      // exact original hex bytes (a lossy round-trip would corrupt binary).
      if (draft.mode === 'hex') {
        const bytes = hexToBytes(draft.hex);
        if (!bytes) {
          alert('Invalid hex bytes in intercept editor');
          return;
        }
        draft.text = new TextDecoder().decode(bytes);
        draft.textSynced = draft.text;
      } else if (draft.text !== draft.textSynced) {
        draft.hex = bytesToHex(new TextEncoder().encode(draft.text));
        draft.textSynced = draft.text;
      }
      draft.mode = draft.mode === 'hex' ? 'text' : 'hex';
      ta.value = draft.mode === 'hex' ? draft.hex : draft.text;
      modeBtn.textContent = draft.mode === 'hex' ? 'Switch to Text' : 'Switch to Hex';
    });

    const fwdBtn = document.createElement('button');
    fwdBtn.textContent = 'Forward';
    fwdBtn.addEventListener('click', async () => {
      let modified_raw_b64 = null;
      if (draft.dirty) {
        if (draft.mode === 'hex') {
          const bytes = hexToBytes(draft.hex);
          if (!bytes) {
            alert('Invalid hex bytes in intercept editor');
            return;
          }
          modified_raw_b64 = b64EncodeBytes(bytes);
        } else {
          modified_raw_b64 = b64EncodeUtf8(draft.text);
        }
      }
      const r = await apiFetch(`/api/intercept/${item.id}/forward`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ modified_raw_b64 }),
      });
      if (r.ok) {
        interceptDrafts.delete(item.id);
        loadIntercept();
      } else {
        alert(`Forward failed (${r.status}): ${await r.text()}`);
      }
    });

    const dropBtn = document.createElement('button');
    dropBtn.textContent = 'Drop';
    dropBtn.addEventListener('click', async () => {
      const r = await apiFetch(`/api/intercept/${item.id}/drop`, { method: 'POST' });
      if (r.ok) {
        interceptDrafts.delete(item.id);
        loadIntercept();
      }
    });

    actions.appendChild(modeBtn);
    actions.appendChild(fwdBtn);
    actions.appendChild(dropBtn);
    card.appendChild(actions);
    list.appendChild(card);
  }
}

async function loadScope() {
  const res = await apiFetch('/api/scope');
  if (!res.ok) return;
  const rules = await res.json();
  document.getElementById('scope-json').value = JSON.stringify(rules, null, 2);
}

async function loadMatchReplace() {
  const res = await apiFetch('/api/match-replace');
  if (!res.ok) return;
  const rules = await res.json();
  document.getElementById('mr-json').value = JSON.stringify(rules, null, 2);
}

async function loadFuzzerResults(runId) {
  if (!runId) return;
  const res = await apiFetch(`/api/fuzzer/runs/${runId}?limit=100&cursor=0`);
  if (!res.ok) return;
  const data = await res.json();
  const tbody = document.querySelector('#fuzz-results-table tbody');
  tbody.replaceChildren();
  for (const a of data.attempts || []) {
    const tr = document.createElement('tr');
    for (const v of [
      a.ts_ms,
      a.payload_json,
      a.status ?? '-',
      a.resp_len,
      a.latency_ms,
      a.error_text || '',
    ]) {
      const td = document.createElement('td');
      td.textContent = String(v);
      tr.appendChild(td);
    }
    tbody.appendChild(tr);
  }
}

async function connectWebSocket() {
  let ticket = null;
  try {
    const res = await apiFetch('/api/auth/ws-ticket', { method: 'POST' });
    if (res.ok) {
      ({ ticket } = await res.json());
    }
  } catch {
    ticket = null;
  }
  if (!ticket) {
    setTimeout(connectWebSocket, 3000);
    return;
  }

  const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
  const ws = new WebSocket(`${proto}//${window.location.host}/api/ws?ticket=${encodeURIComponent(ticket)}`);
  ws.onmessage = (ev) => {
    let msg;
    try {
      msg = JSON.parse(ev.data);
    } catch {
      return;
    }
    if (msg.type === 'history_item') {
      const d = msg.data;
      if (!d || currentCursor !== 0) return;
      const q = document.getElementById('history-q').value || '';
      const host = document.getElementById('history-host').value || '';
      if (!q && (!host || (d.host && d.host.includes(host)))) {
        const tbody = document.querySelector('#history-table tbody');
        if (tbody.firstElementChild && tbody.firstElementChild.dataset.empty === '1') {
          tbody.replaceChildren();
        }
        tbody.insertBefore(createHistoryRow(d), tbody.firstChild);
        while (tbody.rows.length > MAX_DOM_HISTORY_ROWS) {
          tbody.deleteRow(tbody.rows.length - 1);
        }
      }
    } else if (msg.type === 'resync') {
      loadHistory(currentCursor);
      loadIntercept();
    } else if (msg.type === 'intercept_pending') {
      loadIntercept();
    } else if (msg.type === 'intercept_overflow') {
      const reason = msg.data?.reason || 'intercept overflow/timeout';
      document.getElementById('intercept-warning').textContent = `Warning: ${reason}`;
      loadIntercept();
    } else if (msg.type === 'fuzzer_progress') {
      const d = msg.data;
      if (!d) return;
      if (activeFuzzRunId === null || d.run_id === activeFuzzRunId) {
        document.getElementById('fuzz-status').textContent =
          `Run #${d.run_id}: ${d.status} (completed: ${d.completed}/${d.total ?? '?'}, persisted: ${d.persisted ?? 0}, errors: ${d.attempt_errors ?? 0})`;
        if (d.status !== 'running') {
          document.getElementById('btn-fuzz-cancel').disabled = true;
          document.getElementById('btn-fuzz-pause').disabled = true;
          document.getElementById('btn-fuzz-resume').disabled = true;
          loadFuzzerResults(d.run_id);
        }
      }
    }
  };
  ws.onclose = () => {
    setTimeout(connectWebSocket, 3000);
  };
}

document.getElementById('btn-history-search').addEventListener('click', () => {
  cursorStack = [0];
  loadHistory(0);
});

document.getElementById('btn-history-prev').addEventListener('click', () => {
  if (cursorStack.length <= 1) return;
  cursorStack.pop();
  loadHistory(cursorStack[cursorStack.length - 1]);
});

document.getElementById('btn-history-next').addEventListener('click', () => {
  if (nextCursor === null) return;
  cursorStack.push(nextCursor);
  loadHistory(nextCursor);
});

document.getElementById('btn-history-clear').addEventListener('click', async () => {
  const res = await apiFetch('/api/history', { method: 'DELETE' });
  if (res.ok) {
    cursorStack = [0];
    loadHistory(0);
  }
});

document.getElementById('btn-history-delete').addEventListener('click', async () => {
  if (!selectedHistoryId) return;
  const res = await apiFetch(`/api/history/${selectedHistoryId}`, { method: 'DELETE' });
  if (res.ok) {
    selectedHistoryId = null;
    selectedHistoryDetail = null;
    document.getElementById('btn-history-delete').disabled = true;
    renderHistoryDetailView();
    loadHistory(currentCursor);
  }
});

document.getElementById('btn-replay-send').addEventListener('click', async () => {
  const btn = document.getElementById('btn-replay-send');
  btn.disabled = true;
  try {
    const raw = document.getElementById('replay-raw').value;
    const target_url = document.getElementById('replay-url').value;
    const allow_out_of_scope = document.getElementById('replay-allow-oos').checked;
    const res = await apiFetch('/api/replay', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ target_url, raw_request_b64: b64EncodeUtf8(raw), allow_out_of_scope }),
    });
    document.getElementById('replay-output').textContent = await res.text();
  } finally {
    btn.disabled = false;
  }
});

document.getElementById('btn-save-intercept').addEventListener('click', async () => {
  const intercept_requests = document.getElementById('chk-intercept-req').checked;
  const intercept_responses = document.getElementById('chk-intercept-resp').checked;
  const max_pending = parseInt(document.getElementById('intercept-max-pending').value || '64', 10);
  const timeout_secs = parseInt(document.getElementById('intercept-timeout').value || '60', 10);
  const overflow_action = document.getElementById('intercept-overflow').value || 'drop';
  const res = await apiFetch('/api/intercept/config', {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      intercept_requests,
      intercept_responses,
      max_pending,
      timeout_secs,
      overflow_action,
    }),
  });
  if (res.ok) loadIntercept();
});

document.getElementById('btn-fuzz-start').addEventListener('click', async () => {
  const startBtn = document.getElementById('btn-fuzz-start');
  if (startBtn.disabled) return;
  startBtn.disabled = true;
  const name = document.getElementById('fuzz-name').value || 'fuzz-run';
  const target_url = document.getElementById('fuzz-url').value;
  const mode = document.getElementById('fuzz-mode').value;
  const template = document.getElementById('fuzz-template').value;
  const rateRaw = document.getElementById('fuzz-rate-limit').value;
  const rate_limit_rps = rateRaw ? parseInt(rateRaw, 10) : null;
  const allow_out_of_scope = document.getElementById('fuzz-allow-oos').checked;
  const rawLines = document.getElementById('fuzz-wordlist').value.split('\n');
  const wordlists = [];
  let current = [];
  for (const line of rawLines) {
    const trimmed = line.trim();
    if (trimmed === '---') {
      if (current.length > 0) {
        wordlists.push(current);
        current = [];
      }
    } else if (trimmed.length > 0) {
      current.push(trimmed);
    }
  }
  if (current.length > 0) {
    wordlists.push(current);
  }

  const res = await apiFetch('/api/fuzzer/runs', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      name,
      template_req_id: null,
      raw_request_b64: b64EncodeUtf8(template),
      target_url,
      mode,
      wordlists,
      concurrency: 16,
      rate_limit_rps,
      allow_out_of_scope,
    }),
  });
  if (!res.ok) {
    document.getElementById('fuzz-status').textContent = `Error ${res.status}: ${await res.text()}`;
    startBtn.disabled = false;
    return;
  }
  const data = await res.json();
  activeFuzzRunId = data.run_id;
  document.getElementById('btn-fuzz-cancel').disabled = false;
  document.getElementById('btn-fuzz-pause').disabled = false;
  document.getElementById('btn-fuzz-resume').disabled = false;
  document.getElementById('btn-fuzz-refresh').disabled = false;
  document.getElementById('fuzz-status').textContent = `Run #${activeFuzzRunId}: started`;
  startBtn.disabled = false;
});

document.getElementById('btn-fuzz-pause').addEventListener('click', async () => {
  if (activeFuzzRunId === null) return;
  await apiFetch(`/api/fuzzer/runs/${activeFuzzRunId}/pause`, { method: 'POST' });
});

document.getElementById('btn-fuzz-resume').addEventListener('click', async () => {
  if (activeFuzzRunId === null) return;
  await apiFetch(`/api/fuzzer/runs/${activeFuzzRunId}/resume`, { method: 'POST' });
});

document.getElementById('btn-fuzz-cancel').addEventListener('click', async () => {
  if (activeFuzzRunId === null) return;
  await apiFetch(`/api/fuzzer/runs/${activeFuzzRunId}/cancel`, { method: 'POST' });
});

document.getElementById('btn-fuzz-refresh').addEventListener('click', () => {
  loadFuzzerResults(activeFuzzRunId);
});

document.getElementById('btn-mr-add').addEventListener('click', () => {
  let rules = [];
  try {
    rules = JSON.parse(document.getElementById('mr-json').value);
  } catch {}
  const nextId = rules.reduce((m, r) => Math.max(m, r.id || 0), 0) + 1;
  rules.push({
    id: nextId,
    priority: nextId,
    target: document.getElementById('mr-target').value,
    pattern: document.getElementById('mr-pattern').value,
    replacement: document.getElementById('mr-replacement').value,
    is_regex: document.getElementById('mr-regex').checked,
    enabled: true,
  });
  document.getElementById('mr-json').value = JSON.stringify(rules, null, 2);
});

document.getElementById('btn-mr-save').addEventListener('click', async () => {
  let rules;
  try {
    rules = JSON.parse(document.getElementById('mr-json').value);
  } catch (e) {
    alert(`Invalid Match & Replace JSON: ${e.message}`);
    return;
  }
  const res = await apiFetch('/api/match-replace', {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(rules),
  });
  if (!res.ok) {
    alert(`Failed to save Match & Replace rules: ${await res.text()}`);
  }
});

document.getElementById('btn-scope-add').addEventListener('click', () => {
  let rules = [];
  try {
    rules = JSON.parse(document.getElementById('scope-json').value);
  } catch {}
  const nextId = rules.reduce((m, r) => Math.max(m, r.id || 0), 0) + 1;
  rules.push({
    id: nextId,
    pattern: document.getElementById('scope-pattern').value,
    is_regex: document.getElementById('scope-regex').checked,
    include: document.getElementById('scope-include').checked,
    enabled: true,
  });
  document.getElementById('scope-json').value = JSON.stringify(rules, null, 2);
});

document.getElementById('btn-scope-save').addEventListener('click', async () => {
  let rules;
  try {
    rules = JSON.parse(document.getElementById('scope-json').value);
  } catch (e) {
    alert(`Invalid Scope JSON: ${e.message}`);
    return;
  }
  const res = await apiFetch('/api/scope', {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(rules),
  });
  if (!res.ok) {
    alert(`Failed to save Scope rules: ${await res.text()}`);
  }
});

bootstrapAuth().then(() => {
  loadHistory(0);
  loadIntercept();
  loadScope();
  loadMatchReplace();
  connectWebSocket();
  setInterval(async () => {
    const res = await apiFetch('/api/metrics');
    if (res.ok) {
      const m = await res.json();
      const dbMb = ((m.db_size_bytes || 0) / (1024 * 1024)).toFixed(2);
      document.getElementById('metrics-bar').textContent =
        `Drops: ${m.tee_drops} | Trunc: ${m.tee_truncations} | Ingest Drops: ${m.ingest_drops} | Commit Errs: ${m.ingest_commit_errors ?? 0} | DB: ${dbMb} MB`;
    }
  }, 3000);
});
