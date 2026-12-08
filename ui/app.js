let csrfToken = '';
let activeFuzzRunId = null;
const MAX_DOM_HISTORY_ROWS = 500;
let cursorStack = [0];
let currentCursor = 0;
let nextCursor = null;

function b64EncodeUtf8(str) {
  const bytes = new TextEncoder().encode(str);
  let bin = '';
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

function b64DecodeUtf8(b64) {
  if (!b64) return '';
  try {
    const bin = atob(b64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) {
      bytes[i] = bin.charCodeAt(i);
    }
    return new TextDecoder().decode(bytes);
  } catch {
    return '';
  }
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
  if (opts.method && opts.method !== 'GET' && csrfToken) {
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
  const host = encodeURIComponent(document.getElementById('history-host').value || '');
  const res = await apiFetch(`/api/history?limit=50&cursor=${cursor}&host=${host}&q=${q}`);
  if (!res.ok) return;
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

async function loadHistoryDetail(id) {
  const res = await apiFetch(`/api/history/${id}`);
  if (!res.ok) return;
  const data = await res.json();
  document.getElementById('history-req-meta').textContent = JSON.stringify(data.record, null, 2);
  const frame = document.getElementById('history-preview-frame');
  frame.srcdoc = b64DecodeUtf8(data.resp_body_b64);
}

async function loadIntercept() {
  const res = await apiFetch('/api/intercept');
  if (!res.ok) return;
  const data = await res.json();
  document.getElementById('chk-intercept-req').checked = Boolean(data.intercept_requests);
  document.getElementById('chk-intercept-resp').checked = Boolean(data.intercept_responses);

  const list = document.getElementById('intercept-list');
  list.replaceChildren();
  for (const item of data.pending || []) {
    const card = document.createElement('div');
    card.className = 'intercept-card';

    const title = document.createElement('div');
    title.textContent = `[${item.kind}] #${item.id} ${item.method || ''} ${item.url || ''}`;
    card.appendChild(title);

    const ta = document.createElement('textarea');
    ta.rows = 8;
    ta.value = b64DecodeUtf8(item.raw_b64);
    card.appendChild(ta);

    const actions = document.createElement('div');
    const fwdBtn = document.createElement('button');
    fwdBtn.textContent = 'Forward';
    fwdBtn.addEventListener('click', async () => {
      const r = await apiFetch(`/api/intercept/${item.id}/forward`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ modified_raw_b64: b64EncodeUtf8(ta.value) }),
      });
      if (r.ok) {
        loadIntercept();
      } else {
        alert(`Forward failed (${r.status}): ${await r.text()}`);
      }
    });

    const dropBtn = document.createElement('button');
    dropBtn.textContent = 'Drop';
    dropBtn.addEventListener('click', async () => {
      const r = await apiFetch(`/api/intercept/${item.id}/drop`, { method: 'POST' });
      if (r.ok) loadIntercept();
    });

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

async function connectWebSocket() {
  const res = await apiFetch('/api/auth/ws-ticket', { method: 'POST' });
  if (!res.ok) return;
  const { ticket } = await res.json();
  if (!ticket) return;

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
        tbody.appendChild(createHistoryRow(d));
        while (tbody.rows.length > MAX_DOM_HISTORY_ROWS) {
          tbody.deleteRow(0);
        }
      }
    } else if (msg.type === 'intercept_pending') {
      loadIntercept();
    } else if (msg.type === 'fuzzer_progress') {
      const d = msg.data;
      if (!d) return;
      if (activeFuzzRunId === null || d.run_id === activeFuzzRunId) {
        document.getElementById('fuzz-status').textContent =
          `Run #${d.run_id}: ${d.status} (${d.completed}/${d.total ?? '?'}, persisted: ${d.persisted ?? 0})`;
        if (d.status !== 'running') {
          document.getElementById('btn-fuzz-cancel').disabled = true;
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

document.getElementById('btn-replay-send').addEventListener('click', async () => {
  const raw = document.getElementById('replay-raw').value;
  const target_url = document.getElementById('replay-url').value;
  const res = await apiFetch('/api/replay', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ target_url, raw_request_b64: b64EncodeUtf8(raw) }),
  });
  document.getElementById('replay-output').textContent = await res.text();
});

document.getElementById('btn-save-intercept').addEventListener('click', async () => {
  const intercept_requests = document.getElementById('chk-intercept-req').checked;
  const intercept_responses = document.getElementById('chk-intercept-resp').checked;
  const res = await apiFetch('/api/intercept/config', {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ intercept_requests, intercept_responses }),
  });
  if (res.ok) loadIntercept();
});

document.getElementById('btn-fuzz-start').addEventListener('click', async () => {
  const name = document.getElementById('fuzz-name').value || 'fuzz-run';
  const target_url = document.getElementById('fuzz-url').value;
  const mode = document.getElementById('fuzz-mode').value;
  const template = document.getElementById('fuzz-template').value;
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
    }),
  });
  if (!res.ok) {
    document.getElementById('fuzz-status').textContent = `Error ${res.status}: ${await res.text()}`;
    return;
  }
  const data = await res.json();
  activeFuzzRunId = data.run_id;
  document.getElementById('btn-fuzz-cancel').disabled = false;
  document.getElementById('fuzz-status').textContent = `Run #${activeFuzzRunId}: started`;
});

document.getElementById('btn-fuzz-cancel').addEventListener('click', async () => {
  if (activeFuzzRunId === null) return;
  await apiFetch(`/api/fuzzer/runs/${activeFuzzRunId}/cancel`, { method: 'POST' });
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
    alert(`Failed to save Match & Replace rules: ${res.status}`);
  }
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
    alert(`Failed to save Scope rules: ${res.status}`);
  }
});

bootstrapAuth().then(() => {
  loadHistory();
  loadIntercept();
  loadScope();
  loadMatchReplace();
  connectWebSocket();
  setInterval(async () => {
    const res = await apiFetch('/api/metrics');
    if (res.ok) {
      const m = await res.json();
      document.getElementById('metrics-bar').textContent =
        `Drops: ${m.tee_drops} | Trunc: ${m.tee_truncations} | Ingest Drops: ${m.ingest_drops} | FTS Shed: ${m.fts_shed_count}`;
    }
  }, 3000);
});
