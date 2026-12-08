let csrfToken = '';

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

async function loadHistory() {
  const q = encodeURIComponent(document.getElementById('history-q').value || '');
  const host = encodeURIComponent(document.getElementById('history-host').value || '');
  const res = await apiFetch(`/api/history?limit=50&cursor=0&host=${host}&q=${q}`);
  if (!res.ok) return;
  const data = await res.json();
  const tbody = document.querySelector('#history-table tbody');
  tbody.innerHTML = '';
  for (const item of data.items || []) {
    const tr = document.createElement('tr');
    tr.innerHTML = `<td>${item.id}</td><td>${item.method}</td><td>${item.host}</td><td>${item.path}</td><td>${item.status ?? '-'}</td><td>${item.latency_ms}</td>`;
    tr.addEventListener('click', () => loadHistoryDetail(item.id));
    tbody.appendChild(tr);
  }
}

async function loadHistoryDetail(id) {
  const res = await apiFetch(`/api/history/${id}`);
  if (!res.ok) return;
  const data = await res.json();
  document.getElementById('history-req-meta').textContent = JSON.stringify(data.record, null, 2);
  const frame = document.getElementById('history-preview-frame');
  frame.srcdoc = data.resp_body_b64 ? atob(data.resp_body_b64) : '';
}

document.getElementById('btn-history-search').addEventListener('click', loadHistory);
document.getElementById('btn-replay-send').addEventListener('click', async () => {
  const raw = document.getElementById('replay-raw').value;
  const target_url = document.getElementById('replay-url').value;
  const res = await apiFetch('/api/replay', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ target_url, raw_request_b64: btoa(raw) }),
  });
  document.getElementById('replay-output').textContent = await res.text();
});

bootstrapAuth().then(() => {
  loadHistory();
  setInterval(async () => {
    const res = await apiFetch('/api/metrics');
    if (res.ok) {
      const m = await res.json();
      document.getElementById('metrics-bar').textContent =
        `Drops: ${m.tee_drops} | Trunc: ${m.tee_truncations} | CA Hits: ${m.ca_hits}`;
    }
  }, 3000);
});
