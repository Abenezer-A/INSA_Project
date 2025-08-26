const API_BASE = (location.hostname === 'localhost' || location.hostname === '127.0.0.1')
  ? 'http://localhost:8000/api/v1'
  : '/api/v1';

// UI helpers
const $ = (sel) => document.querySelector(sel);
const create = (tag, cls) => { const el = document.createElement(tag); if (cls) el.className = cls; return el; };

async function fetchJSON(url, options={}) {
  const res = await fetch(url, { headers: { 'Content-Type': 'application/json' }, ...options });
  if (!res.ok) throw new Error(await res.text());
  return res.json();
}

// Charts
let severityChart;
function updateSeverityChart(scans) {
  const counts = { CRITICAL:0, HIGH:0, MEDIUM:0, LOW:0, INFO:0 };
  scans.forEach(s => (s.vulnerabilities || []).forEach(v => { counts[v.severity] = (counts[v.severity]||0)+1; }));
  const ctx = document.getElementById('severityChart').getContext('2d');
  const data = [counts.CRITICAL, counts.HIGH, counts.MEDIUM, counts.LOW, counts.INFO];
  if (severityChart) severityChart.destroy();
  severityChart = new Chart(ctx, { type:'bar', data:{ labels:Object.keys(counts), datasets:[{ label:'Vulnerabilities', data }] } });
}

// Render scans table
function renderScans(scans) {
  const tbody = $('#scanTableBody');
  tbody.innerHTML = '';
  const q = $('#searchInput').value.toLowerCase();
  const statusF = $('#statusFilter').value;
  const sevF = $('#severityFilter').value;

  const filtered = scans.filter(s => {
    const joined = JSON.stringify(s).toLowerCase();
    const has = !q || joined.includes(q);
    const statusOk = !statusF || s.status === statusF;
    const sevOk = !sevF || (s.vulnerabilities||[]).some(v => v.severity === sevF);
    return has && statusOk && sevOk;
  });

  $('#scanCount').textContent = `${filtered.length} / ${scans.length} shown`;

  for (const s of filtered) {
    const tr = create('tr', 'border-t');
    tr.innerHTML = `
      <td class="px-5 py-3">${s.id}</td>
      <td class="px-5 py-3"><div class="truncate max-w-xs" title="${s.target.url}">${s.target.url}</div></td>
      <td class="px-5 py-3"><span class="px-2 py-1 rounded-lg ${badge(s.status)}">${s.status}</span></td>
      <td class="px-5 py-3">${s.profile}</td>
      <td class="px-5 py-3">${new Date(s.created_at).toLocaleString()}</td>
      <td class="px-5 py-3">${(s.vulnerabilities||[]).length}</td>
      <td class="px-5 py-3 flex gap-2">
        <button class="px-2 py-1 rounded-lg bg-slate-200" data-action="details" data-id="${s.id}">Details</button>
        <button class="px-2 py-1 rounded-lg bg-indigo-600 text-white" data-action="rescan" data-url="${s.target.url}">Re-scan</button>
      </td>
    `;
    tbody.appendChild(tr);
  }
}

function badge(status) {
  switch (status) {
    case 'COMPLETED': return 'bg-green-100 text-green-800';
    case 'FAILED': return 'bg-red-100 text-red-800';
    case 'RUNNING': return 'bg-amber-100 text-amber-800';
    default: return 'bg-slate-100 text-slate-800';
  }
}

async function loadScans() {
  try {
    // Include vulnerabilities and target in scan listing if API supports; otherwise fetch report per scan
    const scans = await fetchJSON(`${API_BASE}/scans?limit=200`);
    // If fields missing, enrich by fetching report per scan (best effort)
    const enriched = await Promise.all(scans.map(async s => {
      try {
        const r = await fetchJSON(`${API_BASE}/scans/${s.id}/report`);
        return { ...s, ...r.summary, vulnerabilities: r.vulnerabilities, target: r.target || s.target || { url: s.target_url || 'N/A' } };
      } catch { return s; }
    }));
    renderScans(enriched);
    updateSeverityChart(enriched);
    attachRowActions();
  } catch (e) {
    console.error(e);
  }
}

function attachRowActions() {
  $('#scanTableBody').onclick = async (ev) => {
    const btn = ev.target.closest('button'); if (!btn) return;
    const action = btn.dataset.action;
    if (action === 'details') {
      const id = btn.dataset.id;
      const report = await fetchJSON(`${API_BASE}/scans/${id}/report`);
      openDrawer(renderReport(report));
    } else if (action === 'rescan') {
      const url = btn.dataset.url;
      await createScan(url, $('#profile').value);
    }
  };
}

function renderReport(report) {
  const wrap = create('div');
  const vulns = report.vulnerabilities || [];
  wrap.innerHTML = `
    <h2 class="text-xl font-semibold mb-1">Scan #${report.scan.id}</h2>
    <p class="text-slate-500 mb-4">${report.target?.url || ''}</p>
    <div class="grid md:grid-cols-2 gap-4 mb-6">
      <div class="p-4 bg-slate-50 rounded-xl"><div class="text-slate-500">Status</div><div class="font-semibold">${report.scan.status}</div></div>
      <div class="p-4 bg-slate-50 rounded-xl"><div class="text-slate-500">Profile</div><div class="font-semibold">${report.scan.profile}</div></div>
      <div class="p-4 bg-slate-50 rounded-xl"><div class="text-slate-500">Created</div><div class="font-semibold">${new Date(report.scan.created_at).toLocaleString()}</div></div>
      <div class="p-4 bg-slate-50 rounded-xl"><div class="text-slate-500">Vulnerabilities</div><div class="font-semibold">${vulns.length}</div></div>
    </div>
    <h3 class="font-semibold mb-2">Findings</h3>
    <div class="space-y-2">
      ${vulns.map(v => `
        <div class="border rounded-xl p-3">
          <div class="flex items-center justify-between">
            <div class="font-semibold">${v.type}</div>
            <span class="px-2 py-1 rounded-lg ${badgeFromSeverity(v.severity)}">${v.severity}</span>
          </div>
          <div class="text-sm text-slate-600 mt-1 break-all">${v.url || ''}</div>
          ${v.payload ? `<pre class="bg-slate-100 p-2 rounded mt-2 overflow-x-auto text-xs">${v.payload}</pre>` : ''}
          ${v.evidence ? `<pre class="bg-slate-100 p-2 rounded mt-2 overflow-x-auto text-xs">${v.evidence}</pre>` : ''}
          ${v.poc ? `<a href="${v.poc}" target="_blank" class="inline-block mt-2 text-indigo-600">Proof of Concept</a>` : ''}
        </div>
      `).join('')}
    </div>
  `;
  return wrap;
}

function badgeFromSeverity(sev) {
  switch (sev) {
    case 'CRITICAL': return 'bg-red-100 text-red-800';
    case 'HIGH': return 'bg-orange-100 text-orange-800';
    case 'MEDIUM': return 'bg-amber-100 text-amber-800';
    case 'LOW': return 'bg-blue-100 text-blue-800';
    default: return 'bg-slate-100 text-slate-800';
  }
}

function openDrawer(content) {
  $('#drawerContent').innerHTML = '';
  $('#drawerContent').appendChild(content);
  $('#drawer').classList.remove('hidden');
}
$('#drawerClose').onclick = () => $('#drawer').classList.add('hidden');

// Create scan
async function createScan(url, profile) {
  const body = JSON.stringify({ url, profile });
  $('#formMsg').textContent = 'Starting scan...';
  try {
    await fetchJSON(`${API_BASE}/scans/`, { method:'POST', body });
    $('#formMsg').textContent = 'Scan started.';
    loadScans();
  } catch (e) {
    $('#formMsg').textContent = 'Error: ' + e.message;
  }
}

$('#scanForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const url = $('#targetUrl').value.trim();
  const profile = $('#profile').value;
  await createScan(url, profile);
  e.target.reset();
});

$('#refreshBtn').onclick = loadScans;
$('#clearFilters').onclick = () => {
  $('#searchInput').value=''; $('#statusFilter').value=''; $('#severityFilter').value=''; renderScans(window.__scans||[]);
};

// Live filtering
['#searchInput','#statusFilter','#severityFilter'].forEach(sel => {
  document.querySelector(sel).addEventListener('input', () => renderScans(window.__scans||[]));
});

// initial load + auto refresh
async function init() { await loadScans(); setInterval(loadScans, 10000); }
init();
