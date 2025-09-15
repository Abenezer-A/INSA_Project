const API_BASE = '/api/v1';

// UI helpers
const $ = (sel) => document.querySelector(sel);
const create = (tag, cls) => { const el = document.createElement(tag); if (cls) el.className = cls; return el; };

async function fetchJSON(url, options={}) {
  const res = await fetch(url, { headers: { 'Content-Type': 'application/json' }, ...options });
  if (!res.ok) {
    try {
      const errorBody = await res.json();
      throw new Error(errorBody.detail || 'An unknown error occurred.');
    } catch {
      throw new Error(`An HTTP error ${res.status} occurred.`);
    }
  }
  const text = await res.text();
  return text ? JSON.parse(text) : {};
}

// Charts
let severityChart;
function updateSeverityChart(scans) {
  const counts = { CRITICAL:0, HIGH:0, MEDIUM:0, LOW:0, INFO:0 };
  scans.forEach(s => (s.vulnerabilities || []).forEach(v => { counts[v.severity.toUpperCase()] = (counts[v.severity.toUpperCase()]||0)+1; }));
  const ctx = document.getElementById('severityChart').getContext('2d');
  const data = [counts.CRITICAL, counts.HIGH, counts.MEDIUM, counts.LOW, counts.INFO];
  if (severityChart) severityChart.destroy();
  severityChart = new Chart(ctx, { type:'bar', data:{ labels:Object.keys(counts), datasets:[{ label:'Vulnerabilities', data }] } });
}

// Render scans table
function renderScans(scans) {
  window.__scans = scans; 
  const tbody = $('#scanTableBody');
  tbody.innerHTML = '';
  const q = $('#searchInput').value.toLowerCase();
  const statusF = $('#statusFilter').value;
  const sevF = $('#severityFilter').value;

  const filtered = scans.filter(s => {
    const joined = JSON.stringify(s).toLowerCase();
    const has = !q || joined.includes(q);
    const statusOk = !statusF || s.status === statusF;
    const sevOk = !sevF || (s.vulnerabilities||[]).some(v => v.severity.toUpperCase() === sevF);
    return has && statusOk && sevOk;
  });

  $('#scanCount').textContent = `${filtered.length} / ${scans.length} shown`;

  for (const s of filtered) {
    const tr = create('tr', 'border-t');
    tr.dataset.scanId = s.id;
    tr.innerHTML = `
      <td class="px-5 py-3">${s.id}</td>
      <td class="px-5 py-3"><div class="truncate max-w-xs" title="${s.target.url}">${s.target.url}</div></td>
      <td class="px-5 py-3"><span class="px-2 py-1 rounded-lg ${badge(s.status)}">${s.status}</span></td>
      <td class="px-5 py-3">${s.profile}</td>
      <td class="px-5 py-3">${new Date(s.created_at).toLocaleString()}</td>
      <td class="px-5 py-3">${(s.vulnerabilities||[]).length}</td>
      <td class="px-5 py-3 flex gap-2">
        <button class="px-2 py-1 rounded-lg bg-slate-200 hover:bg-slate-300" data-action="details" data-id="${s.id}">Details</button>
        ${s.status === 'RUNNING' || s.status === 'STARTED' ? `<button class="px-2 py-1 rounded-lg bg-red-200 hover:bg-red-300 text-red-800" data-action="cancel" data-id="${s.id}">Cancel</button>` : ''}
      </td>
    `;
    tbody.appendChild(tr);
  }
}

function badge(status) {
  switch (status) {
    case 'COMPLETED': return 'bg-green-100 text-green-800';
    case 'FAILED': return 'bg-red-100 text-red-800';
    case 'RUNNING': return 'bg-yellow-100 text-yellow-800 animate-pulse';
    case 'STARTED': return 'bg-blue-100 text-blue-800 animate-pulse';
    default: return 'bg-slate-100 text-slate-800';
  }
}

async function loadScans() {
  try {
    const scans = await fetchJSON(`${API_BASE}/scans/?limit=200`);
    renderScans(scans);
    updateSeverityChart(scans);
  } catch (e) {
    console.error("Failed to load scans:", e);
    $('#scanTableBody').innerHTML = `<tr><td colspan="7" class="text-center p-5 text-red-500">Error loading scans. Is the backend running?</td></tr>`;
  }
}

// Attach row actions
$('#scanTableBody').addEventListener('click', async (ev) => {
    const btn = ev.target.closest('button'); if (!btn) return;
    const action = btn.dataset.action;
    const id = btn.dataset.id;
    if (action === 'details') {
      try {
        const scanData = await fetchJSON(`${API_BASE}/scans/${id}/report`);
        if (scanData) {
            $('#drawerContent').innerHTML = '';
            $('#drawerContent').appendChild(renderReport(scanData));
            renderSiteTree(scanData);
            $('#drawer').classList.remove('hidden');
        }
      } catch(e) {
        alert('Could not load scan details: ' + e.message);
      }
    } else if (action === 'cancel') {
        if (confirm(`Are you sure you want to cancel scan #${id}?`)) {
            try { await fetchJSON(`${API_BASE}/scans/${id}/cancel`, { method: 'POST' }); }
            catch(e) { alert('Could not cancel scan: ' + e.message); }
        }
    }
});

function renderReport(scan) {
  const wrap = create('div');
  const vulns = scan.vulnerabilities || [];
  const sortedVulns = vulns.sort((a, b) => {
    const order = { "CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1 };
    return (order[b.severity] || 0) - (order[a.severity] || 0);
  });

  wrap.innerHTML = `
    <h2 class="text-xl font-semibold mb-1">Scan Report #${scan.id}</h2>
    <p class="text-slate-500 mb-4 break-all">${scan.target?.url || ''}</p>
    <div class="grid md:grid-cols-2 gap-4 mb-6">
      <div class="p-4 bg-slate-50 rounded-xl"><div class="text-slate-500">Status</div><div class="font-semibold">${scan.status}</div></div>
      <div class="p-4 bg-slate-50 rounded-xl"><div class="text-slate-500">Profile</div><div class="font-semibold">${scan.profile}</div></div>
      <div class="p-4 bg-slate-50 rounded-xl"><div class="text-slate-500">Started</div><div class="font-semibold">${new Date(scan.created_at).toLocaleString()}</div></div>
      <div class="p-4 bg-slate-50 rounded-xl"><div class="text-slate-500">Vulnerabilities</div><div class="font-semibold">${vulns.length}</div></div>
    </div>
    <h3 class="font-semibold text-lg mb-4">Findings</h3>
    <div class="space-y-4">
      ${sortedVulns.length > 0 ? sortedVulns.map(v => `
        <div class="border rounded-xl p-4 bg-white shadow-sm">
          <div class="flex items-center justify-between gap-4 flex-wrap">
            <div class="font-semibold text-lg">${v.type}</div>
            <span class="px-2 py-1 rounded-lg text-sm whitespace-nowrap ${badgeFromSeverity(v.severity)}">${v.severity}</span>
          </div>
          <div class="text-sm text-slate-600 mt-2 break-all"><strong>URL:</strong> ${v.url || ''}</div>
          ${v.payload ? `<div class="mt-2"><h4 class="text-sm font-bold text-slate-600">Payload</h4><pre class="bg-slate-100 p-2 rounded mt-1 overflow-x-auto text-xs break-all whitespace-pre-wrap">${v.payload}</pre></div>` : ''}
          ${v.evidence ? `<div class="mt-2"><h4 class="text-sm font-bold text-slate-600">AI Analysis & Remediation</h4><div class="prose text-sm p-3 bg-blue-50/50 border border-blue-200 rounded mt-1">${v.evidence.replace(/\n/g, '<br>')}</div></div>` : ''}
          ${v.poc ? `<div class="mt-2"><h4 class="text-sm font-bold text-slate-600">Proof of Concept (cURL)</h4><pre class="bg-slate-800 text-white p-2 rounded mt-1 overflow-x-auto text-xs break-all whitespace-pre-wrap">${v.poc}</pre></div>` : ''}
        </div>
      `).join('') : '<p class="text-slate-500">No vulnerabilities found.</p>'}
    </div>
  `;
  return wrap;
}

function badgeFromSeverity(sev) {
  switch (sev.toUpperCase()) {
    case 'CRITICAL': return 'bg-red-100 text-red-800';
    case 'HIGH': return 'bg-orange-100 text-orange-800';
    case 'MEDIUM': return 'bg-amber-100 text-amber-800';
    case 'LOW': return 'bg-blue-100 text-blue-800';
    default: return 'bg-slate-100 text-slate-800';
  }
}

// --- THIS FUNCTION IS UPDATED TO CLEAN UP PATHS ---
function renderSiteTree(scan) {
    const container = $('#siteTree');
    container.innerHTML = '';
    $('#siteTreeTitle').textContent = `Assets for Scan #${scan.id}`;

    const assets = scan.discovered_assets;
    if (!assets || !assets.links || assets.links.length === 0) {
        container.innerHTML = '<p class="text-slate-500">No assets discovered yet.</p>';
        return;
    }

    const tree = {};
    const baseUrl = new URL(scan.target.url);
    
    assets.links.forEach(link => {
        try {
            const url = new URL(link);
            if (url.hostname !== baseUrl.hostname) return;

            let pathString = url.pathname;
            if (pathString === '/' && url.hash.startsWith('#/')) {
                pathString = url.hash.substring(1);
            }
            
            // --- THIS IS THE FIX ---
            // Clean up the path parts by removing method prefixes
            const prefixesToRemove = ['get_', 'post_', 'put_', 'delete_', 'patch_'];
            const pathParts = pathString.split('/').filter(p => p).map(part => {
                for (const prefix of prefixesToRemove) {
                    if (part.startsWith(prefix)) {
                        return part.substring(prefix.length); // Remove the prefix
                    }
                }
                return part; // Return original if no prefix is found
            });
            
            let currentLevel = tree;
            pathParts.forEach(part => {
                currentLevel[part] = currentLevel[part] || {};
                currentLevel = currentLevel[part];
            });
        } catch (e) { console.warn('Invalid URL in assets:', link); }
    });

    function createTreeHtml(node) {
        const ul = create('ul');
        for (const key in node) {
            const li = create('li');
            const isFolder = Object.keys(node[key]).length > 0;
            li.className = isFolder ? 'folder' : 'file';
            li.textContent = key;
            if (isFolder) {
                const subUl = createTreeHtml(node[key]);
                subUl.classList.add('hidden');
                li.appendChild(subUl);
                li.onclick = (e) => {
                    e.stopPropagation();
                    subUl.classList.toggle('hidden');
                };
            }
            ul.appendChild(li);
        }
        return ul;
    }
    
    const rootUl = createTreeHtml(tree);
    
    const rootLi = create('li', 'folder');
    rootLi.textContent = baseUrl.hostname;
    rootLi.appendChild(rootUl);
    rootLi.onclick = (e) => {
        e.stopPropagation();
        rootUl.classList.toggle('hidden');
    };
    container.appendChild(rootLi);
}

$('#drawerClose').onclick = () => {
    $('#drawer').classList.add('hidden');
    $('#siteTree').innerHTML = '';
    $('#siteTreeTitle').textContent = 'Discovered Assets';
};

$('#toggleAuthBtn').onclick = () => $('#authSection').classList.toggle('hidden');

$('#authMethod').addEventListener('change', (e) => {
    const method = e.target.value;
    $('#cookieAuthFields').classList.toggle('hidden', method !== 'cookie');
    $('#formAuthFields').classList.toggle('hidden', method !== 'form');
});

$('#scanForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const url = $('#targetUrl').value.trim();
  const profile = $('#profile').value;
  if (!url) return;

  const authMethod = $('#authMethod').value;
  let auth = null;
  if (authMethod === 'cookie') {
      const name = $('#cookieName').value.trim();
      const value = $('#cookieValue').value.trim();
      if (name && value) auth = { method: 'cookie', credentials: { name, value } };
  } else if (authMethod === 'form') {
      const username = $('#username').value.trim();
      const password = $('#password').value.trim();
      if (username && password) auth = { method: 'form', credentials: { username, password } };
  }
  
  const body = JSON.stringify({ url, profile, auth });
  const formMsg = $('#formMsg');
  formMsg.textContent = 'Starting scan...';
  formMsg.className = 'mt-3 text-sm text-slate-600';

  try {
    await fetchJSON(`${API_BASE}/scans/`, { method:'POST', body });
    formMsg.textContent = 'Scan started successfully!';
    formMsg.className = 'mt-3 text-sm text-green-600';
    e.target.reset();
    $('#authSection').classList.add('hidden');
    setTimeout(() => { formMsg.textContent = ''; }, 2000);
  } catch (e) {
    formMsg.textContent = 'Error: ' + e.message;
    formMsg.className = 'mt-3 text-sm text-red-600';
  }
});

$('#refreshBtn').onclick = loadScans;
$('#clearFilters').onclick = () => {
  $('#searchInput').value=''; $('#statusFilter').value=''; $('#severityFilter').value='';
  renderScans(window.__scans||[]);
};
['#searchInput','#statusFilter','#severityFilter'].forEach(sel => {
  $(sel).addEventListener('input', () => renderScans(window.__scans||[]));
});

$('#deleteScansBtn').onclick = async () => {
    if (confirm('Are you sure you want to permanently delete ALL scans and vulnerabilities? This cannot be undone.')) {
        try {
            const res = await fetchJSON(`${API_BASE}/scans/`, { method: 'DELETE' });
            alert(res.message);
            window.__scans = [];
            renderScans([]);
            updateSeverityChart([]);
        } catch (e) {
            alert('Error deleting scans: ' + e.message);
        }
    }
};

function connectWebSocket() {
    const wsUrl = `ws://${window.location.host}/api/v1/ws`;
    const ws = new WebSocket(wsUrl);

    ws.onopen = () => {
        console.log('WebSocket connected');
        $('#wsStatus').textContent = '● Connected';
        $('#wsStatus').className = 'text-sm text-green-500';
    };

    ws.onmessage = (event) => {
        const message = JSON.parse(event.data);
        console.log('WebSocket message received:', message);
        const scans = window.__scans || [];
        const index = scans.findIndex(s => s.id === message.id);
        if (index !== -1) {
            scans[index] = message;
        } else {
            scans.unshift(message);
        }
        renderScans(scans);
        updateSeverityChart(scans);
    };

    ws.onclose = () => {
        console.log('WebSocket disconnected. Reconnecting in 5 seconds...');
        $('#wsStatus').textContent = '● Disconnected';
        $('#wsStatus').className = 'text-sm text-red-500';
        setTimeout(connectWebSocket, 5000);
    };

    ws.onerror = (error) => {
        console.error('WebSocket error:', error);
        ws.close();
    };
}

async function init() {
    await loadScans();
    connectWebSocket();
}
init();