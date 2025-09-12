const API_BASE = '/api/v1';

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
  scans.forEach(s => (s.vulnerabilities || []).forEach(v => { counts[v.severity.toUpperCase()] = (counts[v.severity.toUpperCase()]||0)+1; }));
  const ctx = document.getElementById('severityChart').getContext('2d');
  const data = [counts.CRITICAL, counts.HIGH, counts.MEDIUM, counts.LOW, counts.INFO];
  if (severityChart) severityChart.destroy();
  severityChart = new Chart(ctx, { type:'bar', data:{ labels:Object.keys(counts), datasets:[{ label:'Vulnerabilities', data }] } });
}

// Render scans table
function renderScans(scans) {
  window.__scans = scans; // Cache for filtering and details view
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
    tr.innerHTML = `
      <td class="px-5 py-3">${s.id}</td>
      <td class="px-5 py-3"><div class="truncate max-w-xs" title="${s.target.url}">${s.target.url}</div></td>
      <td class="px-5 py-3"><span class="px-2 py-1 rounded-lg ${badge(s.status)}">${s.status}</span></td>
      <td class="px-5 py-3">${s.profile}</td>
      <td class="px-5 py-3">${new Date(s.created_at).toLocaleString()}</td>
      <td class="px-5 py-3">${(s.vulnerabilities||[]).length}</td>
      <td class="px-5 py-3 flex gap-2">
        <button class="px-2 py-1 rounded-lg bg-slate-200 hover:bg-slate-300" data-action="details" data-id="${s.id}">Details</button>
        <button class="px-2 py-1 rounded-lg bg-indigo-600 text-white hover:bg-indigo-700" data-action="rescan" data-url="${s.target.url}" data-profile="${s.profile}">Re-scan</button>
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
    default: return 'bg-slate-100 text-slate-800';
  }
}

async function loadScans() {
  try {
    // CORRECTED: Added trailing slash to prevent 307 redirect
    const scans = await fetchJSON(`${API_BASE}/scans/?limit=200`);
    renderScans(scans);
    updateSeverityChart(scans);
  } catch (e) {
    console.error("Failed to load scans:", e);
    $('#scanTableBody').innerHTML = `<tr><td colspan="7" class="text-center p-5 text-red-500">Error loading scans. Is the backend running and accessible?</td></tr>`;
  }
}

// Attach row actions ONCE
$('#scanTableBody').addEventListener('click', async (ev) => {
    const btn = ev.target.closest('button'); if (!btn) return;
    const action = btn.dataset.action;
    if (action === 'details') {
      const id = btn.dataset.id;
      const scanData = (window.__scans || []).find(s => s.id == id);
      if (scanData) openDrawer(renderReport(scanData));
    } else if (action === 'rescan') {
      const url = btn.dataset.url;
      const profile = btn.dataset.profile;
      await createScan(url, profile);
    }
});


function renderReport(scan) {
  const wrap = create('div');
  const vulns = scan.vulnerabilities || [];

  // --- Header ---
  const h2 = create('h2', 'text-xl font-semibold mb-1');
  h2.textContent = `Scan #${scan.id}`;
  const p = create('p', 'text-slate-500 mb-4 break-all');
  p.textContent = scan.target?.url || '';
  wrap.append(h2, p);

  // --- Stats Grid ---
  const grid = create('div', 'grid md:grid-cols-2 gap-4 mb-6');
  const createStat = (label, value) => {
    const div = create('div', 'p-4 bg-slate-50 rounded-xl');
    const labelDiv = create('div', 'text-slate-500');
    labelDiv.textContent = label;
    const valueDiv = create('div', 'font-semibold');
    valueDiv.textContent = value;
    div.append(labelDiv, valueDiv);
    return div;
  };
  grid.append(
    createStat('Status', scan.status),
    createStat('Profile', scan.profile),
    createStat('Created', new Date(scan.created_at).toLocaleString()),
    createStat('Vulnerabilities', vulns.length)
  );
  wrap.appendChild(grid);

  // --- Findings Section ---
  const h3 = create('h3', 'font-semibold mb-2');
  h3.textContent = 'Findings';
  const findingsWrap = create('div', 'space-y-4');
  
  if (vulns.length > 0) {
    const severityOrder = { "CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1 };
    vulns.sort((a, b) => (severityOrder[b.severity] || 0) - (severityOrder[a.severity] || 0));

    vulns.forEach(v => {
      const card = create('div', 'border rounded-xl p-4 bg-white shadow-sm');
      
      const cardHeader = create('div', 'flex items-center justify-between');
      const typeDiv = create('div', 'font-semibold text-lg');
      typeDiv.textContent = v.type;
      const severitySpan = create('span', `px-2 py-1 rounded-lg ${badgeFromSeverity(v.severity)}`);
      severitySpan.textContent = v.severity;
      cardHeader.append(typeDiv, severitySpan);
      
      const urlDiv = create('div', 'text-sm text-slate-600 mt-1 break-all');
      urlDiv.textContent = v.url || '';
      
      card.append(cardHeader, urlDiv);
      
      if (v.payload) {
        const payloadHeader = create('h4', 'text-sm font-bold text-slate-600 mt-4 mb-1');
        payloadHeader.textContent = 'Payload Used';
        const payloadPre = create('pre', 'bg-slate-100 p-2 rounded overflow-x-auto text-xs');
        payloadPre.textContent = v.payload;
        card.append(payloadHeader, payloadPre);
      }

      if (v.evidence) {
        const evidenceHeader = create('h4', 'text-sm font-bold text-slate-600 mt-4 mb-1');
        evidenceHeader.textContent = 'AI Analysis & Remediation';
        const evidenceBlock = create('div', 'text-sm p-3 bg-blue-50/50 border border-blue-200 rounded prose');
        
        let currentList = null;
        v.evidence.split('\n').forEach(line => {
            line = line.trim();
            if (line.startsWith('**') && line.endsWith('**')) {
                if (currentList) { evidenceBlock.appendChild(currentList); currentList = null; }
                const strong = create('strong', 'block mt-2 font-semibold text-slate-800');
                strong.textContent = line.replace(/\*/g, '').trim();
                evidenceBlock.appendChild(strong);
            } else if (line.startsWith('* ') || line.startsWith('- ')) {
                if (!currentList) currentList = create('ul', 'list-disc pl-5 mt-1');
                const li = create('li');
                li.textContent = line.substring(2);
                currentList.appendChild(li);
            } else if (line.startsWith('```')) {
            } else if (line) {
                if (currentList) { evidenceBlock.appendChild(currentList); currentList = null; }
                const p = create('p', 'my-1');
                p.textContent = line;
                evidenceBlock.appendChild(p);
            }
        });
        if (currentList) evidenceBlock.appendChild(currentList);

        card.append(evidenceHeader, evidenceBlock);
      }

      if (v.poc) {
        const pocHeader = create('h4', 'text-sm font-bold text-slate-600 mt-4 mb-1');
        pocHeader.textContent = 'Proof of Concept (cURL)';
        const pocPre = create('pre', 'bg-slate-800 text-white p-2 rounded mt-2 overflow-x-auto text-xs');
        pocPre.textContent = v.poc;
        card.append(pocHeader, pocPre);
      }
      
      findingsWrap.appendChild(card);
    });
  } else {
    const noVulnsP = create('p', 'text-slate-500');
    noVulnsP.textContent = 'No vulnerabilities found.';
    findingsWrap.appendChild(noVulnsP);
  }
  
  wrap.append(h3, findingsWrap);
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

function openDrawer(content) {
  $('#drawerContent').innerHTML = '';
  $('#drawerContent').appendChild(content);
  $('#drawer').classList.remove('hidden');
}
$('#drawerClose').onclick = () => $('#drawer').classList.add('hidden');

async function createScan(url, profile) {
  const body = JSON.stringify({ url, profile });
  $('#formMsg').textContent = 'Starting scan...';
  try {
    // CORRECTED: Added trailing slash to prevent 307 redirect
    await fetchJSON(`${API_BASE}/scans/`, { method:'POST', body });
    $('#formMsg').textContent = 'Scan started successfully!';
    setTimeout(() => {
        $('#formMsg').textContent = '';
        loadScans();
    }, 2000);
  } catch (e) {
    $('#formMsg').textContent = 'Error: ' + e.message;
  }
}

$('#scanForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const url = $('#targetUrl').value.trim();
  const profile = $('#profile').value;
  if (!url) return;
  await createScan(url, profile);
});

$('#refreshBtn').onclick = loadScans;
$('#clearFilters').onclick = () => {
  $('#searchInput').value=''; $('#statusFilter').value=''; $('#severityFilter').value='';
  renderScans(window.__scans||[]);
};

['#searchInput','#statusFilter','#severityFilter'].forEach(sel => {
  document.querySelector(sel).addEventListener('input', () => renderScans(window.__scans||[]));
});

async function init() {
    await loadScans();
    setInterval(loadScans, 15000);
}
init();