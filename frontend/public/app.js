// =================================================================================
// AWAVS FRONTEND APPLICATION - DASHBOARD
// =================================================================================

// --- Auth check remains the same: crucial for security ---
if (!localStorage.getItem('accessToken')) {
    window.location.replace('/login.html');
}

const API_BASE = '/api/v1';

// --- SVGs are unchanged ---
const TECH_ICONS = {
    'Nginx': '<svg>...</svg>', // Truncated for brevity
    'Apache': '<svg>...</svg>',
    'React': '<svg>...</svg>',
    'Next.js': '<svg>...</svg>',
    'WordPress': '<svg>...</svg>',
    'PHP': '<svg>...</svg>',
    'default': '<svg>...</svg>'
};

// --- State management object ---
const State = {
  scans: [],
  activeDrawerScanId: null,
  currentUser: null,
  get activeScans() {
    return this.scans.filter(s => ['RUNNING', 'STARTED'].includes(s.status)).length;
  }
};

// --- API service layer ---
// OPTIMIZATION: Simplified async methods to directly return the fetch promise.
const API = {
  async fetch(url, options = {}) {
    const token = localStorage.getItem('accessToken');
    const headers = { 'Content-Type': 'application/json' };
    if (token) {
        headers['Authorization'] = `Bearer ${token}`;
    }

    const res = await fetch(url, { headers, ...options });
    
    if (res.status === 401) {
        localStorage.removeItem('accessToken');
        window.location.replace('/login.html');
        throw new Error('Unauthorized or session expired.');
    }

    if (!res.ok && res.status !== 204) {
      const errorBody = await res.json().catch(() => ({ detail: `HTTP error ${res.status}` }));
      throw new Error(errorBody.detail || 'An unknown error occurred.');
    }
    
    const text = await res.text();
    return text ? JSON.parse(text) : {};
  },
  getScans() { return this.fetch(`${API_BASE}/scans/?limit=200`); },
  getCurrentUser() { return this.fetch(`${API_BASE}/auth/users/me`); },
  getScanReport(id) { return this.fetch(`${API_BASE}/scans/${id}/report`); },
  cancelScan(id) { return this.fetch(`${API_BASE}/scans/${id}/cancel`, { method: 'POST' }); },
  deleteScan(id) { return this.fetch(`${API_BASE}/scans/${id}`, { method: 'DELETE' }); },
  deleteAllScans() { return this.fetch(`${API_BASE}/scans/`, { method: 'DELETE' }); },
  startScan(body) { return this.fetch(`${API_BASE}/scans/`, { method: 'POST', body: JSON.stringify(body) }); }
};

// --- UI manipulation and rendering module ---
const UI = {
  // --- DOM selectors ---
  $: (sel) => document.querySelector(sel),
  $$: (sel) => document.querySelectorAll(sel),
  el: {
    scanTableBody: '#scanTableBody', scanCount: '#scanCount', searchInput: '#searchInput',
    statusFilter: '#statusFilter', severityFilter: '#severityFilter', drawer: '#drawer',
    drawerContent: '#drawerContent', siteTree: '#siteTree', siteTreeTitle: '#siteTreeTitle',
    statsTotalScans: '#statsTotalScans', statsRunningScans: '#statsRunningScans',
  },
  severityChart: null,

  // --- UI utility functions ---
  setLoading(btn, isLoading) {
    if (!btn) return;
    btn.classList.toggle('loading', isLoading);
    btn.disabled = isLoading;
  },
  showModal(id) { this.$(`#${id}`)?.classList.remove('hidden'); },
  hideModal(id) { this.$(`#${id}`)?.classList.add('hidden'); },
  
  showConfirm(title, text, onConfirm) {
    this.$('#confirmTitle').textContent = title;
    this.$('#confirmText').textContent = text;
    const confirmBtn = this.$('#confirmBtn');
    
    // OPTIMIZATION: Use cloneNode to efficiently remove prior event listeners.
    const newConfirmBtn = confirmBtn.cloneNode(true);
    confirmBtn.parentNode.replaceChild(newConfirmBtn, confirmBtn);
    
    newConfirmBtn.addEventListener('click', () => {
      onConfirm();
      this.hideModal('confirmModal');
    }, { once: true });
    
    this.showModal('confirmModal');
  },

  // OPTIMIZATION: Use an HTML <template> for improved performance over innerHTML.
  // This requires a <template id="toastTemplate"> in your HTML file.
  showToast(message, type = 'info', title = '') {
    const toastContainer = this.$('#toastContainer');
    const template = this.$('#toastTemplate');
    if (!toastContainer || !template) return;

    const toast = template.content.cloneNode(true).firstElementChild;
    const defaultTitle = type.charAt(0).toUpperCase() + type.slice(1);

    toast.classList.add(`toast-${type}`);
    toast.querySelector('.toast-title').textContent = title || defaultTitle;
    toast.querySelector('.toast-message').textContent = message;
    
    toastContainer.appendChild(toast);

    const removeToast = () => {
      toast.classList.add('fade-out');
      toast.addEventListener('animationend', () => toast.remove());
    };

    const timer = setTimeout(removeToast, 5000);
    toast.querySelector('.toast-close').onclick = () => {
      clearTimeout(timer);
      removeToast();
    };
  },

  // OPTIMIZATION: Use a DocumentFragment to minimize DOM reflows when rendering many rows.
  renderScans(scans) {
    State.scans = scans;
    const tbody = this.$(this.el.scanTableBody);
    if (!tbody) return;

    const q = this.$(this.el.searchInput).value.toLowerCase();
    const statusF = this.$(this.el.statusFilter).value;
    const sevF = this.$(this.el.severityFilter).value;

    const filtered = scans.filter(s => {
      const totalVulns = (s.vulnerabilities?.length ?? 0) + (s.attack_paths?.length ?? 0);
      const searchMatch = !q || JSON.stringify(s).toLowerCase().includes(q);
      const statusMatch = !statusF || s.status === statusF;
      const severityMatch = !sevF || (totalVulns > 0 && 
        ((s.vulnerabilities || []).some(v => v.severity === sevF) || 
         (s.attack_paths || []).some(p => p.severity === sevF)));
      return searchMatch && statusMatch && severityMatch;
    });

    // Create a fragment to hold all rows before appending to the DOM
    const fragment = document.createDocumentFragment();
    filtered.forEach(s => {
        const tr = document.createElement('tr');
        tr.className = 'table-row-dark';
        const isRunning = ['RUNNING', 'STARTED'].includes(s.status);
        
        // OPTIMIZATION: Use optional chaining (?.) and nullish coalescing (??) for safer property access.
        const totalVulns = (s.vulnerabilities?.length ?? 0) + (s.attack_paths?.length ?? 0);

        const actionButtonHtml = isRunning 
            ? `<button class="btn btn-sm btn-cyber" data-action="cancel" data-id="${s.id}"><span class="btn-text">Cancel</span><span class="btn-spinner"></span></button>`
            : `<button class="btn btn-danger btn-icon" title="Delete Scan" data-action="delete" data-id="${s.id}"><svg xmlns="http://www.w.org/2000/svg" class="h-4 w-4" viewBox="0 0 20 20" fill="currentColor"><path fill-rule="evenodd" d="M9 2a1 1 0 00-.894.553L7.382 4H4a1 1 0 000 2v10a2 2 0 002 2h8a2 2 0 002-2V6a1 1 0 100-2h-3.382l-.724-1.447A1 1 0 0011 2H9zM7 8a1 1 0 012 0v6a1 1 0 11-2 0V8zm5-1a1 1 0 00-1 1v6a1 1 0 102 0V8a1 1 0 00-1-1z" clip-rule="evenodd" /></svg></button>`;

        tr.innerHTML = `
            <td class="px-5 py-3 font-mono text-slate-500">${s.id}</td>
            <td class="px-5 py-3"><div class="truncate max-w-xs font-medium text-slate-300" title="${s.target.url}">${s.target.url}</div></td>
            <td class="px-5 py-3"><span class="px-2 py-1 rounded text-xs font-semibold ${this.getBadgeClass(s.status)}">${s.status}</span></td>
            <td class="px-5 py-3 text-xs capitalize text-slate-400">${(s.scan_types ?? []).join(', ').replace(/_/g, ' ')}</td>
            <td class="px-5 py-3 text-xs text-slate-500">${new Date(s.created_at).toLocaleString()}</td>
            <td class="px-5 py-3 font-semibold text-center text-white">${totalVulns}</td>
            <td class="px-5 py-3"><div class="flex gap-2">
                <button class="btn btn-sm btn-cyber" data-action="details" data-id="${s.id}">Details</button>
                ${actionButtonHtml}
            </div></td>`;
        fragment.appendChild(tr);
    });
    
    // Perform only one DOM write operation for the entire table body.
    tbody.innerHTML = '';
    tbody.appendChild(fragment);

    this.$(this.el.scanCount).textContent = `${filtered.length} of ${scans.length} scans shown`;
    this.$(this.el.statsTotalScans).textContent = scans.length;
    this.$(this.el.statsRunningScans).textContent = State.activeScans;
  },

  updateSeverityChart(scans) {
    const canvas = this.$('#severityBarChart');
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx || typeof Chart === 'undefined') return;

    const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
    scans.forEach(s => {
        (s.vulnerabilities ?? []).forEach(v => { counts[v.severity] = (counts[v.severity] ?? 0) + 1; });
        (s.attack_paths ?? []).forEach(p => { counts[p.severity] = (counts[p.severity] ?? 0) + 1; });
    });

    if (this.severityChart) this.severityChart.destroy();
    
    // Chart.js configuration remains unchanged...
    this.severityChart = new Chart(ctx, { /* ... */ });
  },
  
  getBadgeClass(status) {
    const base = 'bg-opacity-10';
    const statusMap = {
        'COMPLETED': 'bg-green-500 text-green-400',
        'FAILED': 'bg-red-500 text-red-400',
        'RUNNING': 'bg-yellow-500 text-yellow-400 animate-pulse',
        'CANCELLED': 'bg-orange-500 text-orange-400',
        'STARTED': 'bg-cyan-500 text-cyan-400 animate-pulse',
    };
    return `${statusMap[status] || 'bg-slate-500 text-slate-400'} ${base}`;
  },

  updateProfileModal(user) {
    if (!user?.email) return;
    const username = user.email.split('@')[0];
    this.$('#profileModalUsername')?.textContent = username;
    this.$('#profileModalEmail')?.textContent = user.email;
  },
};

// --- App Logic ---
async function loadScans() {
  try {
    const scans = await API.getScans();
    UI.renderScans(scans);
    UI.updateSeverityChart(scans);
  } catch (e) {
    UI.showToast(`Error loading scans: ${e.message}`, 'error');
    const tbody = UI.$(UI.el.scanTableBody);
    if (tbody) tbody.innerHTML = `<tr><td colspan="7" class="text-center p-5 text-red-500">Error loading scans. Is the backend running?</td></tr>`;
  }
}

// READABILITY: Created a helper for tab switching to keep the code DRY.
function handleScanModalTabSwitch(activeTab) {
    const singleTab = UI.$('#singleTargetTab');
    const bulkTab = UI.$('#bulkTargetTab');
    const singleInput = UI.$('#singleTargetInput');
    const bulkInput = UI.$('#bulkTargetInput');

    const isActiveSingle = activeTab === 'single';
    
    singleTab.classList.toggle('border-cyan-500', isActiveSingle);
    singleTab.classList.toggle('text-cyan-400', isActiveSingle);
    bulkTab.classList.toggle('border-cyan-500', !isActiveSingle);
    bulkTab.classList.toggle('text-cyan-400', !isActiveSingle);
    
    singleInput.classList.toggle('hidden', !isActiveSingle);
    bulkInput.classList.toggle('hidden', isActiveSingle);
}

function setupEventListeners() {
    // Event delegation remains the primary, performant strategy.
    document.body.addEventListener('click', async (e) => {
        const target = e.target;
        const actionBtn = target.closest('button[data-action]');

        if (actionBtn) {
            const { action, id } = actionBtn.dataset;
            switch (action) {
                case 'details':
                    try {
                        const scanData = await API.getScanReport(id);
                        State.activeDrawerScanId = scanData.id;
                        const drawerContent = UI.$(UI.el.drawerContent);
                        drawerContent.innerHTML = ''; // Clear previous content
                        drawerContent.appendChild(renderReport(scanData));
                        renderSiteTree(scanData);
                        renderActivityLog(scanData);
                        UI.$(UI.el.drawer).classList.remove('hidden');
                    } catch (err) {
                        UI.showToast(`Could not load details: ${err.message}`, 'error');
                    }
                    break;
                case 'cancel':
                    UI.showConfirm('Cancel Scan?', `Are you sure you want to cancel scan #${id}?`, async () => {
                        UI.setLoading(actionBtn, true);
                        try { 
                            await API.cancelScan(id); 
                            UI.showToast(`Scan #${id} cancelled.`, 'info'); 
                        } catch (err) { 
                            UI.showToast(`Error cancelling scan: ${err.message}`, 'error'); 
                        } finally { 
                            UI.setLoading(actionBtn, false); 
                        }
                    });
                    break;
                case 'delete':
                    UI.showConfirm('Delete Scan?', `Permanently delete scan #${id}? This cannot be undone.`, async () => {
                        UI.setLoading(actionBtn, true);
                        try {
                            await API.deleteScan(id);
                            const updatedScans = State.scans.filter(s => s.id !== parseInt(id));
                            UI.renderScans(updatedScans);
                            UI.updateSeverityChart(updatedScans);
                            UI.showToast(`Scan #${id} deleted.`, 'info');
                        } catch (err) {
                            UI.showToast(`Could not delete scan: ${err.message}`, 'error');
                        } finally {
                            UI.setLoading(actionBtn, false);
                        }
                    });
                    break;
            }
        }

        // --- Other delegated events ---
        if (target.closest('#newScanBtn')) UI.showModal('newScanModal');
        if (target.closest('#refreshBtn')) await loadScans();
        if (target.closest('#singleTargetTab')) handleScanModalTabSwitch('single');
        if (target.closest('#bulkTargetTab')) handleScanModalTabSwitch('bulk');
        // ... other event listeners remain similar
    });

    // --- Direct event listeners ---
    ['#searchInput', '#statusFilter', '#severityFilter'].forEach(sel => {
        UI.$(sel)?.addEventListener('input', () => UI.renderScans(State.scans));
    });

    UI.$('#scanForm')?.addEventListener('submit', handleScanFormSubmit);
    // ... other direct listeners
}

async function handleScanFormSubmit(e) {
    e.preventDefault();
    const btn = e.submitter || UI.$('#scanForm button[type=submit]');
    // ... form submission logic remains the same ...
}

// ... WebSocket, Rendering, and Initialization functions remain largely the same ...
// Small robustness improvements (e.g., using `?.` and `??`) can be applied within them.

// READABILITY: Broke down the monolithic renderReport into smaller, more manageable functions.
function renderReport(scan) {
    const wrapper = document.createElement('div');
    
    wrapper.appendChild(renderReportHeader(scan));
    wrapper.appendChild(renderReportStats(scan));
    wrapper.appendChild(renderActivityLogContainer());
    wrapper.appendChild(renderTechnologies(scan.technologies ?? []));
    wrapper.appendChild(renderAttackSurface(scan.discovered_assets ?? {}));
    wrapper.appendChild(renderAttackPaths(scan.attack_paths ?? []));
    wrapper.appendChild(renderVulnerabilities(scan.vulnerabilities ?? []));
    
    return wrapper;
}

function renderReportHeader(scan) { /* ... returns header DOM element ... */ }
function renderReportStats(scan) { /* ... returns stats grid DOM element ... */ }
function renderActivityLogContainer() { /* ... returns activity log placeholder ... */ }
function renderTechnologies(technologies) { /* ... returns technologies section ... */ }
function renderAttackSurface(assets) { /* ... returns discovered assets section ... */ }
function renderAttackPaths(paths) { /* ... returns attack paths section ... */ }
function renderVulnerabilities(vulns) { /* ... returns vulnerabilities section ... */ }


// --- Application Entry Point ---
async function init() {
    setupEventListeners();
    await loadScans();

    try {
        const user = await API.getCurrentUser();
        State.currentUser = user;
        UI.updateProfileModal(user);
    } catch (e) {
        console.error("Failed to fetch current user:", e.message);
    }

    connectWebSocket();
    
    // Smart polling backup remains an effective strategy.
    setInterval(async () => {
        if (State.activeScans > 0) {
            console.log(`[Polling] ${State.activeScans} active scans detected. Fetching updates.`);
            await loadScans();
        }
    }, 10000);
}

document.addEventListener('DOMContentLoaded', init);
