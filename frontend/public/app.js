// =================================================================================
// AWAVS FRONTEND APPLICATION - DASHBOARD
// =================================================================================

// --- NEW: Immediately check for auth token. Redirect to login if not found. ---
const token = localStorage.getItem('accessToken');
if (!token) {
    // Use replace() so the user can't click "back" to the dashboard
    window.location.replace('/login.html');
}

const API_BASE = '/api/v1';

// SVG icons for identified technologies
const TECH_ICONS = {
    'Nginx': '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 256 256"><path fill="#009639" d="M128 25.6a102.4 102.4 0 1 0 0 204.8 102.4 102.4 0 0 0 0-204.8M66.3 81.1h12.5v78.5l58.8-78.5h13v93.8h-12.5V96.8l-58.8 78.1H66.3Z"/><path fill="#009639" d="M150.6 174.9V81.1h12.6v93.8Z"/></svg>',
    'Apache': '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 20 20"><path fill="#CD252A" d="M10 0L0 10l3 3 7-7 7 7 3-3z"/><path fill="#A21F24" d="M3 13l7 7 7-7-3-3-4 4-4-4z"/></svg>',
    'React': '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 20 20"><g fill="#61DAFB"><circle cx="10" cy="10" r="2"/><path d="M10 0a10 10 0 0 0-3.3 19.4 1 1 0 0 0 .5-1.9A8 8 0 1 1 10 2a1 1 0 0 0 0 2 6 6 0 1 0 5.2 9 1 1 0 0 0 .5 1.9A10 10 0 0 0 10 0z"/><ellipse cx="10" cy="10" rx="9" ry="3.5" transform="rotate(60 10 10)"/><ellipse cx="10" cy="10" rx="9" ry="3.5" transform="rotate(120 10 10)"/></g></svg>',
    'Next.js': '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128"><path d="M64 0C28.7 0 0 28.7 0 64s28.7 64 64 64 64-28.7 64-64S99.3 0 64 0zm31.3 93.3H80.5l-26-42.3h-.5v42.3H39.3V34.7h14.8l26 42.3h.5V34.7h14.8v58.6z" fill="#000"/></svg>',
    'WordPress': '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 20 20"><path fill="#21759B" d="M10 0c5.523 0 10 4.477 10 10s-4.477 10-10 10S0 15.523 0 10 4.477 0 10 0z"/><path fill="#fff" d="M10.334 5.064c-1.127.02-2.11.36-2.91.99l.86 2.45c.44-.3.94-.5 1.48-.55 1.13-.1 2.27.46 2.8 1.44.53.98.2 2.18-.76 2.76-1.14.68-2.6.43-3.38-.6l1.24-3.53-3.33.9-.7 2.01c-.34 1 .2 2.14 1.25 2.65l.38.19c.9.46 2.03.6 3.12.33 1.48-.36 2.7-1.4 3.14-2.88.54-1.85-.2-3.8-1.82-4.66-.62-.33-1.3-.49-1.97-.5zM7.18 10.39L4.25 9.42l1.92-5.46 2.93.97-1.92 5.46zM13.52 14.8l2.9-8.24-2.94-.97-1.04 2.96c-.44.3-.85.67-1.2 1.1l-.8-2.27-2.94-.97 1.63 4.62c.96-.64 2.05-.9 3.15-.72.6.1 1.15.34 1.66.7l.64-1.81z"/></svg>',
    'PHP': '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 80 60"><defs><linearGradient id="a" x1="0" x2="0" y1="0" y2="100%"><stop offset="0" stop-color="#8892BF"/><stop offset="1" stop-color="#474A8A"/></linearGradient></defs><path fill="url(#a)" d="M40 60c22.091 0 40-13.431 40-30S62.091 0 40 0 0 13.431 0 30s17.909 30 40 30z"/><path fill="#fff" d="M22.51 39.03h5.79V20.97h-5.79v18.06zm13.197-18.06h-5.91l-2.04 18.06h5.73l.42-3.6h2.79c3.99 0 6.96-2.43 6.96-6.36 0-3.03-1.89-5.1-4.26-5.1zm-1.11 7.29h-1.98l.33-2.94h1.65c1.47 0 2.34.69 2.34 2.1 0 .99-.69 1.53-2.34 1.53v-.69zm11.73-7.29h-5.91l-2.04 18.06h5.73l.42-3.6h2.79c3.99 0 6.96-2.43 6.96-6.36 0-3.03-1.89-5.1-4.26-5.1zm-1.11 7.29h-1.98l.33-2.94h1.65c1.47 0 2.34.69 2.34 2.1 0 .99-.69 1.53-2.34 1.53v-.69z"/></svg>',
    'default': '<svg xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24" stroke-width="1.5" stroke="currentColor" class="w-6 h-6"><path stroke-linecap="round" stroke-linejoin="round" d="M14.25 9.75L16.5 12l-2.25 2.25m-4.5 0L7.5 12l2.25-2.25M6 20.25h12A2.25 2.25 0 0020.25 18V6A2.25 2.25 0 0018 3.75H6A2.25 2.25 0 003.75 6v12A2.25 2.25 0 006 20.25z" /></svg>'
};

const State = {
  scans: [],
  activeDrawerScanId: null,
  currentUser: null,
  get activeScans() {
    return this.scans.filter(s => ['RUNNING', 'STARTED'].includes(s.status)).length;
  }
};

const API = {
  async fetch(url, options = {}) {
    const token = localStorage.getItem('accessToken');
    const headers = { 
        'Content-Type': 'application/json',
    };
    if (token) {
        headers['Authorization'] = `Bearer ${token}`;
    }

    const defaultOptions = { headers };
    const res = await fetch(url, { ...defaultOptions, ...options });
    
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
  async getScans() { return this.fetch(`${API_BASE}/scans/?limit=200`); },
  async getCurrentUser() { return this.fetch(`${API_BASE}/auth/users/me`); },
  async getScanReport(id) { return this.fetch(`${API_BASE}/scans/${id}/report`); },
  async cancelScan(id) { return this.fetch(`${API_BASE}/scans/${id}/cancel`, { method: 'POST' }); },
  async deleteScan(id) { return this.fetch(`${API_BASE}/scans/${id}`, { method: 'DELETE' }); },
  async deleteAllScans() { return this.fetch(`${API_BASE}/scans/`, { method: 'DELETE' }); },
  async startScan(body) { return this.fetch(`${API_BASE}/scans/`, { method: 'POST', body: JSON.stringify(body) }); }
};

const UI = {
  $: (sel) => document.querySelector(sel),
  $$: (sel) => document.querySelectorAll(sel),
  el: {
    scanTableBody: '#scanTableBody', scanCount: '#scanCount', searchInput: '#searchInput',
    statusFilter: '#statusFilter', severityFilter: '#severityFilter', drawer: '#drawer',
    drawerContent: '#drawerContent', siteTree: '#siteTree', siteTreeTitle: '#siteTreeTitle',
    statsTotalScans: '#statsTotalScans', statsRunningScans: '#statsRunningScans',
  },
  severityChart: null,
  setLoading(btn, isLoading) {
    if(!btn) return;
    btn.classList.toggle('loading', isLoading);
    btn.disabled = isLoading;
  },
  showModal(id) { this.$(`#${id}`)?.classList.remove('hidden'); },
  hideModal(id) { this.$(`#${id}`)?.classList.add('hidden'); },
  showConfirm(title, text, onConfirm) {
    this.$('#confirmTitle').textContent = title;
    this.$('#confirmText').textContent = text;
    const confirmBtn = this.$('#confirmBtn');
    const newConfirmBtn = confirmBtn.cloneNode(true);
    confirmBtn.parentNode.replaceChild(newConfirmBtn, confirmBtn);
    newConfirmBtn.addEventListener('click', () => {
      onConfirm();
      this.hideModal('confirmModal');
    }, { once: true });
    this.showModal('confirmModal');
  },
  showToast(message, type = 'info', title = '') {
    const toastContainer = this.$('#toastContainer');
    if (!toastContainer) return;

    const ICONS = {
      success: `<svg xmlns="http://www.w3.org/2000/svg" class="h-6 w-6" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2"><path stroke-linecap="round" stroke-linejoin="round" d="M5 13l4 4L19 7" /></svg>`,
      error: `<svg xmlns="http://www.w3.org/2000/svg" class="h-6 w-6" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2"><path stroke-linecap="round" stroke-linejoin="round" d="M6 18L18 6M6 6l12 12" /></svg>`,
      info: `<svg xmlns="http://www.w3.org/2000/svg" class="h-6 w-6" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2"><path stroke-linecap="round" stroke-linejoin="round" d="M13 16h-1v-4h-1m1-4h.01M21 12a9 9 0 11-18 0 9 9 0 0118 0z" /></svg>`,
      close: `<svg xmlns="http://www.w3.org/2000/svg" class="h-5 w-5" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2"><path stroke-linecap="round" stroke-linejoin="round" d="M6 18L18 6M6 6l12 12" /></svg>`
    };

    const defaultTitle = type.charAt(0).toUpperCase() + type.slice(1);
    const toastTitle = title || defaultTitle;
    const iconSvg = ICONS[type] || ICONS.info;
    const toast = document.createElement('div');
    toast.className = `toast toast-${type}`;

    toast.innerHTML = `
      <div class="toast-icon">${iconSvg}</div>
      <div class="toast-content">
        <p class="toast-title">${toastTitle}</p>
        <p class="toast-message">${message}</p>
      </div>
      <button class="toast-close">${ICONS.close}</button>
    `;
    toastContainer.appendChild(toast);

    const removeToast = () => {
      toast.style.animation = 'fadeOut 0.4s ease-in forwards';
      toast.addEventListener('animationend', () => toast.remove());
    };

    const timer = setTimeout(removeToast, 5000);

    toast.querySelector('.toast-close').onclick = () => {
      clearTimeout(timer);
      removeToast();
    };
  },
  renderScans(scans) {
    State.scans = scans;
    const tbody = this.$(this.el.scanTableBody);
    if (!tbody) return;
    tbody.innerHTML = '';
    
    const q = this.$(this.el.searchInput).value.toLowerCase();
    const statusF = this.$(this.el.statusFilter).value;
    const sevF = this.$(this.el.severityFilter).value;

    const filtered = scans.filter(s => {
      const match = !q || JSON.stringify(s).toLowerCase().includes(q);
      const statusOk = !statusF || s.status === statusF;
      const totalVulns = (s.vulnerabilities || []).length + (s.attack_paths || []).length;
      const sevOk = !sevF || (totalVulns > 0 && ((s.vulnerabilities || []).some(v => v.severity === sevF) || (s.attack_paths || []).some(p => p.severity === sevF)));
      return match && statusOk && sevOk;
    });
    
    this.$(this.el.scanCount).textContent = `${filtered.length} of ${scans.length} scans shown`;
    this.$(this.el.statsTotalScans).textContent = scans.length;
    this.$(this.el.statsRunningScans).textContent = State.activeScans;
    
    filtered.forEach(s => {
      const tr = document.createElement('tr');
      tr.className = 'table-row-dark';
      const isRunning = ['RUNNING', 'STARTED'].includes(s.status);
      const actionButtonHtml = isRunning 
        ? `<button class="btn btn-sm btn-cyber" data-action="cancel" data-id="${s.id}"><span class="btn-text">Cancel</span><span class="btn-spinner"></span></button>`
        : `<button class="btn btn-danger btn-icon" title="Delete Scan" data-action="delete" data-id="${s.id}">
             <span class="btn-text">
               <svg xmlns="http://www.w3.org/2000/svg" class="h-4 w-4" viewBox="0 0 20 20" fill="currentColor">
                 <path fill-rule="evenodd" d="M9 2a1 1 0 00-.894.553L7.382 4H4a1 1 0 000 2v10a2 2 0 002 2h8a2 2 0 002-2V6a1 1 0 100-2h-3.382l-.724-1.447A1 1 0 0011 2H9zM7 8a1 1 0 012 0v6a1 1 0 11-2 0V8zm5-1a1 1 0 00-1 1v6a1 1 0 102 0V8a1 1 0 00-1-1z" clip-rule="evenodd" />
               </svg>
             </span>
             <span class="btn-spinner"></span>
           </button>`;
      const totalVulns = (s.vulnerabilities || []).length + (s.attack_paths || []).length;
      tr.innerHTML = `
        <td class="px-5 py-3 font-mono text-slate-500">${s.id}</td>
        <td class="px-5 py-3"><div class="truncate max-w-xs font-medium text-slate-300" title="${s.target.url}">${s.target.url}</div></td>
        <td class="px-5 py-3">
          <span class="px-2 py-1 rounded text-xs font-semibold ${this.getBadgeClass(s.status)}">${s.status}</span>
        </td>
        <td class="px-5 py-3 text-xs capitalize text-slate-400">${(s.scan_types || []).join(', ').replace(/_/g, ' ').toLowerCase()}</td>
        <td class="px-5 py-3 text-xs text-slate-500">${new Date(s.created_at).toLocaleString()}</td>
        <td class="px-5 py-3 font-semibold text-center text-white">${totalVulns}</td>
        <td class="px-5 py-3"><div class="flex gap-2">
          <button class="btn btn-sm btn-cyber" data-action="details" data-id="${s.id}">Details</button>
          ${actionButtonHtml}
        </div></td>`;
      tbody.appendChild(tr);
    });
  },
  updateSeverityChart(scans) {
    const canvas = document.getElementById('severityBarChart');
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    Chart.defaults.color = '#94a3b8';

    const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0, };
    scans.forEach(s => {
      (s.vulnerabilities || []).forEach(v => { counts[v.severity] = (counts[v.severity] || 0) + 1; });
      (s.attack_paths || []).forEach(p => { counts[p.severity] = (counts[p.severity] || 0) + 1; });
    });

    const labels = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];
    const data = labels.map(label => counts[label]);
    const colors = ['#ef4444', '#f97316', '#f59e0b', '#3b82f6', '#64748b'];
    
    if (this.severityChart) this.severityChart.destroy();

    this.severityChart = new Chart(ctx, {
        type: 'bar',
        data: {
            labels,
            datasets: [{
                label: 'Findings',
                data,
                backgroundColor: colors,
                borderWidth: 1
            }]
        },
        options: {
            indexAxis: 'y',
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: { display: false },
                tooltip: {
                    callbacks: {
                        label: function(context) {
                            return ` ${context.raw} Findings`;
                        }
                    }
                }
            },
            scales: {
                x: {
                    beginAtZero: true,
                    grid: { color: 'rgba(255, 255, 255, 0.1)' },
                    ticks: { precision: 0, color: '#94a3b8' }
                },
                y: {
                    grid: { display: false },
                    ticks: { color: '#cbd5e1' }
                }
            }
        }
    });
  },
  getBadgeClass(status) {
    const base = 'bg-opacity-10';
    switch (status) {
      case 'COMPLETED': return `bg-green-500 text-green-400 ${base}`;
      case 'FAILED': return `bg-red-500 text-red-400 ${base}`;
      case 'RUNNING': return `bg-yellow-500 text-yellow-400 ${base} animate-pulse`;
      case 'CANCELLED': return `bg-orange-500 text-orange-400 ${base}`;
      case 'STARTED': return `bg-cyan-500 text-cyan-400 ${base} animate-pulse`;
      default: return `bg-slate-500 text-slate-400 ${base}`;
    }
  },
  updateProfileModal(user) {
    if (!user || !user.email) return;
    const usernameEl = this.$('#profileModalUsername');
    const emailEl = this.$('#profileModalEmail');

    if (usernameEl) {
      const username = user.email.split('@')[0];
      usernameEl.textContent = username;
    }
    if (emailEl) {
      emailEl.textContent = user.email;
    }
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

function setupDelegatedEventListeners() {
    document.body.addEventListener('click', async (e) => {
        const target = e.target;

        const actionBtn = target.closest('button[data-action]');
        if (actionBtn) {
            const { action, id } = actionBtn.dataset;
            if (action === 'details') {
                API.getScanReport(id)
                  .then(scanData => {
                      State.activeDrawerScanId = scanData.id;
                      UI.$(UI.el.drawerContent).innerHTML = '';
                      UI.$(UI.el.drawerContent).appendChild(renderReport(scanData));
                      renderSiteTree(scanData);
                      renderActivityLog(scanData);
                      UI.$(UI.el.drawer).classList.remove('hidden');
                  })
                  .catch(err => UI.showToast(`Could not load details: ${err.message}`, 'error'));
            } else if (action === 'cancel') {
                UI.showConfirm('Cancel Scan?', `Are you sure you want to cancel scan #${id}?`, async () => {
                    UI.setLoading(actionBtn, true);
                    try { await API.cancelScan(id); UI.showToast(`Scan #${id} cancelled.`, 'info'); } 
                    catch (err) { UI.showToast(`Error cancelling scan: ${err.message}`, 'error'); } 
                    finally { UI.setLoading(actionBtn, false); }
                });
            } else if (action === 'delete') {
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
            }
        }

        if (target.closest('#drawerClose') || target.closest('.modal-close') || target.matches('.modal-backdrop')) {
            const modal = target.closest('.modal-container');
            if (modal) modal.classList.add('hidden');
            const drawer = target.closest('#drawer');
            if (drawer) {
                drawer.classList.add('hidden');
                State.activeDrawerScanId = null;
            }
        }
        
        if (target.closest('#newScanBtn')) UI.showModal('newScanModal');
        if (target.closest('#refreshBtn')) await loadScans();
        if (target.closest('#clearFilters')) {
            UI.$('#searchInput').value = ''; UI.$('#statusFilter').value = ''; UI.$('#severityFilter').value = '';
            UI.renderScans(State.scans);
        }
        if (target.closest('#profileBtn')) UI.$('#profileDropdown')?.classList.toggle('hidden');
        if (target.closest('#profileLink')) { e.preventDefault(); UI.showModal('profileModal'); UI.$('#profileDropdown')?.classList.add('hidden'); }
        if (target.closest('#logoutBtn')) { localStorage.removeItem('accessToken'); window.location.replace('/login.html'); }
        if (!target.closest('#profileBtn')) UI.$('#profileDropdown')?.classList.add('hidden');

        if (target.closest('#toggleAuthBtn')) UI.$('#authSection')?.classList.toggle('hidden');
        if (target.closest('#singleTargetTab')) {
            UI.$('#singleTargetTab').classList.add('border-cyan-500', 'text-cyan-400');
            UI.$('#bulkTargetTab').classList.remove('border-cyan-500', 'text-cyan-400');
            UI.$('#singleTargetInput').classList.remove('hidden');
            UI.$('#bulkTargetInput').classList.add('hidden');
        }
        if (target.closest('#bulkTargetTab')) {
            UI.$('#bulkTargetTab').classList.add('border-cyan-500', 'text-cyan-400');
            UI.$('#singleTargetTab').classList.remove('border-cyan-500', 'text-cyan-400');
            UI.$('#bulkTargetInput').classList.remove('hidden');
            UI.$('#singleTargetInput').classList.add('hidden');
        }
        if (target.closest('#uploadFileBtn')) UI.$('#targetUrlsFile').click();

        const fieldsetBtn = target.closest('button[data-fieldset]');
        if (fieldsetBtn) {
            const fieldset = fieldsetBtn.dataset.fieldset;
            const checkboxes = UI.$$(`div[data-fieldset-target="${fieldset}"] input[type="checkbox"]`);
            const allChecked = [...checkboxes].every(cb => cb.checked);
            checkboxes.forEach(cb => cb.checked = !allChecked);
        }

        if(target.closest('#deleteScansBtn')) {
            UI.showConfirm('Delete All Scans?', 'This will permanently delete ALL of your scans and vulnerabilities. Are you sure?', async () => {
                try {
                    const res = await API.deleteAllScans();
                    UI.showToast(res.message, 'success');
                    UI.renderScans([]);
                    UI.updateSeverityChart([]);
                } catch (err) {
                    UI.showToast('Error deleting scans: ' + err.message, 'error');
                }
            });
        }
    });

    ['#searchInput', '#statusFilter', '#severityFilter'].forEach(sel => {
        const el = UI.$(sel);
        if(el) el.addEventListener('input', () => UI.renderScans(State.scans));
    });

    const authMethodSelect = UI.$('#authMethod');
    if(authMethodSelect) authMethodSelect.onchange = (e) => {
        UI.$('#cookieAuthFields').classList.toggle('hidden', e.target.value !== 'cookie');
        UI.$('#formAuthFields').classList.toggle('hidden', e.target.value !== 'form');
        UI.$('#bearerAuthFields').classList.toggle('hidden', e.target.value !== 'bearer');
    };

    const fileInput = UI.$('#targetUrlsFile');
    if(fileInput) fileInput.onchange = (event) => {
        const file = event.target.files[0];
        if (!file) return;
        const reader = new FileReader();
        reader.onload = (e) => { UI.$('#targetUrlsBulk').value = e.target.result; };
        reader.readAsText(file);
        event.target.value = null; 
    };

    const scanForm = UI.$('#scanForm');
    if(scanForm) scanForm.onsubmit = async (e) => {
        e.preventDefault();
        const btn = e.submitter || UI.$('#scanForm button[type=submit]');

        const isBulkMode = !UI.$('#bulkTargetInput').classList.contains('hidden');
        let targetUrls = [];

        if (isBulkMode) {
            targetUrls = UI.$('#targetUrlsBulk').value.split('\n').map(url => url.trim()).filter(Boolean);
        } else {
            const singleUrl = UI.$('#targetUrl').value.trim();
            if (singleUrl) targetUrls.push(singleUrl);
        }

        const scan_types = [...UI.$$('#scanForm input[type=checkbox]:checked')].map(el => el.value);
        
        if (targetUrls.length === 0 || scan_types.length === 0) {
            return UI.showToast('URL and at least one scan type are required.', 'error');
        }

        if (isBulkMode && targetUrls.length > 50) {
            return UI.showToast('You cannot submit more than 50 URLs in a bulk scan.', 'error');
        }
        
        let auth = null;
        const authMethod = UI.$('#authMethod').value;
        if (authMethod !== 'none') {
            if (authMethod === 'cookie') {
                const name = UI.$('#cookieName').value.trim();
                const value = UI.$('#cookieValue').value.trim();
                if (name && value) auth = { method: 'cookie', credentials: { name, value } };
            } else if (authMethod === 'form') {
                const username = UI.$('#username').value.trim();
                const password = UI.$('#password').value.trim();
                if (username && password) auth = { method: 'form', credentials: { username, password } };
            } else if (authMethod === 'bearer') {
                const token = UI.$('#bearerToken').value.trim();
                if (token) auth = { method: 'bearer', credentials: { token } };
            }
        }

        UI.setLoading(btn, true);
        try {
            if (isBulkMode) {
                const res = await API.fetch(`${API_BASE}/scans/bulk`, {
                    method: 'POST',
                    body: JSON.stringify({ urls: targetUrls, scan_types, auth })
                });
                UI.showToast(`Successfully queued ${res.successful} of ${targetUrls.length} scans.`, 'success');
            } else {
                await API.startScan({ url: targetUrls[0], scan_types, auth });
                UI.showToast('Scan initiated successfully!', 'success');
            }
            UI.hideModal('newScanModal');
            e.target.reset();
        } catch (err) {
            UI.showToast(`Error starting scan(s): ${err.message}`, 'error');
        } finally {
            UI.setLoading(btn, false);
        }
    };
}


function connectWebSocket() {
    const token = localStorage.getItem('accessToken');
    if (!token) return; 
    const wsUrl = `ws://${window.location.host}/api/v1/ws?token=${token}`;
    const ws = new WebSocket(wsUrl);
    const wsStatusEl = UI.$('#wsStatus');

    ws.onopen = () => { wsStatusEl.innerHTML = '●<span class="ml-2">Real-time connection active</span>'; wsStatusEl.className = 'flex items-center text-green-500 text-xs'; };
    ws.onclose = () => { wsStatusEl.innerHTML = '●<span class="ml-2">Connection lost. Reconnecting...</span>'; wsStatusEl.className = 'flex items-center text-red-500 text-xs'; setTimeout(connectWebSocket, 5000); };
    ws.onerror = (err) => { console.error('WebSocket Error:', err); ws.close(); };
    ws.onmessage = (event) => {
        const message = JSON.parse(event.data);
        const index = State.scans.findIndex(s => s.id === message.id);

        if (index !== -1) {
            State.scans[index] = message;
        } else {
            State.scans.unshift(message);
        }
        
        UI.renderScans(State.scans);
        UI.updateSeverityChart(State.scans);

        const isDrawerVisible = !UI.$('#drawer').classList.contains('hidden');
        if (isDrawerVisible && State.activeDrawerScanId && message.id === State.activeDrawerScanId) {
            console.log(`[WebSocket] Live updating open drawer for scan #${message.id}`);
            const drawerContent = UI.$(UI.el.drawerContent);
            if (drawerContent) {
                drawerContent.innerHTML = ''; 
                drawerContent.appendChild(renderReport(message)); 
                renderActivityLog(message);
            }
        }
    };
}

// --- Helper & Rendering Functions ---

function renderActivityLog(scan) {
    const container = UI.$('#activityLogContainer');
    if (!container) return;

    const logEntries = scan.activity_log || [];
    if (logEntries.length === 0) {
        container.innerHTML = '<p class="text-slate-400">No activity logged yet...</p>';
        return;
    }

    container.innerHTML = logEntries.map(entry => {
        const time = new Date(entry.timestamp).toLocaleTimeString();
        return `<p><span class="log-time">[${time}]</span>${entry.message}</p>`;
    }).join('');

    container.scrollTop = container.scrollHeight;
}

function renderReport(scan) {
  const wrap = document.createElement('div');
  const vulns = scan.vulnerabilities || [];
  const attackPaths = scan.attack_paths || [];
  const technologies = scan.technologies || [];
  const assets = scan.discovered_assets || {};

  const sortedVulns = vulns.sort((a, b) => {
    const order = { "CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1 };
    return (order[b.severity] || 0) - (order[a.severity] || 0);
  });
  const totalVulns = vulns.length + attackPaths.length;

  const techHtml = technologies.length > 0 ? `
    <h3 class="font-semibold text-lg mb-3 text-white">Identified Technologies</h3>
    <div class="tech-grid mb-8">
      ${technologies.map(tech => `
        <div class="tech-card !bg-slate-700/50 !border-slate-600 hover:!bg-slate-700">
          ${TECH_ICONS[tech] || TECH_ICONS['default']}
          <span class="!text-slate-300">${tech}</span>
        </div>
      `).join('')}
    </div>` : '';
  
  const renderAssetList = (title, items, renderFn) => {
    if (!items || items.length === 0) return '';
    return `
      <details class="bg-slate-900/50 rounded-lg border border-slate-700">
        <summary class="p-3 font-semibold cursor-pointer hover:bg-slate-800/50 rounded-t-lg">${title} (${items.length})</summary>
        <ul class="p-3 border-t border-slate-700 text-sm max-h-60 overflow-y-auto">
          ${items.map(renderFn).join('')}
        </ul>
      </details>
    `;
  };

  const assetHtml = `
    <h3 class="font-semibold text-lg mb-3 text-white">Discovered Attack Surface</h3>
    <div class="space-y-2 mb-8">
      ${renderAssetList('Subdomains', assets.subdomains, (item) => `<li class="p-1 truncate text-slate-400 font-mono text-xs">${item}</li>`)}
      ${renderAssetList('Links', assets.links, (item) => `<li class="p-1 truncate text-slate-400">${item}</li>`)}
      ${renderAssetList('JavaScript Files', assets.discovered_scripts, (item) => `<li class="p-1 truncate text-slate-400">${item}</li>`)}
      ${renderAssetList('Forms', assets.forms, (item) => `<li class="p-1 text-slate-400 font-mono text-xs">${item.method.toUpperCase()} ${item.action || item.url}</li>`)}
      ${renderAssetList('JSON Endpoints', assets.json_endpoints, (item) => `<li class="p-1 text-slate-400 font-mono text-xs">${item.method.toUpperCase()} ${item.url}</li>`)}
    </div>
  `;


  wrap.innerHTML = `
    <div class="mb-6">
        <h2 class="text-2xl font-bold text-white">Scan Report #${scan.id}</h2>
        <p class="text-slate-400 break-all">${scan.target?.url || ''}</p>
    </div>
    <div class="grid md:grid-cols-4 gap-4 mb-8">
      <div class="stat-card-dark"><div class="text-sm text-slate-400">Status</div><div class="font-semibold text-lg text-white">${scan.status}</div></div>
      <div class="stat-card-dark col-span-2"><div class="text-sm text-slate-400">Scan Types</div><div class="font-semibold text-sm capitalize text-white">${(scan.scan_types || []).join(', ').replace(/_/g, ' ').toLowerCase()}</div></div>
      <div class="stat-card-dark"><div class="text-sm text-slate-400">Vulnerabilities</div><div class="font-bold text-lg text-white">${totalVulns}</div></div>
    </div>
    
    <div class="mb-8">
        <h3 class="font-semibold text-lg mb-2 text-white">Live Activity Log</h3>
        <div id="activityLogContainer" class="log-container">
            <p class="text-slate-400">Loading log...</p>
        </div>
    </div>

    ${techHtml}
    ${assetHtml}

    ${attackPaths.length > 0 ? `
      <h3 class="font-semibold text-xl mb-4 text-white">Correlated Attack Paths</h3>
      <div class="space-y-4 mb-8">
        ${attackPaths.map(path => `
          <div class="border-2 border-red-500/30 rounded-xl p-4 bg-red-500/10 shadow-sm">
            <div class="flex items-start justify-between gap-4">
              <div class="font-semibold text-lg text-red-300">${path.title}</div>
              <span class="px-2 py-1 rounded-lg text-sm whitespace-nowrap font-semibold ${badgeFromSeverity(path.severity)}">${path.severity}</span>
            </div>
            <div class="prose prose-sm text-slate-300 mt-2 max-w-none">${path.description.replace(/\n/g, '<br>')}</div>
          </div>
        `).join('')}
      </div>
    ` : ''}
    
    <h3 class="font-semibold text-xl mb-4 text-white">Individual Vulnerability Findings</h3>
    <div class="space-y-4">
      ${sortedVulns.length > 0 ? sortedVulns.map(v => `
        <div class="border border-slate-700 rounded-xl p-4 bg-slate-800/50">
          <div class="flex items-start justify-between gap-4">
            <div class="font-semibold text-lg text-white">${v.type}</div>
            <span class="px-2 py-1 rounded-lg text-sm whitespace-nowrap font-semibold ${badgeFromSeverity(v.severity)}">${v.severity}</span>
          </div>
          <div class="text-sm text-slate-400 mt-2 break-all"><strong>URL:</strong> <a href="${v.url || '#'}" target="_blank" class="text-cyan-400 hover:underline">${v.url || ''}</a></div>
          ${v.payload ? `<div class="mt-3"><h4 class="text-sm font-bold text-slate-300">Payload</h4><pre class="bg-slate-900 p-2 rounded mt-1 overflow-x-auto text-xs break-all whitespace-pre-wrap">${v.payload}</pre></div>` : ''}
          ${v.evidence ? `<div class="mt-3"><h4 class="text-sm font-bold text-slate-300">AI Analysis & Remediation</h4><div class="prose prose-sm max-w-none text-slate-300 mt-1 p-3 bg-blue-500/10 border border-blue-500/20 rounded">${v.evidence.replace(/\n/g, '<br>')}</div></div>` : ''}
          ${v.poc ? `<div class="mt-3"><h4 class="text-sm font-bold text-slate-300">Proof of Concept</h4><pre class="bg-slate-900 text-white p-3 rounded-lg mt-1 overflow-x-auto text-xs break-all whitespace-pre-wrap">${v.poc}</pre></div>` : ''}
        </div>
      `).join('') : '<p class="text-slate-500">No individual vulnerabilities found.</p>'}
    </div>
  `;
  return wrap;
}

function badgeFromSeverity(sev) {
  const base = 'bg-opacity-10';
  switch (sev.toUpperCase()) {
    case 'CRITICAL': return `bg-red-500 text-red-400 ${base}`;
    case 'HIGH': return `bg-orange-500 text-orange-400 ${base}`;
    case 'MEDIUM': return `bg-amber-500 text-amber-400 ${base}`;
    case 'LOW': return `bg-blue-500 text-blue-400 ${base}`;
    default: return `bg-slate-500 text-slate-400 ${base}`;
  }
}

function renderSiteTree(scan) {
    const container = UI.$('#siteTree');
    if (!container) return;
    container.innerHTML = '';
    UI.$('#siteTreeTitle').textContent = `Assets for Scan #${scan.id}`;
    const assets = scan.discovered_assets;
    if (!assets || !assets.links || assets.links.length === 0) {
        container.innerHTML = '<p class="text-slate-500 p-2">No assets discovered yet.</p>';
        return;
    }
    const tree = {};
    const baseUrl = new URL(scan.target.url);
    const prefixRegex = /^(get|post|put|delete|patch)_/i;
    assets.links.forEach(link => {
        try {
            const url = new URL(link);
            if (url.hostname !== baseUrl.hostname) return;
            let pathString = url.pathname;
            if (pathString === '/' && url.hash.startsWith('#/')) pathString = url.hash.substring(1);
            const pathParts = pathString.split('/').filter(p => p).map(part => part.replace(prefixRegex, ''));
            let currentLevel = tree;
            pathParts.forEach(part => { currentLevel[part] = currentLevel[part] || {}; currentLevel = currentLevel[part]; });
        } catch (e) { console.warn('Invalid URL in assets:', link); }
    });
    function createTreeHtml(node) {
        const ul = document.createElement('ul');
        for (const key in node) {
            const li = document.createElement('li');
            const isFolder = Object.keys(node[key]).length > 0;
            li.className = isFolder ? 'folder' : 'file';
            li.textContent = key;
            if (isFolder) {
                const subUl = createTreeHtml(node[key]);
                subUl.classList.add('hidden');
                li.appendChild(subUl);
                li.onclick = (e) => { e.stopPropagation(); subUl.classList.toggle('hidden'); li.classList.toggle('open'); };
            }
            ul.appendChild(li);
        }
        return ul;
    }
    const rootUl = createTreeHtml(tree);
    const rootLi = document.createElement('li');
    rootLi.className = 'folder open';
    rootLi.textContent = baseUrl.hostname;
    rootLi.appendChild(rootUl);
    rootLi.onclick = (e) => { e.stopPropagation(); rootUl.classList.toggle('hidden'); rootLi.classList.toggle('open'); };
    container.appendChild(rootLi);
}

// --- Application Entry Point ---
async function init() {
    setupDelegatedEventListeners();
    await loadScans();

    try {
        const user = await API.getCurrentUser();
        State.currentUser = user;
        UI.updateProfileModal(user);
    } catch (e) {
        console.error("Failed to fetch current user:", e.message);
    }

    connectWebSocket();
    
    // --- THE FINAL FIX: SMART POLLING ---
    // This setInterval acts as a safety net to guarantee UI synchronization.
    setInterval(async () => {
        // Only poll for updates if there are active scans.
        if (State.activeScans > 0) {
            console.log(`[Polling] ${State.activeScans} active scans detected. Fetching updates.`);
            await loadScans();
        }
    }, 10000); // Poll every 10 seconds.
}

document.addEventListener('DOMContentLoaded', init);