// --- START OF FILE frontend/public/app.js ---
document.addEventListener('DOMContentLoaded', () => {
    // State
    let scans = [];
    let severityChart;
  
    // --- Elements ---
    const scanForm = document.getElementById('scanForm');
    const formMsg = document.getElementById('formMsg');
    const scanTableBody = document.getElementById('scanTableBody');
    const scanCount = document.getElementById('scanCount');
    const refreshBtn = document.getElementById('refreshBtn');
    const drawer = document.getElementById('drawer');
    const drawerBackdrop = document.getElementById('drawer-backdrop');
    const drawerContent = document.getElementById('drawerContent');
    const drawerTitle = document.getElementById('drawerTitle');
    const drawerClose = document.getElementById('drawerClose');
    const noResults = document.getElementById('noResults');
    const searchInput = document.getElementById('searchInput');
    const statusFilter = document.getElementById('statusFilter');
    const severityFilter = document.getElementById('severityFilter');
    const clearFilters = document.getElementById('clearFilters');
    const downloadPdfBtn = document.getElementById('downloadPdfBtn');
  
    // --- API Configuration ---
    const API_BASE_URL = '/api/v1';
  
    // --- Utility Functions ---
    const formatDate = (dateString) => {
      if (!dateString) return 'N/A';
      return new Date(dateString).toLocaleString();
    };
  
    const getStatusBadge = (status) => {
      const colors = {
        STARTED: 'bg-blue-100 text-blue-800',
        COMPLETED: 'bg-green-100 text-green-800',
        FAILED: 'bg-red-100 text-red-800',
      };
      return `<span class="px-2 py-1 text-xs font-medium rounded-full ${colors[status] || 'bg-gray-100 text-gray-800'}">${status}</span>`;
    };
  
    const getSeverityBadge = (severity) => {
        const colors = {
          Critical: 'bg-red-600 text-white',
          High: 'bg-orange-500 text-white',
          Medium: 'bg-yellow-400 text-black',
          Low: 'bg-blue-400 text-white',
          Info: 'bg-gray-400 text-white',
        };
        return `<span class="px-2 py-1 text-xs font-semibold rounded-full ${colors[severity] || 'bg-gray-400 text-white'}">${severity}</span>`;
    };
  
  
    // --- Data Fetching ---
    const fetchScans = async () => {
      try {
        const response = await fetch(`${API_BASE_URL}/scans/?limit=100`);
        if (!response.ok) throw new Error('Failed to fetch scans');
        scans = await response.json();
        applyFilters(); 
        updateSeverityChart(scans);
      } catch (error) {
        console.error('Error fetching scans:', error);
        scanTableBody.innerHTML = `<tr><td colspan="7" class="text-center text-red-500 p-4">Error loading scans.</td></tr>`;
      }
    };
  
    // --- Rendering ---
    const renderScans = (scansToRender) => {
        scanTableBody.innerHTML = '';
        if (scansToRender.length === 0) {
            noResults.classList.remove('hidden');
        } else {
            noResults.classList.add('hidden');
        }
  
        scansToRender.forEach(scan => {
            const row = document.createElement('tr');
            row.className = 'hover:bg-slate-50';
            row.innerHTML = `
                <td class="px-5 py-3">${scan.id}</td>
                <td class="px-5 py-3 max-w-xs truncate" title="${scan.target.url}">${scan.target.url}</td>
                <td class="px-5 py-3">${getStatusBadge(scan.status)}</td>
                <td class="px-5 py-3">${scan.profile}</td>
                <td class="px-5 py-3">${formatDate(scan.created_at)}</td>
                <td class="px-5 py-3 font-medium">${scan.vulnerabilities.length}</td>
                <td class="px-5 py-3 flex items-center gap-2">
                    <button class="view-details-btn px-3 py-1 text-sm bg-slate-200 hover:bg-slate-300 rounded-lg" data-scan-id="${scan.id}">Details</button>
                    <button class="delete-target-btn px-3 py-1 text-sm bg-red-100 text-red-700 hover:bg-red-200 rounded-lg" data-target-id="${scan.target.id}" data-target-url="${scan.target.url}">Delete Target</button>
                </td>
            `;
            scanTableBody.appendChild(row);
        });
        scanCount.textContent = `${scansToRender.length} scan(s)`;
    };
  
    const updateSeverityChart = (scans) => {
        const counts = { Critical: 0, High: 0, Medium: 0, Low: 0, Info: 0 };
        scans.forEach(scan => {
            scan.vulnerabilities.forEach(vuln => {
                if (counts.hasOwnProperty(vuln.severity)) {
                    counts[vuln.severity]++;
                }
            });
        });
  
        const chartData = {
            labels: Object.keys(counts),
            datasets: [{
                label: 'Vulnerability Count',
                data: Object.values(counts),
                backgroundColor: ['#DC2626', '#F97316', '#FACC15', '#3B82F6', '#9CA3AF'],
            }]
        };
  
        if (severityChart) severityChart.destroy();
  
        const ctx = document.getElementById('severityChart').getContext('2d');
        severityChart = new Chart(ctx, {
            type: 'doughnut',
            data: chartData,
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: { position: 'right' }
                }
            }
        });
    };
  
    // --- Filtering Logic ---
    const applyFilters = () => {
        const searchTerm = searchInput.value.toLowerCase();
        const status = statusFilter.value;
        const severity = severityFilter.value;

        const filteredScans = scans.filter(scan => {
            const matchesSearch = searchTerm === '' ||
                scan.target.url.toLowerCase().includes(searchTerm) ||
                scan.status.toLowerCase().includes(searchTerm) ||
                scan.vulnerabilities.some(v => v.type.toLowerCase().includes(searchTerm));

            const matchesStatus = status === '' || scan.status === status;

            const matchesSeverity = severity === '' || scan.vulnerabilities.some(v => v.severity === severity);

            return matchesSearch && matchesStatus && matchesSeverity;
        });

        renderScans(filteredScans);
    };


    // --- Event Handlers ---
    scanForm.addEventListener('submit', async (e) => {
        e.preventDefault();
        const url = document.getElementById('targetUrl').value;
        const profile = document.getElementById('profile').value;
        formMsg.textContent = 'Starting scan...';
        formMsg.className = 'mt-3 text-sm text-blue-600';
  
        try {
            const response = await fetch(`${API_BASE_URL}/targets/`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ url }),
            });
            const target = await response.json();
  
            const scanResponse = await fetch(`${API_BASE_URL}/scans/`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ target_id: target.id, profile }),
            });
  
            if (scanResponse.status === 202) {
                formMsg.textContent = `Scan #${(await scanResponse.json()).id} started successfully!`;
                formMsg.className = 'mt-3 text-sm text-green-600';
                fetchScans();
            } else {
                throw new Error('Failed to start scan.');
            }
        } catch (error) {
            console.error('Error starting scan:', error);
            formMsg.textContent = 'Error: Could not start scan.';
            formMsg.className = 'mt-3 text-sm text-red-600';
        }
    });
  
    refreshBtn.addEventListener('click', fetchScans);

    // Filter event listeners
    searchInput.addEventListener('input', applyFilters);
    statusFilter.addEventListener('change', applyFilters);
    severityFilter.addEventListener('change', applyFilters);
    clearFilters.addEventListener('click', () => {
        searchInput.value = '';
        statusFilter.value = '';
        severityFilter.value = '';
        applyFilters();
    });

    // Event delegation for details and delete buttons
    scanTableBody.addEventListener('click', async (e) => {
        const target = e.target;
        if (target.classList.contains('view-details-btn')) {
            const scanId = target.dataset.scanId;
            await showScanDetails(scanId);
        }
        if (target.classList.contains('delete-target-btn')) {
            const targetId = target.dataset.targetId;
            const targetUrl = target.dataset.targetUrl;
            if (confirm(`Are you sure you want to delete the target "${targetUrl}" and ALL of its associated scans? This action cannot be undone.`)) {
                await deleteTarget(targetId);
            }
        }
    });
  
    const deleteTarget = async (targetId) => {
        try {
            const response = await fetch(`${API_BASE_URL}/targets/${targetId}`, {
                method: 'DELETE',
            });
            if (response.ok) {
                alert('Target and associated scans deleted successfully.');
                fetchScans();
            } else {
                throw new Error('Failed to delete target.');
            }
        } catch (error) {
            console.error('Error deleting target:', error);
            alert('An error occurred while deleting the target.');
        }
    };
  
    const showScanDetails = async (scanId) => {
        try {
            const response = await fetch(`${API_BASE_URL}/scans/${scanId}/report`);
            const report = await response.json();
            drawerTitle.textContent = `Scan #${report.scan_summary.scan_id} - Report`;
            
            let content = `
                <div id="reportContent">
                    <h2 class="text-2xl font-bold mb-4">Scan Report</h2>
                    <div class="grid grid-cols-2 gap-4 mb-6 bg-slate-50 p-4 rounded-lg">
                        <div><strong>Target:</strong> <a href="${report.scan_summary.target_url}" target="_blank" class="text-indigo-600 break-all">${report.scan_summary.target_url}</a></div>
                        <div><strong>Status:</strong> ${getStatusBadge(report.scan_summary.status)}</div>
                        <div><strong>Profile:</strong> ${report.scan_summary.scan_profile}</div>
                        <div><strong>Total Vulnerabilities:</strong> ${report.scan_summary.total_vulnerabilities}</div>
                        <div><strong>Started:</strong> ${formatDate(report.scan_summary.started_at)}</div>
                        <div><strong>Completed:</strong> ${formatDate(report.scan_summary.completed_at)}</div>
                    </div>
                    <h3 class="text-xl font-semibold border-t pt-4 mt-4">Findings (${report.vulnerabilities.length})</h3>
                </div>
            `;
  
            if (report.vulnerabilities.length > 0) {
                const findingsList = document.createElement('div');
                findingsList.className = 'space-y-4 mt-4';
                report.vulnerabilities.forEach(v => {
                    const vulnDiv = document.createElement('div');
                    vulnDiv.className = 'border rounded-lg p-4';
                    vulnDiv.innerHTML = `
                        <div class="flex items-center gap-3">
                            ${getSeverityBadge(v.severity)}
                            <h4 class="font-semibold text-md">${v.type}</h4>
                        </div>
                        <p class="text-slate-600 mt-2 break-all"><strong>URL:</strong> ${v.url}</p>
                        <p class="text-slate-600 mt-1"><strong>Evidence:</strong> ${v.evidence || 'N/A'}</p>
                        <p class="text-slate-600 mt-1"><strong>Payload:</strong> <code class="bg-slate-100 p-1 rounded-md text-xs">${v.payload || 'N/A'}</code></p>
                        <details class="mt-2 text-xs">
                            <summary class="cursor-pointer">Show Proof-of-Concept</summary>
                            <pre class="bg-slate-800 text-white p-3 rounded-md mt-1 overflow-x-auto"><code>${v.poc || 'No PoC available.'}</code></pre>
                        </details>
                    `;
                    findingsList.appendChild(vulnDiv);
                });
                drawerContent.innerHTML = content;
                drawerContent.querySelector('#reportContent').appendChild(findingsList);
            } else {
                drawerContent.innerHTML = content + '<p class="mt-4 text-slate-500">No vulnerabilities found in this scan.</p>';
            }
  
            drawer.classList.remove('hidden');
            drawerBackdrop.classList.remove('hidden');
        } catch (error) {
            console.error('Error fetching scan details:', error);
            alert('Could not load scan details.');
        }
    };
  
    drawerClose.addEventListener('click', () => {
        drawer.classList.add('hidden');
        drawerBackdrop.classList.add('hidden');
    });

    drawerBackdrop.addEventListener('click', () => {
        drawer.classList.add('hidden');
        drawerBackdrop.classList.add('hidden');
    });

    downloadPdfBtn.addEventListener('click', () => {
        const { jsPDF } = window.jspdf;
        const reportContent = document.getElementById('reportContent');
        const scanId = drawerTitle.textContent.split(' ')[1];
        
        html2canvas(reportContent, { scale: 2 }).then(canvas => {
            const imgData = canvas.toDataURL('image/png');
            const pdf = new jsPDF('p', 'mm', 'a4');
            const pdfWidth = pdf.internal.pageSize.getWidth();
            const pdfHeight = (canvas.height * pdfWidth) / canvas.width;
            pdf.addImage(imgData, 'PNG', 0, 0, pdfWidth, pdfHeight);
            pdf.save(`Awavs-Scan-Report-${scanId}.pdf`);
        });
    });
  
    // --- Initial Load ---
    fetchScans();
    setInterval(fetchScans, 15000); // Auto-refresh
});
