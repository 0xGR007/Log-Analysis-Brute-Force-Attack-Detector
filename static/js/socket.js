// SIEM SocketIO Interface
// Subscribes independently to the Python /core/engine.py event bus

const socket = io();

socket.on('connect', function() {
    console.log('[SIEM Socket] Connected to persistent WebSocket event stream.');
});

// Event Listener: Normalized Logs
socket.on('new_log', function(data) {
    const logsTable = document.getElementById('logsTableBody');
    if(logsTable) {
        const row = `<tr class="table-primary border-primary">
            <td>${data.timestamp}</td>
            <td><code>${data.source_ip || 'unknown'}</code></td>
            <td><span class="badge ${data.status === 'success' ? 'bg-success' : 'bg-danger'}">${data.status}</span></td>
            <td class="small text-truncate" style="max-width: 300px;">${data.raw_log}</td>
        </tr>`;
        // Inject at the very top of the table dynamically without refreshing
        logsTable.insertAdjacentHTML('afterbegin', row);
    }
});

// Event Listener: Correlated Threats (Rules)
socket.on('new_alert', function(data) {
    // 1. Sidebar Alert Bubble Tracker
    const badge = document.getElementById('sidebarAlertBadge');
    if(badge) {
        let count = parseInt(badge.innerText || "0") + 1;
        badge.innerText = count;
        badge.classList.remove('d-none');
    }

    // 2. Dashbard Recent Alerts Column
    const recentAlerts = document.getElementById('recent-alerts-list');
    if(recentAlerts) {
        if(recentAlerts.innerHTML.includes('No recent alerts.')) {
            recentAlerts.innerHTML = '';
        }
        recentAlerts.insertAdjacentHTML('afterbegin', `
            <div class="alert alert-danger mb-2 p-2 shadow-sm border-start border-danger border-4">
                <strong>[LIVE] ${data.alert_type}</strong> from <code>${data.source_ip}</code>
                <div class="small mt-1">${data.description}</div>
                <div class="small text-muted text-end mt-1">${data.timestamp}</div>
            </div>
        `);
    }

    // 3. Alerts Data Table
    const alertsTable = document.getElementById('alertsTableBody');
    if(alertsTable) {
        let bg = data.severity === 'Critical' ? 'bg-dark' : 'bg-danger';
        const tr = `<tr class="table-danger border-danger">
            <td>${data.timestamp}</td>
            <td><code>${data.source_ip}</code></td>
            <td><span class="badge ${bg}">${data.severity}</span></td>
            <td>${data.alert_type}</td>
            <td>${data.description}</td>
            <td class="text-muted"><i class="fas fa-satellite-dish"></i> Fetching internally...</td>
        </tr>`;
        alertsTable.insertAdjacentHTML('afterbegin', tr);
    }
});

// Event Listener: Active Response (Blacklist Automation)
socket.on('blacklist_updated', function(data) {
    const totalBlocked = document.getElementById('stat-total-blocked');
    if(totalBlocked) {
        totalBlocked.innerText = parseInt(totalBlocked.innerText || "0") + 1;
    }
    
    const blacklistTable = document.getElementById('blacklistTableBody');
    if(blacklistTable) {
         if(blacklistTable.innerHTML.includes('No IPs currently blocked.')) {
             blacklistTable.innerHTML = '';
         }
         const stamp = new Date().toISOString().replace('T', ' ').substr(0, 19);
         const tr = `<tr class="table-dark text-white border-secondary">
            <td><code>${data.ip}</code></td>
            <td>${stamp}</td>
            <td><span class="badge bg-danger">Auto-Response (Active)</span></td>
         </tr>`;
         blacklistTable.insertAdjacentHTML('afterbegin', tr);
    }
});
