let statusChartInstance = null;

function loadDashboardData() {
    // Top Stats
    fetch('/api/stats')
        .then(res => res.json())
        .then(data => {
            document.getElementById('stat-total-logs').innerText = data.total_logs;
            document.getElementById('stat-total-failed').innerText = data.total_failed;
            document.getElementById('stat-total-alerts').innerText = data.total_alerts;
            document.getElementById('stat-total-blocked').innerText = data.total_blocked;
            
            updateChart([data.total_failed, data.total_success]);
            
            const lu = document.getElementById('lastUpdated');
            if(lu) lu.innerText = new Date().toLocaleTimeString();
        });
        
    // Recent Alerts Widget
    fetch('/api/recent_alerts')
        .then(res => res.json())
        .then(data => {
            const list = document.getElementById('recent-alerts-list');
            list.innerHTML = '';
            
            const criticalAlerts = data.filter(a => a.severity === 'Critical' || a.severity === 'High').slice(0, 5);
            
            if (criticalAlerts.length === 0) {
                list.innerHTML = '<p class="text-muted text-center mt-5">No recent critical alerts.</p>';
                return;
            }
            
            criticalAlerts.forEach(alert => {
                list.innerHTML += `
                    <div class="alert alert-danger mb-2 p-2 shadow-sm">
                        <strong>${alert.alert_type}</strong> from <code>${alert.source_ip}</code>
                        <div class="small mt-1">${alert.description}</div>
                        <div class="small text-muted text-end mt-1">${alert.timestamp}</div>
                    </div>
                `;
            });
        });
        
    // Sidebar Badge
    fetch('/api/alert_count')
        .then(res => res.json())
        .then(data => {
            const badge = document.getElementById('sidebarAlertBadge');
            if(badge) {
                badge.innerText = data.count > 0 ? data.count : '';
                if(data.count > 0) badge.classList.remove('d-none');
                else badge.classList.add('d-none');
            }
        });
}

function updateChart(dataValues) {
    const ctx = document.getElementById('statusChart').getContext('2d');
    
    // Only render chart if there is data, else show dummy data with opacity
    const hasData = dataValues[0] > 0 || dataValues[1] > 0;
    const finalData = hasData ? dataValues : [1, 1];
    
    if (statusChartInstance) {
        statusChartInstance.destroy();
    }
    
    statusChartInstance = new Chart(ctx, {
        type: 'doughnut',
        data: {
            labels: ['Failed Logins', 'Successful Logins'],
            datasets: [{
                data: finalData,
                backgroundColor: hasData ? ['#e74a3b', '#1cc88a'] : ['#e0e0e0', '#d0d0d0'],
                hoverBackgroundColor: hasData ? ['#e02d1b', '#17a673'] : ['#e0e0e0', '#d0d0d0'],
                borderWidth: 1,
            }],
        },
        options: {
            maintainAspectRatio: false,
            cutout: '70%',
            plugins: {
                legend: {
                    position: 'bottom'
                },
                tooltip: {
                    enabled: hasData // Disable tooltip if dummy data
                }
            }
        },
    });
}

document.addEventListener('DOMContentLoaded', () => {
    loadDashboardData();
    // Auto-refresh every 5 seconds
    setInterval(loadDashboardData, 5000);
});
document.addEventListener('AnalysisComplete', loadDashboardData);
