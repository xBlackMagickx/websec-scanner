/**
 * WebSec Scanner — Frontend Application
 * Created by Rowan Eberhard
 * 
 * Handles scan initiation, polling, results rendering,
 * and email-ready report generation.
 */

// ============================================================
// STATE
// ============================================================
let currentScanId = null;
let pollInterval = null;
let filter = 'all';
let allVulnerabilities = [];
let scanData = null;

// ============================================================
// DOM REFS
// ============================================================
const $ = (id) => document.getElementById(id);
const urlInput = $('urlInput');
const scanButton = $('scanButton');
const scanSection = $('scanSection');
const progressSection = $('progressSection');
const resultsSection = $('resultsSection');
const errorSection = $('errorSection');
const progressFill = $('progressFill');
const progressStatus = $('progressStatus');
const progressPercent = $('progressPercent');
const scanLog = $('scanLog');
const logTime = $('logTime');
const scanUrlDisplay = $('scanUrlDisplay');
const headerStatus = $('headerStatus');
const statusText = $('statusText');
const statusDot = $('statusDot');
const vulnList = $('vulnList');
const toast = $('toast');
const toastMessage = $('toastMessage');
const modalOverlay = $('modalOverlay');
const reportText = $('reportText');

// ============================================================
// SCAN STEPS (for progress simulation & logging)
// ============================================================
const SCAN_STEPS = [
    { label: 'Initializing scanner engine...', pct: 3 },
    { label: 'Resolving target hostname...', pct: 6 },
    { label: 'Checking SSL/TLS certificate...', pct: 14 },
    { label: 'Analyzing security headers...', pct: 25 },
    { label: 'Testing CORS configuration...', pct: 33 },
    { label: 'Auditing cookie security...', pct: 40 },
    { label: 'Scanning for information disclosure...', pct: 48 },
    { label: 'Testing SQL injection vectors...', pct: 57 },
    { label: 'Testing XSS vulnerabilities...', pct: 65 },
    { label: 'Scanning open ports...', pct: 74 },
    { label: 'Checking directory listing...', pct: 81 },
    { label: 'Evaluating CSRF protection...', pct: 87 },
    { label: 'Analyzing form security...', pct: 92 },
    { label: 'Checking rate limiting...', pct: 96 },
    { label: 'Finalizing scan results...', pct: 100 },
];

let currentStepIndex = 0;

// ============================================================
// ENTER KEY HANDLING
// ============================================================
urlInput.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') {
        e.preventDefault();
        startScan();
    }
});

// ============================================================
// START SCAN
// ============================================================
async function startScan() {
    const url = urlInput.value.trim();
    if (!url) {
        urlInput.focus();
        urlInput.style.borderColor = 'var(--critical)';
        setTimeout(() => urlInput.style.borderColor = '', 1500);
        showToast('Please enter a website URL');
        return;
    }

    // Reset UI
    scanSection.classList.add('hidden');
    progressSection.classList.remove('hidden');
    resultsSection.classList.add('hidden');
    errorSection.classList.add('hidden');
    scanButton.disabled = true;
    scanButton.innerHTML = `
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round">
            <circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/>
        </svg>
        <span>Scanning...</span>
    `;
    scanButton.classList.add('scanning');
    statusDot.classList.add('scanning');
    statusText.textContent = 'Scanning';

    // Reset progress
    currentStepIndex = 0;
    progressFill.style.width = '0%';
    progressPercent.textContent = '0%';
    progressStatus.textContent = 'Initializing...';
    scanLog.innerHTML = '';
    
    const displayUrl = url.startsWith('http') ? url : 'https://' + url;
    scanUrlDisplay.textContent = 'Target: ' + displayUrl;
    addLogEntry('info', 'Initializing scanner engine...');
    addLogEntry('info', 'Connecting to ' + displayUrl + '...');

    try {
        const response = await fetch('/api/scan', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ url: url }),
        });

        if (!response.ok) {
            const err = await response.json();
            throw new Error(err.detail || 'Failed to start scan');
        }

        const data = await response.json();
        currentScanId = data.scan_id;
        addLogEntry('success', 'Scan queued. Starting analysis...');

        // Start progress simulation
        startProgressSimulation();

        // Start polling for results
        pollInterval = setInterval(() => pollScan(currentScanId), 2000);

    } catch (err) {
        showError(err.message);
    }
}

// ============================================================
// PROGRESS SIMULATION
// ============================================================
function startProgressSimulation() {
    if (currentStepIndex >= SCAN_STEPS.length) return;
    
    const step = SCAN_STEPS[currentStepIndex];
    progressFill.style.width = step.pct + '%';
    progressPercent.textContent = step.pct + '%';
    progressStatus.textContent = step.label.replace('...', '');
    addLogEntry('info', step.label);
    currentStepIndex++;
}

function advanceProgress(label, pct) {
    progressFill.style.width = pct + '%';
    progressPercent.textContent = pct + '%';
    progressStatus.textContent = label;
    addLogEntry('info', label);
}

// ============================================================
// POLL SCAN
// ============================================================
async function pollScan(scanId) {
    try {
        const response = await fetch('/api/scan/' + scanId);
        if (!response.ok) {
            throw new Error('Failed to get scan status');
        }

        const data = await response.json();

        // Advance progress based on status
        if (data.status === 'scanning') {
            // Keep simulation running
        } else if (data.status === 'completed') {
            clearInterval(pollInterval);
            pollInterval = null;
            
            if (data.result && data.result.vulnerabilities) {
                scanData = data.result;
                allVulnerabilities = data.result.vulnerabilities;
                displayResults(data.result);
            } else {
                showError('No results returned from scan');
            }
        } else if (data.status === 'failed') {
            clearInterval(pollInterval);
            pollInterval = null;
            const errMsg = data.result && data.result.error 
                ? data.result.error 
                : 'Scan failed for unknown reasons';
            showError(errMsg);
        } else if (data.status === 'queued') {
            // Still queued
        }
    } catch (err) {
        // Don't show error on first few poll failures; keep trying
        console.warn('Poll error:', err.message);
    }
}

// ============================================================
// DISPLAY RESULTS
// ============================================================
function displayResults(result) {
    // Stop simulation
    progressFill.style.width = '100%';
    progressPercent.textContent = '100%';
    progressStatus.textContent = 'Scan complete!';
    addLogEntry('done', '✓ Scan completed successfully');
    addLogEntry('done', 'Found ' + result.summary.total + ' vulnerabilities');

    // Switch to results view after brief delay
    setTimeout(() => {
        progressSection.classList.add('hidden');
        resultsSection.classList.remove('hidden');
        scanButton.disabled = false;
        scanButton.innerHTML = `
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><polygon points="5 3 19 12 5 21 5 3"/></svg>
            <span>New Scan</span>
        `;
        scanButton.classList.remove('scanning');
        statusDot.classList.remove('scanning');
        statusText.textContent = 'Complete';
        
        // Render summary
        renderSummary(result);
        
        // Render vulnerabilities
        allVulnerabilities = result.vulnerabilities;
        renderVulnerabilities(result.vulnerabilities, 'all');
        
        // Scroll to results
        resultsSection.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }, 800);
}

// ============================================================
// RENDER SUMMARY
// ============================================================
function renderSummary(result) {
    $('statCritical').textContent = result.summary.extremely_high || 0;
    $('statHigh').textContent = result.summary.high || 0;
    $('statMedium').textContent = result.summary.medium || 0;
    $('statLow').textContent = result.summary.low || 0;
    
    const info = result.target_info || {};
    $('targetInfo').innerHTML = `
        <strong>Target:</strong> ${info.url || 'Unknown'} 
        ${info.hostname ? '• <strong>Host:</strong> ' + info.hostname : ''}
        ${info.scan_time ? '• <strong>Scan Time:</strong> ' + info.scan_time : ''}
        ${result.scan_duration ? '• <strong>Duration:</strong> ' + result.scan_duration.toFixed(1) + 's' : ''}
    `;
    
    // Update filter counts
    const counts = { all: result.vulnerabilities.length, crit: 0, high: 0, med: 0, low: 0 };
    result.vulnerabilities.forEach(v => {
        if (v.severity === 'Extremely High') counts.crit++;
        else if (v.severity === 'High') counts.high++;
        else if (v.severity === 'Medium') counts.med++;
        else if (v.severity === 'Low') counts.low++;
    });
    
    $('countAll').textContent = counts.all;
    $('countCrit').textContent = counts.crit;
    $('countHigh').textContent = counts.high;
    $('countMed').textContent = counts.med;
    $('countLow').textContent = counts.low;
}

// ============================================================
// RENDER VULNERABILITIES
// ============================================================
function renderVulnerabilities(vulnerabilities, activeFilter) {
    vulnList.innerHTML = '';
    
    if (!vulnerabilities || vulnerabilities.length === 0) {
        vulnList.innerHTML = `
            <div class="section-card" style="text-align:center;padding:40px 20px;">
                <div style="color:var(--low);margin-bottom:12px;">
                    <svg width="48" height="48" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/></svg>
                </div>
                <h3 style="font-size:1.1rem;margin-bottom:6px;color:var(--text-primary);">No vulnerabilities found</h3>
                <p style="color:var(--text-muted);font-size:0.85rem;">No issues detected at this severity level.</p>
            </div>
        `;
        return;
    }
    
    vulnerabilities.forEach((vuln, index) => {
        const severityClass = getSeverityClass(vuln.severity);
        
        const card = document.createElement('div');
        card.className = 'vuln-card ' + severityClass;
        card.style.animationDelay = (index * 0.05) + 's';
        
        card.innerHTML = `
            <div class="vuln-header" onclick="toggleVuln(this)">
                <div class="vuln-title-group">
                    <div class="vuln-name">${escapeHtml(vuln.name)}</div>
                    ${vuln.cwe_id ? '<div class="vuln-cwe">' + escapeHtml(vuln.cwe_id) + ' • CVSS: ' + (vuln.cvss_score || 'N/A') + '</div>' : ''}
                </div>
                <span class="vuln-badge ${severityClass}">${escapeHtml(vuln.severity)}</span>
                <svg class="vuln-expand-icon" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="6 9 12 15 18 9"/></svg>
            </div>
            <div class="vuln-body">
                <div class="vuln-detail">
                    <div class="vuln-detail-label">Description</div>
                    <div class="vuln-detail-value">${escapeHtml(vuln.description)}</div>
                </div>
                <div class="vuln-detail">
                    <div class="vuln-detail-label">Impact</div>
                    <div class="vuln-detail-value">${escapeHtml(vuln.impact)}</div>
                </div>
                <div class="vuln-detail">
                    <div class="vuln-detail-label">Remediation</div>
                    <div class="vuln-detail-value">${escapeHtml(vuln.remediation)}</div>
                </div>
                ${vuln.evidence ? `
                <div class="vuln-detail">
                    <div class="vuln-detail-label">Evidence</div>
                    <div class="vuln-detail-value" style="font-family:'JetBrains Mono',monospace;font-size:0.7rem;background:var(--bg-input);padding:8px;border-radius:6px;margin-top:2px;">${escapeHtml(vuln.evidence)}</div>
                </div>` : ''}
                ${vuln.affected_component ? `
                <div class="vuln-detail">
                    <div class="vuln-detail-label">Affected Component</div>
                    <div class="vuln-detail-value">${escapeHtml(vuln.affected_component)}</div>
                </div>` : ''}
            </div>
        `;
        
        vulnList.appendChild(card);
    });
}

// ============================================================
// FILTER RESULTS
// ============================================================
function filterResults(severity) {
    filter = severity;
    
    // Update tab UI
    document.querySelectorAll('.filter-tab').forEach(tab => {
        tab.classList.toggle('active', tab.dataset.filter === severity);
    });
    
    if (!allVulnerabilities || allVulnerabilities.length === 0) return;
    
    let filtered;
    if (severity === 'all') {
        filtered = allVulnerabilities;
    } else {
        const sevMap = {
            'crit': 'Extremely High',
            'high': 'High',
            'med': 'Medium',
            'low': 'Low'
        };
        const target = sevMap[severity];
        filtered = allVulnerabilities.filter(v => v.severity === target);
    }
    
    // Re-render with smooth animation
    vulnList.style.opacity = '0';
    setTimeout(() => {
        renderVulnerabilities(filtered, severity);
        vulnList.style.opacity = '1';
    }, 150);
}

// ============================================================
// TOGGLE VULNERABILITY DETAILS
// ============================================================
function toggleVuln(headerEl) {
    const card = headerEl.closest('.vuln-card');
    card.classList.toggle('expanded');
}

// ============================================================
// COPY RESULTS (opens email-ready report modal)
// ============================================================
function copyResults() {
    if (!scanData) {
        showToast('No scan data available');
        return;
    }
    
    const report = generateReport(scanData);
    reportText.value = report;
    modalOverlay.classList.remove('hidden');
}

function closeModal() {
    modalOverlay.classList.add('hidden');
}

function copyReportToClipboard() {
    const text = reportText.value;
    navigator.clipboard.writeText(text).then(() => {
        showToast('Report copied to clipboard!');
        closeModal();
    }).catch(() => {
        // Fallback
        reportText.select();
        document.execCommand('copy');
        showToast('Report copied!');
        closeModal();
    });
}

// ============================================================
// GENERATE EMAIL-READY REPORT
// ============================================================
function generateReport(data) {
    const info = data.target_info || {};
    const lines = [];
    const separator = '='.repeat(72);
    const subSeparator = '-'.repeat(72);
    
    // Header
    lines.push(separator);
    lines.push('  WEBSITE SECURITY VULNERABILITY SCAN REPORT');
    lines.push(separator);
    lines.push('');
    lines.push('  Created by: Rowan Eberhard — WebSec Scanner');
    lines.push('  Target:     ' + (info.url || 'N/A'));
    lines.push('  Host:       ' + (info.hostname || 'N/A'));
    lines.push('  Scan Time:  ' + (info.scan_time || 'N/A'));
    lines.push('  Duration:   ' + (data.scan_duration ? data.scan_duration.toFixed(1) + ' seconds' : 'N/A'));
    lines.push('');
    lines.push(separator);
    lines.push('  EXECUTIVE SUMMARY');
    lines.push(separator);
    lines.push('');
    lines.push('    Total Vulnerabilities Found: ' + (data.summary ? data.summary.total : 0));
    lines.push('');
    lines.push('    Extremely High: ' + (data.summary ? data.summary.extremely_high : 0));
    lines.push('    High:           ' + (data.summary ? data.summary.high : 0));
    lines.push('    Medium:         ' + (data.summary ? data.summary.medium : 0));
    lines.push('    Low:            ' + (data.summary ? data.summary.low : 0));
    lines.push('');
    
    // Vulnerabilities
    if (data.vulnerabilities && data.vulnerabilities.length > 0) {
        // Group by severity
        const groups = {
            'Extremely High': [],
            'High': [],
            'Medium': [],
            'Low': [],
        };
        
        data.vulnerabilities.forEach(v => {
            if (groups[v.severity]) {
                groups[v.severity].push(v);
            }
        });
        
        const sevOrder = ['Extremely High', 'High', 'Medium', 'Low'];
        
        sevOrder.forEach(sev => {
            const vulns = groups[sev];
            if (!vulns || vulns.length === 0) return;
            
            lines.push(separator);
            lines.push('  ' + sev.toUpperCase() + ' SEVERITY VULNERABILITIES (' + vulns.length + ' found)');
            lines.push(separator);
            lines.push('');
            
            vulns.forEach((v, idx) => {
                const num = idx + 1;
                lines.push('  [' + num + '] ' + v.name);
                lines.push('  ' + subSeparator);
                lines.push('  Severity:           ' + v.severity);
                if (v.cvss_score) lines.push('  CVSS Score:         ' + v.cvss_score);
                if (v.cwe_id) lines.push('  CWE Reference:      ' + v.cwe_id);
                if (v.affected_component) lines.push('  Affected Component: ' + v.affected_component);
                lines.push('');
                lines.push('  Description:');
                lines.push('  ' + wrapText(v.description, 68));
                lines.push('');
                lines.push('  Impact:');
                lines.push('  ' + wrapText(v.impact, 68));
                lines.push('');
                lines.push('  Recommended Remediation:');
                lines.push('  ' + wrapText(v.remediation, 68));
                if (v.evidence) {
                    lines.push('');
                    lines.push('  Evidence:');
                    lines.push('  ' + wrapText(v.evidence, 68));
                }
                lines.push('');
            });
        });
    }
    
    // Footer
    lines.push(separator);
    lines.push('  END OF REPORT');
    lines.push(separator);
    lines.push('');
    lines.push('  This report was generated automatically by WebSec Scanner.');
    lines.push('  Created by Rowan Eberhard');
    lines.push('  Scan completed at: ' + (data.scan_end || 'N/A'));
    lines.push('');
    lines.push('  Please review these vulnerabilities and address them promptly.');
    lines.push('  For assistance with remediation, consult your development team');
    lines.push('  or a qualified security professional.');
    lines.push('');
    lines.push(separator);
    
    return lines.join('\n');
}

// ============================================================
// HELPERS
// ============================================================
function getSeverityClass(severity) {
    switch (severity) {
        case 'Extremely High': return 'critical';
        case 'High': return 'high';
        case 'Medium': return 'medium';
        case 'Low': return 'low';
        default: return 'info';
    }
}

function escapeHtml(str) {
    if (!str) return '';
    const div = document.createElement('div');
    div.textContent = str;
    return div.innerHTML;
}

function wrapText(text, maxLen) {
    if (!text) return '';
    const words = text.split(' ');
    const lines = [];
    let currentLine = '';
    
    words.forEach(word => {
        if ((currentLine + word).length > maxLen && currentLine.length > 0) {
            lines.push(currentLine.trim());
            currentLine = word + ' ';
        } else {
            currentLine += word + ' ';
        }
    });
    
    if (currentLine.trim()) {
        lines.push(currentLine.trim());
    }
    
    return lines.join('\n  ');
}

function addLogEntry(type, message) {
    const now = new Date();
    const time = now.toLocaleTimeString('en-US', { 
        hour12: false, 
        hour: '2-digit', 
        minute: '2-digit', 
        second: '2-digit' 
    });
    
    const entry = document.createElement('div');
    entry.className = 'log-entry ' + type;
    entry.innerHTML = '<span class="log-time">' + time + '</span><span class="log-msg">' + escapeHtml(message) + '</span>';
    scanLog.appendChild(entry);
    scanLog.scrollTop = scanLog.scrollHeight;
}

function showError(message) {
    clearInterval(pollInterval);
    pollInterval = null;
    
    progressSection.classList.add('hidden');
    resultsSection.classList.add('hidden');
    errorSection.classList.remove('hidden');
    
    $('errorMessage').textContent = message || 'An unexpected error occurred';
    
    scanButton.disabled = false;
    scanButton.innerHTML = `
        <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><polygon points="5 3 19 12 5 21 5 3"/></svg>
        <span>Try Again</span>
    `;
    scanButton.classList.remove('scanning');
    statusDot.classList.remove('scanning');
    statusDot.classList.add('error');
    statusText.textContent = 'Error';
}

function resetScan() {
    errorSection.classList.add('hidden');
    scanSection.classList.remove('hidden');
    statusDot.classList.remove('error');
    statusText.textContent = 'Ready';
    currentScanId = null;
    allVulnerabilities = [];
    scanData = null;
}

function showToast(message) {
    toastMessage.textContent = message;
    toast.classList.add('show');
    setTimeout(() => toast.classList.remove('show'), 2500);
}

// ============================================================
// KEYBOARD SHORTCUT: Escape closes modal
// ============================================================
document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') {
        closeModal();
    }
});

// Log init
console.log('WebSec Scanner initialized. Created by Rowan Eberhard.');
