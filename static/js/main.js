let urlHistory = [];

document.getElementById('checkForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const urlInput = document.getElementById('urlInput');
    const checkBtn = document.getElementById('checkBtn');
    const btnText = checkBtn.querySelector('.btn-text');
    const spinner = checkBtn.querySelector('.loading-spinner');
    const resultsContainer = document.getElementById('results');

    const url = urlInput.value.trim();
    if (!url) return;

    // URL Validation (Supports domains, IPv4, and ports)
    const urlPattern = /^(https?:\/\/)?(([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z0-9][a-z0-9-]{0,61}[a-z0-9]|localhost|(\d{1,3}\.){3}\d{1,3})(:\d+)?(\/[-a-z0-9@:%_\+.~#?&//=]*)?$/i;
    if (!urlPattern.test(url)) {
        resultsContainer.innerHTML = `
            <div class="result-card" style="border-color: var(--malicious)">
                <h3 style="color: var(--malicious); margin-bottom: 10px;">Invalid Link</h3>
                <p>Please enter a valid URL (e.g., https://example.com or example.com) to analyze.</p>
            </div>
        `;
        return;
    }

    // Loading state
    btnText.style.display = 'none';
    spinner.style.display = 'block';
    checkBtn.disabled = true;
    resultsContainer.innerHTML = '';

    try {
        const resp = await fetch('/api/check', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ url })
        });

        const data = await resp.json();

        if (resp.status !== 200) {
            throw new Error(data.error || 'Check failed');
        }

        renderResults(data);
        updateHistory(url);
    } catch (error) {
        resultsContainer.innerHTML = `
            <div class="result-card" style="border-color: var(--malicious)">
                <h3 style="color: var(--malicious); margin-bottom: 10px;">Error</h3>
                <p>${error.message}</p>
            </div>
        `;
    } finally {
        btnText.style.display = 'block';
        spinner.style.display = 'none';
        checkBtn.disabled = false;
    }
});

function renderResults(data) {
    const container = document.getElementById('results');
    const score = data.score || { score: 0, verdict: 'Unknown', breakdown: [] };
    const url = data.url || 'Unknown URL';

    let badgeClass = 'badge-safe';
    if (score.verdict === 'Malicious') badgeClass = 'badge-malicious';
    else if (score.verdict === 'Suspicious') badgeClass = 'badge-suspicious';

    let html = `
        <div class="result-card">
            <div style="margin-bottom: 20px; padding-bottom: 15px; border-bottom: 1px solid var(--glass-border); overflow: hidden;">
                <span style="color: var(--text-muted); font-size: 0.85rem; text-transform: uppercase; letter-spacing: 0.05em; font-weight: 600;">Testing on URL</span>
                <div style="color: var(--primary); font-family: monospace; overflow-wrap: break-word; word-break: break-word; margin-top: 10px; font-size: 0.95rem; line-height: 1.5; background: rgba(0,0,0,0.2); padding: 12px; border-radius: 10px; border: 1px solid rgba(255,255,255,0.05);">${url}</div>
            </div>

            <div class="verdict-header">
                <div class="score-display">
                    <span class="score-number">${score.score}</span>
                    <div class="score-label">Risk<br>Score</div>
                </div>
                <span class="verdict-badge ${badgeClass}">${score.verdict}</span>
            </div>
            
            <div class="analysis-details">
                ${renderAccordion('Risk Signals', renderSignals(score.breakdown), true)}
                ${renderAccordion('Heuristics', renderHeuristics(data.heuristics))}
                ${data.virustotal ? renderAccordion('VirusTotal Analysis', `<pre>${JSON.stringify(data.virustotal.stats || data.virustotal, null, 2)}</pre>`) : ''}
                ${data.ssl ? renderAccordion('SSL Certificate', renderSSL(data.ssl)) : ''}
                ${data.domain ? renderAccordion('Domain Intelligence', renderDomain(data.domain)) : ''}
                ${data.urlhaus && data.urlhaus.query_status === 'ok' ? renderAccordion('URLhaus Report', `<pre>${JSON.stringify(data.urlhaus.data, null, 2)}</pre>`) : ''}
                ${renderAccordion('Intelligence Updates', renderUpdates(), false)}
            </div>
        </div>
    `;

    container.innerHTML = html;

    // Attach toggle events
    document.querySelectorAll('.section-label').forEach(label => {
        label.addEventListener('click', () => {
            label.parentElement.classList.toggle('open');
        });
    });
}

function renderAccordion(title, content, isOpen = false) {
    return `
        <div class="section ${isOpen ? 'open' : ''}">
            <div class="section-label">
                ${title}
                <svg width="12" height="12" viewBox="0 0 12 12" fill="none"><path d="M2 4L6 8L10 4" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>
            </div>
            <div class="section-content">
                ${content}
            </div>
        </div>
    `;
}

function renderSignals(breakdown) {
    if (!breakdown || !breakdown.length) return '<p class="subtitle">No major risk signals detected.</p>';
    return `
        <div class="signal-list">
            ${breakdown.map(b => `
                <div class="signal-item">
                    <span>${b.signal.replace(/_/g, ' ')}</span>
                    <span class="p-points">+${b.points}</span>
                </div>
            `).join('')}
        </div>
    `;
}

function renderHeuristics(h) {
    return `
        <div class="signal-list">
            ${Object.entries(h).map(([k, v]) => `
                <div class="signal-item">
                    <span>${k.replace(/_/g, ' ')}</span>
                    <span style="color: ${v === true ? 'var(--malicious)' : 'var(--text-muted)'}">${v}</span>
                </div>
            `).join('')}
        </div>
    `;
}

function renderSSL(ssl) {
    if (ssl.error) return `<p style="color: var(--malicious)">${ssl.error}</p>`;
    return `<pre>${JSON.stringify(ssl, null, 2)}</pre>`;
}

function renderDomain(domain) {
    return `
        <div class="signal-list">
            <div class="signal-item"><span>Resolved IP</span><span>${domain.resolved_ip || 'N/A'}</span></div>
            ${domain.whois ? `<div class="signal-item"><span>Registrar</span><span>${domain.whois.registrar || 'N/A'}</span></div>` : ''}
            ${domain.whois_rdap ? `<div class="signal-item"><span>Creation Date</span><span>${domain.whois_rdap.creation_date || 'N/A'}</span></div>` : ''}
        </div>
        <pre>${JSON.stringify(domain, null, 2)}</pre>
    `;
}

function renderUpdates() {
    const now = new Date();
    const nextUpdate = new Date(now.getTime() + 60 * 60 * 1000); // 1 hour typical
    return `
        <div class="signal-list">
            <div class="signal-item">
                <span style="color: var(--primary);">Next Intelligence Cycle</span>
                <span style="font-weight: 600;">${nextUpdate.toLocaleTimeString()}</span>
            </div>
            <p class="subtitle" style="margin-top: 10px; font-size: 0.8rem;">
                Intelligence engines (URLhaus, PhishTank) are refreshed every hour. VirusTotal and SSL reports are cached for 6-12 hours to maintain performance.
            </p>
        </div>
    `;
}

function updateHistory(url) {
    if (!urlHistory.includes(url)) {
        urlHistory.unshift(url);
        urlHistory = urlHistory.slice(0, 8); // Keep last 8 suggestions
    }
}

function renderHistory(filter = '') {
    const suggestionsDiv = document.getElementById('suggestions');
    if (!suggestionsDiv) return;

    const filtered = urlHistory.filter(url => url.toLowerCase().includes(filter.toLowerCase()));

    if (filtered.length > 0) {
        suggestionsDiv.innerHTML = filtered.map(url => `
            <div class="suggestion-item" data-url="${url}"><span>${url}</span></div>
        `).join('');
        suggestionsDiv.style.display = 'block';
    } else {
        suggestionsDiv.style.display = 'none';
    }

    // Attach click events to suggestion items
    document.querySelectorAll('.suggestion-item').forEach(item => {
        item.addEventListener('mousedown', (e) => {
            // Use mousedown instead of click to fire before blur
            const urlInput = document.getElementById('urlInput');
            urlInput.value = item.getAttribute('data-url');
            suggestionsDiv.style.display = 'none';
            // Optional: auto-submit? Let's leave it for the user to decide
        });
    });
}

// Event Listeners for Suggestions
const urlInput = document.getElementById('urlInput');
const suggestionsDiv = document.getElementById('suggestions');

urlInput.addEventListener('focus', () => {
    renderHistory(urlInput.value);
});

urlInput.addEventListener('input', () => {
    renderHistory(urlInput.value);
});

urlInput.addEventListener('blur', () => {
    // Delay hiding to allow mousedown on suggestions to fire
    setTimeout(() => {
        suggestionsDiv.style.display = 'none';
    }, 200);
});

// Initialize on load
document.addEventListener('DOMContentLoaded', () => {
    // History is now session-only (clears on refresh)
});
