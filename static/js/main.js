document.getElementById('checkForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const url = document.getElementById('urlInput').value.trim();
  const results = document.getElementById('results');
  results.innerHTML = '<div class="result-block">Checking...</div>';

  try {
    const resp = await fetch('/api/check', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({url})
    });
    const data = await resp.json();
    if (resp.status !== 200) {
      results.innerHTML = '<div class="result-block">Error: ' + (data.error || resp.statusText) + '</div>';
      return;
    }

    // Build non-collapsible header with URL and verdict
    let html = `<div class="result-block"><strong>Testing URL:</strong> ${url}</div>`;
    
    if (data.score) {
      const verdictColor = data.score.verdict === 'Likely harmless' ? '#28a745' : 
                          data.score.verdict === 'Suspicious' ? '#ffc107' : '#dc3545';
      html += `<div class="result-block" style="border-left: 4px solid ${verdictColor}; padding-left: 12px;">
        <h3 style="margin-top: 0; color: ${verdictColor};">${data.score.verdict}</h3>
        <small><strong>Risk Score:</strong> ${data.score.score}</small>`;
      
      if (data.score.breakdown && data.score.breakdown.length) {
        html += '<div style="margin-top: 8px;"><strong>Risk Signals:</strong><ul style="margin: 4px 0;">';
        data.score.breakdown.forEach(b => {
          html += `<li><strong>${b.signal}:</strong> +${b.points} — ${b.detail}</li>`;
        });
        html += '</ul></div>';
      }
      html += '</div>';
    }
    
    // Build collapsible sections for additional details
    const sections = [];
    
    // Other sections (closed by default)
    sections.push({
      title: 'Heuristics',
      content: '<ul>' + Object.keys(data.heuristics).map(k=>`<li><strong>${k}:</strong> ${JSON.stringify(data.heuristics[k])}</li>`).join('') + '</ul>',
      open: false
    });
    
    sections.push({
      title: 'VirusTotal',
      content: data.virustotal ? '<pre>' + JSON.stringify(data.virustotal.stats || data.virustotal, null, 2) + '</pre>' : '<div class="small-muted">Not configured</div>',
      open: false
    });
    
    sections.push({
      title: 'URLhaus',
      content: data.urlhaus && data.urlhaus.error ? 
        `<div class="small-muted">⚠ Service unavailable: ${data.urlhaus.error}</div>` : 
        (data.urlhaus ? '<pre>' + JSON.stringify(data.urlhaus, null, 2) + '</pre>' : '<div class="small-muted">No data</div>'),
      open: false
    });
    
    sections.push({
      title: 'PhishTank',
      content: data.phishtank && data.phishtank.error ? 
        `<div class="small-muted">⚠ Service unavailable: ${data.phishtank.error}</div>` : 
        (data.phishtank ? '<pre>' + JSON.stringify(data.phishtank, null, 2) + '</pre>' : '<div class="small-muted">No data</div>'),
      open: false
    });
    
    sections.push({
      title: 'SSL Certificate',
      content: data.ssl ? '<pre>' + JSON.stringify(data.ssl, null, 2) + '</pre>' : '<div class="small-muted">No data</div>',
      open: false
    });
    
    sections.push({
      title: 'Domain Info',
      content: data.domain ? '<pre>' + JSON.stringify(data.domain, null, 2) + '</pre>' : '<div class="small-muted">No data</div>',
      open: false
    });

    // Render all collapsible sections
    const sectionsContainer = document.createElement('div');
    sections.forEach((sec) => {
      const sectionDiv = document.createElement('div');
      sectionDiv.className = 'section';
      
      const heading = document.createElement('div');
      heading.className = 'section-heading';
      heading.innerHTML = sec.title + '<span class="caret">▸</span>';
      
      const content = document.createElement('div');
      content.className = 'section-content';
      
      // Format content based on type
      if (sec.content.includes('<pre>')) {
        // Handle JSON pre-formatted content
        const tempDiv = document.createElement('div');
        tempDiv.innerHTML = sec.content;
        const preElement = tempDiv.querySelector('pre');
        if (preElement) {
          preElement.textContent = preElement.textContent; // Re-set as text to prevent any HTML interpretation
          content.appendChild(preElement);
        } else {
          content.innerHTML = sec.content;
        }
      } else if (sec.content.includes('error') || sec.content.toLowerCase().includes('unavailable')) {
        // For error messages, show in muted style
        const errorDiv = document.createElement('div');
        errorDiv.className = 'small-muted';
        errorDiv.innerHTML = sec.content;
        content.appendChild(errorDiv);
      } else {
        content.innerHTML = sec.content;
      }
      
      sectionDiv.appendChild(heading);
      sectionDiv.appendChild(content);
      sectionsContainer.appendChild(sectionDiv);
      
      // Add click handler for toggle
      heading.addEventListener('click', () => {
        content.classList.toggle('open');
        const caret = heading.querySelector('.caret');
        caret.textContent = content.classList.contains('open') ? '▾' : '▸';
      });
    });
    
    results.innerHTML = html;
    results.appendChild(sectionsContainer);
    document.getElementById('urlInput').value = ''; // Clear input after results
    
  } catch (error) {
    results.innerHTML = '<div class="result-block">Error: ' + error.message + '</div>';
  }
});
