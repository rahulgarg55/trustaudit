(() => {
    const state = {
        currentAudit: null,
        activeApiKey: localStorage.getItem('trustaudit_api_key') || '',
        activeKeyLabel: localStorage.getItem('trustaudit_api_label') || 'Free Web Tier',
        activeRemedy: 'nginx',
        n8nInfo: null
    };

    const $ = (sel) => document.querySelector(sel);
    const $$ = (sel) => Array.from(document.querySelectorAll(sel));

    function esc(val) {
        if (val === null || val === undefined) return '';
        return String(val)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#39;');
    }

    function fmtDate(iso) {
        if (!iso) return '-';
        try {
            return new Date(iso).toLocaleString();
        } catch (e) {
            return iso;
        }
    }

    async function apiFetch(url, options = {}) {
        const headers = Object.assign({ 'Content-Type': 'application/json' }, options.headers || {});
        if (state.activeApiKey) {
            headers['X-API-Key'] = state.activeApiKey;
        }
        const res = await fetch(url, Object.assign({}, options, { headers }));
        const contentType = res.headers.get('content-type') || '';
        const data = contentType.includes('application/json') ? await res.json() : await res.text();
        if (!res.ok) {
            const msg = (data && data.message) ? data.message : ('Request failed with HTTP ' + res.status);
            throw new Error(msg);
        }
        return data;
    }

    function initTheme() {
        const saved = localStorage.getItem('trustaudit_theme') || 'dark';
        document.documentElement.setAttribute('data-theme', saved);
        $('#themeIcon').textContent = saved === 'dark' ? 'Light' : 'Dark';

        $('#themeToggle').addEventListener('click', () => {
            const cur = document.documentElement.getAttribute('data-theme');
            const next = cur === 'dark' ? 'light' : 'dark';
            document.documentElement.setAttribute('data-theme', next);
            localStorage.setItem('trustaudit_theme', next);
            $('#themeIcon').textContent = next === 'dark' ? 'Light' : 'Dark';
        });
    }

    function initNav() {
        $$('.nav-btn').forEach((btn) => {
            btn.addEventListener('click', () => {
                const target = btn.dataset.tab;
                $$('.nav-btn').forEach((b) => b.classList.toggle('active', b === btn));
                $$('.tab-panel').forEach((p) => p.classList.toggle('active', p.id === 'tab-' + target));
                if (target === 'watchlist') {
                    loadWatches();
                    loadWebhookEvents();
                } else if (target === 'pricing') {
                    loadApiKeys();
                } else if (target === 'n8n') {
                    loadN8nInfo();
                }
            });
        });

        $$('.subtab-btn').forEach((btn) => {
            btn.addEventListener('click', () => {
                const sub = btn.dataset.subtab;
                $$('.subtab-btn').forEach((b) => b.classList.toggle('active', b === btn));
                $$('.subtab-panel').forEach((p) => p.classList.toggle('active', p.id === 'subtab-' + sub));
            });
        });

        $('#brandHome').addEventListener('click', (e) => {
            e.preventDefault();
            $$('.nav-btn')[0].click();
        });
    }

    function updateApiBadge() {
        const el = $('#activeKeyBadge');
        if (state.activeApiKey) {
            el.textContent = state.activeKeyLabel + ' (' + state.activeApiKey.slice(0, 11) + '...)';
        } else {
            el.textContent = 'Free Web Tier';
        }
    }

    async function runAudit(url) {
        const errBox = $('#scanError');
        errBox.classList.add('hidden');
        $('#scanLoading').classList.remove('hidden');
        $('#scanSubmitBtn').disabled = true;

        try {
            const deepCheck = $('#deepCheckInput').checked;
            const result = await apiFetch('/api/v1/audits', {
                method: 'POST',
                body: JSON.stringify({ url, deepCheck })
            });
            renderAuditResult(result);
            loadRecentAudits();
            if (state.activeApiKey) {
                loadApiKeys();
            }
        } catch (err) {
            errBox.textContent = err.message;
            errBox.classList.remove('hidden');
        } finally {
            $('#scanLoading').classList.add('hidden');
            $('#scanSubmitBtn').disabled = false;
        }
    }

    function renderAuditResult(audit) {
        state.currentAudit = audit;
        $('#resultDashboard').classList.remove('hidden');

        // Score ring animation
        const circumference = 2 * Math.PI * 56;
        const offset = circumference - (audit.score / 100) * circumference;
        const ring = $('#scoreRingCircle');
        ring.style.strokeDasharray = circumference.toFixed(2);
        ring.style.strokeDashoffset = offset.toFixed(2);
        ring.style.stroke = audit.score >= 88 ? '#10b981' : (audit.score >= 70 ? '#22d3ee' : (audit.score >= 50 ? '#f59e0b' : '#f43f5e'));

        $('#scoreNumber').textContent = audit.score;
        $('#scoreGrade').textContent = 'Grade ' + audit.grade;
        $('#resultDomain').textContent = audit.domain;
        $('#resultFinalUrl').textContent = audit.finalUrl;

        // Diff banner
        const diffEl = $('#diffBanner');
        if (audit.diffFromPrevious) {
            const d = audit.diffFromPrevious;
            const sign = d.scoreDelta > 0 ? '+' : '';
            const bits = [`Score ${sign}${d.scoreDelta} pts vs previous audit`];
            if (d.addedTrackers && d.addedTrackers.length) {
                bits.push('Added trackers: ' + d.addedTrackers.join(', '));
            }
            if (d.removedTrackers && d.removedTrackers.length) {
                bits.push('Removed trackers: ' + d.removedTrackers.join(', '));
            }
            if (d.newlyMissingHeaders && d.newlyMissingHeaders.length) {
                bits.push('Regressed headers: ' + d.newlyMissingHeaders.join(', '));
            }
            diffEl.innerHTML = '<strong>Baseline Diff Detected:</strong> ' + esc(bits.join(' • '));
            diffEl.classList.remove('hidden');
        } else {
            diffEl.classList.add('hidden');
        }

        // Metadata chips
        const tls = audit.tls || {};
        const chips = [
            'HTTP ' + audit.httpStatus,
            tls.protocol || 'No TLS',
            tls.daysRemaining !== null && tls.daysRemaining !== undefined ? ('Cert: ' + tls.daysRemaining + 'd left') : 'No Cert',
            audit.trackers.length + ' tracker(s)',
            audit.durationMs + ' ms'
        ];
        $('#metaChips').innerHTML = chips.map((c) => `<span class="meta-chip">${esc(c)}</span>`).join('');

        // Breakdown bars
        const b = audit.breakdown;
        const rows = [
            { name: 'TLS & Transport', val: b.tlsScore, max: b.tlsMax },
            { name: 'Security Headers', val: b.headersScore, max: b.headersMax },
            { name: 'Privacy & Trackers', val: b.privacyScore, max: b.privacyMax },
            { name: 'DOM & Supply Chain', val: b.supplyChainScore, max: b.supplyChainMax }
        ];
        $('#categoryBars').innerHTML = rows.map((r) => {
            const pct = Math.round((r.val / r.max) * 100);
            return `<div>
                <div class="bar-item-head"><span>${esc(r.name)}</span><span>${r.val} / ${r.max}</span></div>
                <div class="bar-track"><div class="bar-fill" style="width:${pct}%"></div></div>
            </div>`;
        }).join('');

        // Report link & badge
        $('#downloadReportBtn').href = '/api/v1/audits/' + encodeURIComponent(audit.id) + '/report';
        const badgeUrl = window.location.origin + '/badge/' + encodeURIComponent(audit.domain) + '.svg';
        $('#badgePreview').innerHTML = `<img src="/badge/${encodeURIComponent(audit.domain)}.svg?ts=${Date.now()}" alt="TrustAudit Badge">`;
        $('#badgeEmbedCode').textContent = `[![TrustAudit](${badgeUrl})](${window.location.origin})`;

        renderHeadersTab(audit.headers || []);
        renderTlsTab(tls, audit.redirectChain || []);
        renderPrivacyTab(audit);
        renderRemediationTab(audit.remediations || {});
    }

    function renderHeadersTab(headers) {
        $('#subtab-headers').innerHTML = `<div class="checks-grid">` + headers.map((h) => `
            <div class="check-tile">
                <div class="check-head">
                    <span class="check-name">${esc(h.name)}</span>
                    <span class="status-pill status-${esc(h.status)}">${esc(h.status)} (${h.earned}/${h.weight})</span>
                </div>
                ${h.value ? `<div class="check-val">${esc(h.value)}</div>` : ''}
                <div class="check-rec">${esc(h.recommendation)}</div>
            </div>
        `).join('') + `</div>`;
    }

    function renderTlsTab(tls, redirects) {
        const sans = (tls.subjectAltNames || []).slice(0, 8).map((s) => `<span class="meta-chip">${esc(s)}</span>`).join('');
        $('#subtab-tls').innerHTML = `
            <div class="checks-grid">
                <div class="check-tile">
                    <div class="check-head">
                        <span class="check-name">Connection Protocol</span>
                        <span class="status-pill ${tls.httpsActive ? 'status-PASS' : 'status-FAIL'}">${tls.httpsActive ? 'HTTPS ACTIVE' : 'PLAIN HTTP'}</span>
                    </div>
                    <div class="check-val">Protocol: ${esc(tls.protocol || '-')}</div>
                    <div class="check-val">Cipher: ${esc(tls.cipherSuite || '-')}</div>
                </div>
                <div class="check-tile">
                    <div class="check-head">
                        <span class="check-name">Certificate Validity</span>
                        <span class="status-pill ${tls.validNow ? 'status-PASS' : 'status-FAIL'}">${tls.validNow ? 'VALID' : 'INVALID'}</span>
                    </div>
                    <div class="check-val">Days Remaining: ${tls.daysRemaining !== null && tls.daysRemaining !== undefined ? esc(tls.daysRemaining) : '-'}</div>
                    <div class="check-val">Expires: ${esc(fmtDate(tls.validTo))}</div>
                </div>
                <div class="check-tile">
                    <div class="check-head"><span class="check-name">Certificate Issuer &amp; Subject</span></div>
                    <div class="check-val"><strong>Issuer:</strong> ${esc(tls.issuer || '-')}</div>
                    <div class="check-val"><strong>Subject:</strong> ${esc(tls.subject || '-')}</div>
                </div>
                <div class="check-tile">
                    <div class="check-head"><span class="check-name">Redirect Chain (${Math.max(0, redirects.length - 1)} hop(s))</span></div>
                    <div class="check-val">${redirects.map((r) => esc(r)).join('<br>')}</div>
                </div>
            </div>
            ${sans ? `<div style="margin-top:14px"><div class="muted" style="margin-bottom:6px">Subject Alternative Names</div><div class="chip-row">${sans}</div></div>` : ''}
        `;
    }

    function renderPrivacyTab(audit) {
        const sc = audit.supplyChain || {};
        const ps = audit.privacySignals || {};
        const trackers = audit.trackers || [];
        const cookies = audit.cookies || [];

        const trackerHtml = trackers.length
            ? `<div class="checks-grid">` + trackers.map((t) => `
                <div class="check-tile">
                    <div class="check-head">
                        <span class="check-name">${esc(t.vendor)}</span>
                        <span class="status-pill status-${esc(t.riskLevel)}">${esc(t.riskLevel)}</span>
                    </div>
                    <div class="check-val">Category: ${esc(t.category)}</div>
                    <div class="check-val">${esc(t.evidenceUrl)}</div>
                </div>`).join('') + `</div>`
            : `<p class="muted">No known third-party tracking pixels or analytics scripts detected.</p>`;

        const cookieHtml = cookies.length
            ? `<div class="table-wrap" style="margin-top:10px"><table class="data-table"><thead><tr><th>Cookie</th><th>Secure</th><th>HttpOnly</th><th>SameSite</th><th>Assessment</th></tr></thead><tbody>`
                + cookies.map((c) => `<tr><td><code>${esc(c.name)}</code></td><td>${c.secure ? 'Yes' : 'No'}</td><td>${c.httpOnly ? 'Yes' : 'No'}</td><td>${esc(c.sameSite)}</td><td>${esc(c.risk)}</td></tr>`).join('')
                + `</tbody></table></div>`
            : `<p class="muted" style="margin-top:8px">No Set-Cookie headers were emitted on the landing response.</p>`;

        $('#subtab-privacy').innerHTML = `
            <div class="checks-grid" style="margin-bottom:16px">
                <div class="check-tile">
                    <div class="check-head"><span class="check-name">Privacy &amp; Disclosure Signals</span></div>
                    <div class="check-val">Privacy Policy Link: ${ps.privacyPolicyLinkFound ? 'Found (' + esc(ps.privacyPolicyUrl) + ')' : 'Not detected'}</div>
                    <div class="check-val">Consent Banner / CMP: ${ps.consentBannerDetected ? 'Detected' : 'Not detected'}</div>
                    <div class="check-val">robots.txt: ${ps.robotsTxtPresent ? 'Present' : 'Absent'} &bull; security.txt: ${ps.securityTxtPresent ? 'Present' : 'Absent'}</div>
                </div>
                <div class="check-tile">
                    <div class="check-head"><span class="check-name">DOM &amp; Supply Chain Hygiene</span></div>
                    <div class="check-val">Scripts: ${sc.totalScripts || 0} total (${sc.externalScripts || 0} external, ${sc.externalScriptsWithSri || 0} with SRI)</div>
                    <div class="check-val">Third-Party Domains: ${(sc.thirdPartyDomains || []).length}</div>
                    <div class="check-val">Mixed Content (HTTP on HTTPS): ${sc.mixedContentAssets || 0}</div>
                </div>
            </div>
            <h4 style="margin:0 0 10px">Detected Trackers (${trackers.length})</h4>
            ${trackerHtml}
            <h4 style="margin:18px 0 6px">Response Cookies (${cookies.length})</h4>
            ${cookieHtml}
        `;
    }

    function renderRemediationTab(remediations) {
        const platforms = [
            { id: 'nginx', label: 'Nginx' },
            { id: 'apache', label: 'Apache (.htaccess)' },
            { id: 'cloudflare', label: 'Cloudflare Worker' },
            { id: 'springBoot', label: 'Java 8 / Spring Security' }
        ];
        const code = remediations[state.activeRemedy] || '';
        $('#subtab-remediation').innerHTML = `
            <div class="remedy-tabs">
                ${platforms.map((p) => `<button type="button" class="remedy-btn ${p.id === state.activeRemedy ? 'active' : ''}" data-remedy="${p.id}">${esc(p.label)}</button>`).join('')}
                <button type="button" class="btn btn-secondary btn-sm" id="copyRemedyBtn">Copy Config</button>
            </div>
            <pre class="code-pre" id="remedyCodeBlock">${esc(code)}</pre>
        `;

        $$('.remedy-btn').forEach((b) => {
            b.addEventListener('click', () => {
                state.activeRemedy = b.dataset.remedy;
                renderRemediationTab(remediations);
            });
        });

        $('#copyRemedyBtn').addEventListener('click', () => {
            navigator.clipboard.writeText(remediations[state.activeRemedy] || '');
            $('#copyRemedyBtn').textContent = 'Copied!';
            setTimeout(() => { $('#copyRemedyBtn').textContent = 'Copy Config'; }, 1500);
        });
    }

    async function loadRecentAudits() {
        try {
            const audits = await apiFetch('/api/v1/audits?limit=12');
            const tbody = $('#recentAuditsBody');
            if (!audits.length) {
                tbody.innerHTML = '<tr><td colspan="7" class="muted center-cell">No audits yet. Scan any domain above to get started!</td></tr>';
                return;
            }
            tbody.innerHTML = audits.map((a) => `
                <tr class="clickable" data-audit-id="${esc(a.id)}">
                    <td><strong>${esc(a.domain)}</strong></td>
                    <td>${a.score}/100</td>
                    <td><span class="status-pill ${a.score >= 88 ? 'status-PASS' : (a.score >= 70 ? 'status-LOW' : 'status-WARN')}">${esc(a.grade)}</span></td>
                    <td>${(a.trackers || []).length}</td>
                    <td>${a.tls && a.tls.daysRemaining !== null && a.tls.daysRemaining !== undefined ? a.tls.daysRemaining + 'd' : '-'}</td>
                    <td>${a.durationMs} ms</td>
                    <td>${esc(fmtDate(a.createdAt))}</td>
                </tr>
            `).join('');

            $$('#recentAuditsBody tr.clickable').forEach((tr) => {
                tr.addEventListener('click', async () => {
                    const audit = await apiFetch('/api/v1/audits/' + encodeURIComponent(tr.dataset.auditId));
                    renderAuditResult(audit);
                    window.scrollTo({ top: 180, behavior: 'smooth' });
                });
            });
        } catch (err) {
            $('#recentAuditsBody').innerHTML = `<tr><td colspan="7" class="muted center-cell">${esc(err.message)}</td></tr>`;
        }
    }

    async function loadWatches() {
        const watches = await apiFetch('/api/v1/watches');
        const tbody = $('#watchesBody');
        if (!watches.length) {
            tbody.innerHTML = '<tr><td colspan="7" class="muted center-cell">No monitored domains yet.</td></tr>';
            return;
        }
        tbody.innerHTML = watches.map((w) => `
            <tr>
                <td><strong>${esc(w.domain)}</strong></td>
                <td>${w.lastScore !== null && w.lastScore !== undefined ? `${w.lastScore}/100 (${esc(w.lastGrade)})` : 'Pending'}</td>
                <td>${w.lastTrackerCount !== null && w.lastTrackerCount !== undefined ? w.lastTrackerCount : '-'}</td>
                <td>${w.lastTlsDays !== null && w.lastTlsDays !== undefined ? w.lastTlsDays + 'd' : '-'}</td>
                <td>&lt; ${w.alertThreshold}</td>
                <td><code>${esc(w.webhookUrl || 'Default / Log')}</code></td>
                <td><button type="button" class="btn btn-danger btn-sm del-watch-btn" data-id="${esc(w.id)}">Remove</button></td>
            </tr>
        `).join('');

        $$('.del-watch-btn').forEach((btn) => {
            btn.addEventListener('click', async () => {
                await apiFetch('/api/v1/watches/' + encodeURIComponent(btn.dataset.id), { method: 'DELETE' });
                loadWatches();
            });
        });
    }

    async function loadWebhookEvents() {
        const events = await apiFetch('/api/v1/webhooks/events?limit=20');
        const tbody = $('#webhookEventsBody');
        if (!events.length) {
            tbody.innerHTML = '<tr><td colspan="5" class="muted center-cell">No webhook events logged yet.</td></tr>';
            return;
        }
        tbody.innerHTML = events.map((e) => `
            <tr>
                <td>${esc(fmtDate(e.createdAt))}</td>
                <td><code>${esc(e.eventType)}</code></td>
                <td>${esc(e.domain)}</td>
                <td><span class="status-pill ${e.delivered ? 'status-PASS' : 'status-WARN'}">${e.delivered ? ('HTTP ' + e.httpStatus) : 'Logged'}</span></td>
                <td>${esc(e.summary)}</td>
            </tr>
        `).join('');
    }

    async function loadApiKeys() {
        const keys = await apiFetch('/api/v1/keys');
        const tbody = $('#apiKeysBody');
        if (!keys.length) {
            tbody.innerHTML = '<tr><td colspan="5" class="muted center-cell">No API keys generated yet. Click a tier button above to issue one.</td></tr>';
            return;
        }
        tbody.innerHTML = keys.map((k) => `
            <tr>
                <td><code>${esc(k.apiKey)}</code></td>
                <td><span class="status-pill ${k.tier === 'PRO' ? 'status-PASS' : 'status-LOW'}">${esc(k.tier)}</span></td>
                <td>${k.requestsToday} / ${k.dailyLimit}</td>
                <td>${esc(fmtDate(k.createdAt))}</td>
                <td><button type="button" class="btn btn-secondary btn-sm use-key-btn" data-key="${esc(k.apiKey)}" data-tier="${esc(k.tier)}">Use Key</button></td>
            </tr>
        `).join('');

        $$('.use-key-btn').forEach((btn) => {
            btn.addEventListener('click', () => {
                state.activeApiKey = btn.dataset.key;
                state.activeKeyLabel = btn.dataset.tier + ' Key';
                localStorage.setItem('trustaudit_api_key', state.activeApiKey);
                localStorage.setItem('trustaudit_api_label', state.activeKeyLabel);
                updateApiBadge();
            });
        });
    }

    async function loadN8nInfo() {
        const info = await apiFetch('/api/v1/n8n/info');
        state.n8nInfo = info;
        $('#n8nEndpointHints').textContent =
            'Sweep Endpoint: POST ' + info.runDueEndpoint + '\n' +
            'Live Audit API: POST ' + info.auditEndpoint + '\n' +
            'Webhook Tester: POST ' + info.webhookTestEndpoint;

        const blueprint = {
            name: 'TrustAudit Scheduled Compliance & SSL Monitor',
            nodes: [
                {
                    parameters: { rule: { interval: [{ field: 'hours', hoursInterval: 24 }] } },
                    name: 'Daily Compliance Schedule',
                    type: 'n8n-nodes-base.scheduleTrigger',
                    typeVersion: 1.2,
                    position: [240, 300]
                },
                {
                    parameters: { method: 'POST', url: info.runDueEndpoint },
                    name: 'Run TrustAudit Watch Sweep',
                    type: 'n8n-nodes-base.httpRequest',
                    typeVersion: 4.2,
                    position: [480, 300]
                },
                {
                    parameters: {
                        conditions: {
                            number: [{ value1: '={{ $json.alertsTriggered }}', operation: 'larger', value2: 0 }]
                        }
                    },
                    name: 'Any Compliance Alerts?',
                    type: 'n8n-nodes-base.if',
                    typeVersion: 2,
                    position: [720, 300]
                }
            ],
            connections: {
                'Daily Compliance Schedule': { main: [[{ node: 'Run TrustAudit Watch Sweep', type: 'main', index: 0 }]] },
                'Run TrustAudit Watch Sweep': { main: [[{ node: 'Any Compliance Alerts?', type: 'main', index: 0 }]] }
            }
        };
        $('#n8nBlueprintPreview').textContent = JSON.stringify(blueprint, null, 2);
    }

    function initForms() {
        $('#auditForm').addEventListener('submit', (e) => {
            e.preventDefault();
            const url = $('#urlInput').value.trim();
            if (url) runAudit(url);
        });

        $$('.preset-chip').forEach((chip) => {
            chip.addEventListener('click', () => {
                $('#urlInput').value = chip.dataset.url;
                runAudit(chip.dataset.url);
            });
        });

        $('#copyJsonBtn').addEventListener('click', () => {
            if (!state.currentAudit) return;
            navigator.clipboard.writeText(JSON.stringify(state.currentAudit, null, 2));
            $('#copyJsonBtn').textContent = 'Copied!';
            setTimeout(() => { $('#copyJsonBtn').textContent = 'Copy JSON'; }, 1500);
        });

        $('#copyBadgeBtn').addEventListener('click', () => {
            navigator.clipboard.writeText($('#badgeEmbedCode').textContent);
            $('#copyBadgeBtn').textContent = 'Copied!';
            setTimeout(() => { $('#copyBadgeBtn').textContent = 'Copy Markdown'; }, 1500);
        });

        $('#addToWatchBtn').addEventListener('click', async () => {
            if (!state.currentAudit) return;
            await apiFetch('/api/v1/watches', {
                method: 'POST',
                body: JSON.stringify({
                    url: state.currentAudit.finalUrl,
                    intervalMinutes: 1440,
                    alertThreshold: Math.max(50, state.currentAudit.score - 5)
                })
            });
            $$('.nav-btn')[1].click();
        });

        $('#refreshHistoryBtn').addEventListener('click', loadRecentAudits);
        $('#refreshWatchesBtn').addEventListener('click', loadWatches);
        $('#refreshEventsBtn').addEventListener('click', loadWebhookEvents);

        $('#watchForm').addEventListener('submit', async (e) => {
            e.preventDefault();
            const msg = $('#watchMessage');
            msg.className = 'alert hidden';
            try {
                await apiFetch('/api/v1/watches', {
                    method: 'POST',
                    body: JSON.stringify({
                        url: $('#watchUrlInput').value,
                        intervalMinutes: Number($('#watchIntervalInput').value),
                        alertThreshold: Number($('#watchThresholdInput').value),
                        webhookUrl: $('#watchWebhookInput').value || null
                    })
                });
                msg.textContent = 'Watch target registered!';
                msg.className = 'alert alert-ok';
                $('#watchForm').reset();
                $('#watchIntervalInput').value = 1440;
                $('#watchThresholdInput').value = 80;
                loadWatches();
            } catch (err) {
                msg.textContent = err.message;
                msg.className = 'alert alert-error';
            }
        });

        $('#runDueBtn').addEventListener('click', async () => {
            $('#sweepOutput').textContent = 'Running live watch sweep...';
            try {
                const res = await apiFetch('/api/v1/watches/run-due?force=true', { method: 'POST' });
                $('#sweepOutput').textContent = JSON.stringify(res, null, 2);
                loadWatches();
                loadWebhookEvents();
                loadRecentAudits();
            } catch (err) {
                $('#sweepOutput').textContent = 'Error: ' + err.message;
            }
        });

        $('#testWebhookForm').addEventListener('submit', async (e) => {
            e.preventDefault();
            try {
                const res = await apiFetch('/api/v1/webhooks/test', {
                    method: 'POST',
                    body: JSON.stringify({
                        webhookUrl: $('#testWebhookUrl').value,
                        domain: $('#testWebhookDomain').value
                    })
                });
                $('#testWebhookResult').textContent = JSON.stringify(res, null, 2);
            } catch (err) {
                $('#testWebhookResult').textContent = 'Error: ' + err.message;
            }
        });

        $('#copyN8nBlueprintBtn').addEventListener('click', () => {
            navigator.clipboard.writeText($('#n8nBlueprintPreview').textContent);
            $('#copyN8nBlueprintBtn').textContent = 'Copied!';
            setTimeout(() => { $('#copyN8nBlueprintBtn').textContent = 'Copy Scheduled Monitor JSON'; }, 1500);
        });

        $$('.generate-key-btn').forEach((btn) => {
            btn.addEventListener('click', async () => {
                const tier = btn.dataset.tier;
                const key = await apiFetch('/api/v1/keys', {
                    method: 'POST',
                    body: JSON.stringify({ label: tier + ' Web Key', tier })
                });
                state.activeApiKey = key.apiKey;
                state.activeKeyLabel = key.tier + ' Key';
                localStorage.setItem('trustaudit_api_key', state.activeApiKey);
                localStorage.setItem('trustaudit_api_label', state.activeKeyLabel);
                updateApiBadge();
                loadApiKeys();
            });
        });

        $('#clearKeyBtn').addEventListener('click', () => {
            state.activeApiKey = '';
            state.activeKeyLabel = 'Free Web Tier';
            localStorage.removeItem('trustaudit_api_key');
            localStorage.removeItem('trustaudit_api_label');
            updateApiBadge();
        });

        $('#apiDocsSnippet').textContent = [
            '# 1. Run live website compliance audit',
            `curl -X POST ${window.location.origin}/api/v1/audits \\`,
            '  -H "Content-Type: application/json" \\',
            '  -H "X-API-Key: ta_pro_your_key_here" \\',
            '  -d \'{"url":"https://stripe.com","deepCheck":true}\'',
            '',
            '# 2. Embed live SVG trust badge',
            `${window.location.origin}/badge/stripe.com.svg`,
            '',
            '# 3. Trigger n8n scheduled drift sweep',
            `curl -X POST "${window.location.origin}/api/v1/watches/run-due?force=true"`
        ].join('\n');
    }

    initTheme();
    initNav();
    initForms();
    updateApiBadge();
    loadRecentAudits();
})();
