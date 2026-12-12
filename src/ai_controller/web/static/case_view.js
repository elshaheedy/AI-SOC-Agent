/* Case page: one alert's investigation — verdict, sessions, evidence, timeline, notes, questions. */
class CaseViewManager {
    constructor(controller) {
        this.controller = controller;
        this.bound = false;
        this.caseId = null;
        this.caseData = null;
        this.tab = 'overview';
        this.timer = null;
        this.openSessions = new Set();
        this.busy = false;
    }

    el(id) { return document.getElementById(id); }

    bind() {
        if (this.bound) return;
        this.bound = true;
        this.el('case-back-btn')?.addEventListener('click', () => this.controller.setActiveSection('queue'));
        this.el('case-rerun-btn')?.addEventListener('click', () => this.rerun());
        this.el('case-hunter-btn')?.addEventListener('click', () => this.controller.openHunterForCase(this.caseId));
        document.querySelectorAll('[data-case-tab]').forEach((tab) => {
            tab.addEventListener('click', () => this.showTab(tab.dataset.caseTab));
        });
        document.querySelectorAll('[data-case-verdict]').forEach((button) => {
            button.addEventListener('click', () => this.decide(button.dataset.caseVerdict));
        });
        this.el('case-note-form')?.addEventListener('submit', (e) => { e.preventDefault(); this.addNote(); });
        this.el('case-questions-list')?.addEventListener('click', (e) => {
            const quick = e.target.closest('[data-answer]');
            if (quick) this.answer(quick.dataset.questionId, quick.dataset.answer);
        });
        this.el('case-questions-list')?.addEventListener('submit', (e) => {
            e.preventDefault();
            const form = e.target.closest('form[data-question-id]');
            const input = form?.querySelector('textarea');
            if (form && input && input.value.trim()) this.answer(form.dataset.questionId, input.value.trim());
        });
        this.el('case-tab-sessions')?.addEventListener('click', (e) => {
            const toggle = e.target.closest('[data-session-toggle]');
            if (!toggle) return;
            const id = toggle.dataset.sessionToggle;
            if (this.openSessions.has(id)) this.openSessions.delete(id); else this.openSessions.add(id);
            this.renderSessions(this.caseData);
        });
    }

    async open(caseId) {
        this.bind();
        if (caseId !== this.caseId) {
            this.caseId = caseId;
            this.openSessions.clear();
            this.showTab('overview');
        }
        await this.load();
        this.stop();
        this.timer = setInterval(() => {
            if (this.controller.activeSection !== 'case' || document.hidden) return;
            const status = this.caseData?.status;
            if (status === 'queued' || status === 'investigating') this.load({ quiet: true });
        }, 4000);
    }

    stop() {
        if (this.timer) clearInterval(this.timer);
        this.timer = null;
    }

    async load({ quiet = false } = {}) {
        if (!this.caseId) return;
        try {
            const data = await this.controller.api.request(`/api/cases/${encodeURIComponent(this.caseId)}`);
            this.caseData = data.case;
            this.render();
            if (!quiet) SOC.setStatus('case-status', '');
        } catch (error) {
            SOC.setStatus('case-status', `Could not load ${this.caseId}: ${error.message}`, true);
        }
    }

    showTab(name) {
        this.tab = name;
        document.querySelectorAll('[data-case-tab]').forEach((t) => {
            const on = t.dataset.caseTab === name;
            t.classList.toggle('active', on);
            t.setAttribute('aria-selected', on ? 'true' : 'false');
        });
        ['overview', 'sessions', 'evidence', 'timeline', 'notes'].forEach((n) => {
            const panel = this.el(`case-tab-${n}`);
            if (panel) panel.hidden = n !== name;
        });
    }

    render() {
        const c = this.caseData;
        if (!c) return;
        this.el('case-title').textContent = c.title || c.id;
        const meta = SOC.clear(this.el('case-meta'));
        meta.appendChild(SOC.make('span', 'soc-case-id', c.id));
        meta.appendChild(document.createTextNode(' · '));
        meta.appendChild(SOC.severityChip(c.severity));
        meta.appendChild(document.createTextNode(` · ${c.source} alert ${c.alert_id} · opened `));
        meta.appendChild(SOC.timeNode(c.created_at, false));
        const chip = SOC.clear(this.el('case-status-chip'));
        chip.appendChild(SOC.statusChip(c.status, c.status_detail));
        if (c.status === 'investigating' || c.status === 'queued') {
            chip.appendChild(SOC.make('span', 'soc-status-detail', c.status_detail || ''));
        }
        this.el('case-rerun-btn').hidden = !['error', 'completed', 'waiting_on_analyst'].includes(c.status);
        this.el('case-count-sessions').textContent = (c.sessions || []).length || '';
        this.el('case-count-evidence').textContent = (c.evidence || []).length || '';
        this.el('case-count-notes').textContent = (c.notes || []).length || '';
        this.renderQuestions(c);
        this.renderVerdict(c);
        this.renderOverview(c);
        this.renderSessions(c);
        this.renderEvidence(c);
        this.renderTimeline(c);
        this.renderNotes(c);
        this.renderLinks(c);
    }

    renderQuestions(c) {
        const open = (c.questions || []).filter((q) => q.status === 'open');
        const section = this.el('case-questions');
        const list = SOC.clear(this.el('case-questions-list'));
        section.hidden = open.length === 0;
        open.forEach((q) => {
            const card = SOC.make('div', 'soc-question');
            const head = SOC.make('div', 'soc-question-head');
            head.appendChild(SOC.make('span', 'soc-question-text', q.question));
            head.appendChild(SOC.timeNode(q.at));
            card.appendChild(head);
            if ((q.options || []).length) {
                const quick = SOC.make('div', 'soc-question-options');
                q.options.forEach((opt) => {
                    const b = SOC.make('button', 'btn btn-secondary btn-sm', opt);
                    b.type = 'button';
                    b.dataset.answer = opt;
                    b.dataset.questionId = q.id;
                    quick.appendChild(b);
                });
                card.appendChild(quick);
            }
            const form = SOC.make('form', 'soc-form soc-answer-form');
            form.dataset.questionId = q.id;
            const input = SOC.make('textarea');
            input.rows = 2;
            input.maxLength = 2000;
            input.placeholder = 'Answer in your own words. The agent continues with your answer.';
            input.setAttribute('aria-label', 'Your answer');
            form.appendChild(input);
            const send = SOC.make('button', 'btn btn-primary btn-sm', 'Send answer');
            send.type = 'submit';
            form.appendChild(send);
            card.appendChild(form);
            list.appendChild(card);
        });
    }

    renderVerdict(c) {
        const box = SOC.clear(this.el('case-verdict'));
        const v = c.verdict;
        box.appendChild(SOC.make('h3', '', "Agent's verdict"));
        if (!v) {
            const waiting = {
                error: 'The investigation failed. See Sessions for the error, then investigate again.',
                waiting_on_analyst: 'No verdict yet. The agent needs your answer to continue.',
                queued: 'No verdict yet. The case is queued for the agent.',
            }[c.status] || 'No verdict yet. The agent is working on it.';
            box.appendChild(SOC.make('p', 'soc-muted', waiting));
            box.className = 'soc-card soc-verdict';
        } else {
            const info = SOC.VERDICT[v.label] || { label: v.display, cls: 'review' };
            box.className = `soc-card soc-verdict soc-verdict-card-${info.cls}`;
            box.appendChild(SOC.make('div', `soc-verdict-big soc-verdict-${info.cls}`, info.label));
            if (typeof v.confidence === 'number') {
                const pct = Math.round(v.confidence * 100);
                const bar = SOC.make('div', 'soc-confbar');
                bar.setAttribute('role', 'meter');
                bar.setAttribute('aria-valuenow', String(pct));
                bar.setAttribute('aria-valuemin', '0');
                bar.setAttribute('aria-valuemax', '100');
                bar.setAttribute('aria-label', 'Agent confidence');
                const fill = SOC.make('span');
                fill.style.width = `${pct}%`;
                bar.appendChild(fill);
                box.appendChild(bar);
                box.appendChild(SOC.make('div', 'soc-muted', `${pct}% confidence`));
            }
            if (v.summary) box.appendChild(SOC.make('p', 'soc-verdict-summary', v.summary));
            if ((v.reasons || []).length) {
                box.appendChild(SOC.make('h4', '', 'Why'));
                const ul = SOC.make('ul', 'soc-list');
                v.reasons.forEach((r) => ul.appendChild(SOC.make('li', '', r)));
                box.appendChild(ul);
            }
            if ((v.recommended_actions || []).length) {
                box.appendChild(SOC.make('h4', '', 'Recommended for your team'));
                box.appendChild(SOC.make('p', 'soc-muted soc-small', 'SamiGPT gives verdicts only. It does not run these.'));
                const ul = SOC.make('ul', 'soc-list');
                v.recommended_actions.forEach((r) => ul.appendChild(SOC.make('li', '', r)));
                box.appendChild(ul);
            }
        }
        const analyst = this.el('case-analyst-verdict');
        const a = c.analyst_verdict;
        analyst.hidden = !a;
        if (a) {
            analyst.textContent = `${a.by} ${a.action} the verdict as ${a.display} · ${SOC.localTime(a.at)}${a.comment ? ` — ${a.comment}` : ''}`;
        }
        document.querySelectorAll('[data-case-verdict]').forEach((b) => {
            b.classList.toggle('soc-selected', Boolean(a) && a.label === b.dataset.caseVerdict);
        });
    }

    renderOverview(c) {
        const panel = SOC.clear(this.el('case-tab-overview'));
        const alert = c.alert || {};
        const card = SOC.make('section', 'soc-card');
        card.appendChild(SOC.make('h3', '', 'Alert'));
        const dl = SOC.make('dl', 'soc-dl');
        const add = (k, v) => { if (v === undefined || v === null || v === '') return; dl.appendChild(SOC.make('dt', '', k)); dl.appendChild(SOC.make('dd', '', v)); };
        add('Title', alert.title);
        add('Description', alert.description);
        add('Rule', alert.rule && (alert.rule.name || alert.rule.id));
        add('Time', SOC.localTime(alert.time));
        add('Source', `${c.source}${c.connector_id ? ` (${c.connector_id})` : ''}`);
        add('Alert id', c.alert_id);
        card.appendChild(dl);
        panel.appendChild(card);

        const ents = c.entities || [];
        if (ents.length) {
            const ec = SOC.make('section', 'soc-card');
            ec.appendChild(SOC.make('h3', '', 'Entities'));
            const wrap = SOC.make('div', 'soc-entity-grid');
            ents.forEach((e) => {
                const item = SOC.make('div', 'soc-entity-item');
                item.appendChild(SOC.make('span', 'soc-entity-type', e.type));
                item.appendChild(SOC.make('span', 'soc-entity-value', e.value));
                if (e.role) item.appendChild(SOC.make('span', 'soc-muted soc-small', e.role));
                wrap.appendChild(item);
            });
            ec.appendChild(wrap);
            panel.appendChild(ec);
        }
        const mitre = c.mitre || alert.mitre || [];
        if (mitre.length) {
            const mc = SOC.make('section', 'soc-card');
            mc.appendChild(SOC.make('h3', '', 'MITRE ATT&CK'));
            const wrap = SOC.make('div', 'soc-chip-row');
            mitre.forEach((m) => wrap.appendChild(SOC.make('span', 'soc-tag', `${m.technique_id}${m.tactic ? ` · ${m.tactic}` : ''}`)));
            mc.appendChild(wrap);
            panel.appendChild(mc);
        }
        panel.appendChild(SOC.make('p', 'soc-muted soc-small', 'Alert text comes from the monitored system and may be attacker-controlled.'));
    }

    renderSessions(c) {
        const panel = SOC.clear(this.el('case-tab-sessions'));
        const sessions = (c.sessions || []).slice().reverse();
        if (!sessions.length) {
            panel.appendChild(SOC.make('p', 'soc-empty', 'No agent sessions yet.'));
            return;
        }
        sessions.forEach((s) => {
            const card = SOC.make('section', `soc-card soc-session soc-session-${s.status}`);
            const head = SOC.make('button', 'soc-session-head');
            head.type = 'button';
            head.dataset.sessionToggle = s.id;
            head.setAttribute('aria-expanded', this.openSessions.has(s.id) ? 'true' : 'false');
            head.appendChild(SOC.make('strong', '', s.id));
            head.appendChild(SOC.make('span', `soc-session-status`, s.status));
            head.appendChild(SOC.make('span', 'soc-muted', SOC.localTime(s.started_at)));
            head.appendChild(SOC.make('span', 'soc-muted', duration(s.started_at, s.ended_at)));
            head.appendChild(SOC.make('span', 'soc-muted', `${s.tool_calls || 0} tool calls`));
            if (s.tokens && s.tokens.total_tokens) head.appendChild(SOC.make('span', 'soc-muted', `${s.tokens.total_tokens.toLocaleString()} tokens`));
            if (typeof s.cost_usd === 'number') head.appendChild(SOC.make('span', 'soc-muted', `$${s.cost_usd.toFixed(4)}`));
            card.appendChild(head);
            if (s.error) card.appendChild(SOC.make('p', 'soc-error-text', s.error));
            if (s.summary) card.appendChild(SOC.make('p', 'soc-session-summary', s.summary));
            if (this.openSessions.has(s.id)) {
                const steps = SOC.make('ol', 'soc-trace');
                (s.trace || []).forEach((step) => {
                    const li = SOC.make('li', `soc-trace-${step.kind || 'step'}`);
                    if (step.kind === 'tool' || step.kind === 'tool_call') {
                        li.appendChild(SOC.make('div', 'soc-trace-tool', `${step.name || 'tool'}`));
                        if (step.arguments) li.appendChild(SOC.make('pre', 'soc-pre', step.arguments));
                        if (step.result) li.appendChild(SOC.make('pre', 'soc-pre soc-pre-result', step.result));
                    } else {
                        li.appendChild(SOC.make('div', 'soc-trace-text', step.text || step.label || step.kind || ''));
                    }
                    steps.appendChild(li);
                });
                if (!(s.trace || []).length) steps.appendChild(SOC.make('li', 'soc-muted', 'No steps recorded.'));
                card.appendChild(steps);
            }
            panel.appendChild(card);
        });
    }

    renderEvidence(c) {
        const panel = SOC.clear(this.el('case-tab-evidence'));
        const items = c.evidence || [];
        if (!items.length) {
            panel.appendChild(SOC.make('p', 'soc-empty', 'No evidence recorded yet.'));
            return;
        }
        const table = SOC.make('table', 'soc-table');
        const head = SOC.make('tr');
        ['', 'Kind', 'Finding', 'Source', 'Session', 'Added'].forEach((h) => head.appendChild(SOC.make('th', '', h)));
        const thead = SOC.make('thead');
        thead.appendChild(head);
        table.appendChild(thead);
        const body = SOC.make('tbody');
        items.forEach((e) => {
            const tr = SOC.make('tr');
            const rel = SOC.make('td');
            if (e.relevance) {
                const mark = SOC.make('span', `soc-rel soc-rel-${e.relevance}`, e.relevance === 'supports' ? '▲' : (e.relevance === 'refutes' ? '▼' : '•'));
                mark.title = e.relevance === 'supports' ? 'Supports the alert' : (e.relevance === 'refutes' ? 'Points to benign' : 'Context');
                rel.appendChild(mark);
            }
            tr.appendChild(rel);
            tr.appendChild(SOC.make('td', 'soc-tag-cell', e.kind));
            const finding = SOC.make('td');
            finding.appendChild(SOC.make('div', 'soc-evidence-title', e.title));
            if (e.value) {
                const details = SOC.make('details');
                details.appendChild(SOC.make('summary', '', 'Details'));
                details.appendChild(SOC.make('pre', 'soc-pre', e.value));
                finding.appendChild(details);
            }
            tr.appendChild(finding);
            tr.appendChild(SOC.make('td', '', e.source || ''));
            tr.appendChild(SOC.make('td', '', e.session_id || (e.added_by !== 'agent' ? e.added_by : '')));
            const at = SOC.make('td');
            at.appendChild(SOC.timeNode(e.at));
            tr.appendChild(at);
            body.appendChild(tr);
        });
        table.appendChild(body);
        panel.appendChild(table);
    }

    renderTimeline(c) {
        const panel = SOC.clear(this.el('case-tab-timeline'));
        const list = SOC.make('ol', 'soc-timeline');
        (c.timeline || []).slice().reverse().forEach((t) => {
            const li = SOC.make('li', `soc-tl soc-tl-${t.kind}`);
            li.appendChild(SOC.make('span', 'soc-tl-time', SOC.localTime(t.at)));
            li.appendChild(SOC.make('span', 'soc-tl-text', t.text));
            li.appendChild(SOC.make('span', 'soc-tl-actor', t.actor));
            list.appendChild(li);
        });
        panel.appendChild(list);
    }

    renderNotes(c) {
        const list = SOC.clear(this.el('case-notes-list'));
        (c.notes || []).forEach((n) => {
            const card = SOC.make('div', 'soc-note');
            const head = SOC.make('div', 'soc-note-head');
            head.appendChild(SOC.make('strong', '', n.author));
            head.appendChild(SOC.make('span', 'soc-muted', SOC.localTime(n.at)));
            card.appendChild(head);
            card.appendChild(SOC.make('p', 'soc-note-text', n.text));
            list.appendChild(card);
        });
        if (!(c.notes || []).length) list.appendChild(SOC.make('p', 'soc-empty', 'No notes yet.'));
    }

    renderLinks(c) {
        const box = SOC.clear(this.el('case-links'));
        box.appendChild(SOC.make('h3', '', 'Linked'));
        const sn = (c.external || {}).servicenow;
        if (sn && sn.url && /^https:\/\//.test(sn.url)) {
            const a = SOC.make('a', 'soc-link', `ServiceNow ${sn.number || 'ticket'}`);
            a.href = sn.url;
            a.target = '_blank';
            a.rel = 'noopener noreferrer';
            box.appendChild(a);
        } else {
            box.appendChild(SOC.make('p', 'soc-muted', 'No ServiceNow ticket. One opens automatically for true positives when ServiceNow is connected.'));
        }
        const web = (c.alert && c.alert.raw && typeof c.alert.raw.alertWebUrl === 'string') ? c.alert.raw.alertWebUrl : null;
        if (web && /^https:\/\/security\.microsoft\.com\//.test(web)) {
            const a = SOC.make('a', 'soc-link soc-block', 'Open in Microsoft Defender');
            a.href = web;
            a.target = '_blank';
            a.rel = 'noopener noreferrer';
            box.appendChild(a);
        }
    }

    async decide(verdict) {
        if (this.busy || !this.caseId) return;
        this.busy = true;
        const comment = this.el('case-verdict-comment').value.trim();
        try {
            const result = await SOC.send(this.controller, `/api/cases/${encodeURIComponent(this.caseId)}/verdict`, { verdict, comment: comment || null });
            this.caseData = result.case;
            this.el('case-verdict-comment').value = '';
            this.render();
            SOC.setStatus('case-status', `Saved: ${SOC.VERDICT[verdict].label}. The case is completed.`);
        } catch (error) {
            SOC.setStatus('case-status', `Could not save the verdict: ${error.message}`, true);
        } finally {
            this.busy = false;
        }
    }

    async answer(questionId, text) {
        if (this.busy) return;
        this.busy = true;
        try {
            const result = await SOC.send(this.controller, `/api/cases/${encodeURIComponent(this.caseId)}/questions/${encodeURIComponent(questionId)}`, { answer: text });
            this.caseData = result.case;
            this.render();
            SOC.setStatus('case-status', 'Answer sent. The agent continues the investigation.');
        } catch (error) {
            SOC.setStatus('case-status', `Could not send the answer: ${error.message}`, true);
        } finally {
            this.busy = false;
        }
    }

    async addNote() {
        const input = this.el('case-note-text');
        const text = input.value.trim();
        if (!text) return;
        try {
            await SOC.send(this.controller, `/api/cases/${encodeURIComponent(this.caseId)}/notes`, { text });
            input.value = '';
            await this.load({ quiet: true });
        } catch (error) {
            SOC.setStatus('case-status', `Could not add the note: ${error.message}`, true);
        }
    }

    async rerun() {
        try {
            const result = await SOC.send(this.controller, `/api/cases/${encodeURIComponent(this.caseId)}/investigate`);
            this.caseData = result.case;
            this.render();
            SOC.setStatus('case-status', 'Queued. The agent will start a new session shortly.');
        } catch (error) {
            SOC.setStatus('case-status', error.message, true);
        }
    }
}

function duration(start, end) {
    const a = start ? new Date(start).getTime() : NaN;
    const b = end ? new Date(end).getTime() : Date.now();
    if (Number.isNaN(a)) return '';
    const s = Math.max(0, Math.round((b - a) / 1000));
    if (s < 60) return `${s}s`;
    const m = Math.floor(s / 60);
    return `${m}m ${s % 60}s`;
}
