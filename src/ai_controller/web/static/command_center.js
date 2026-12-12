/* Command Center: the alert queue. Each row is a case with its status and verdict. */
class CommandCenterManager {
    constructor(controller) {
        this.controller = controller;
        this.bound = false;
        this.filters = { status: '', verdict: '', q: '' };
        this.timer = null;
        this.searchTimer = null;
    }

    el(id) { return document.getElementById(id); }

    bind() {
        if (this.bound) return;
        this.bound = true;
        this.el('queue-refresh-btn')?.addEventListener('click', () => this.load());
        this.el('queue-pull-btn')?.addEventListener('click', () => this.pull());
        document.querySelectorAll('[data-queue-status]').forEach((pill) => {
            pill.addEventListener('click', () => {
                document.querySelectorAll('[data-queue-status]').forEach((p) => p.classList.toggle('active', p === pill));
                this.filters.status = pill.dataset.queueStatus;
                this.load();
            });
        });
        this.el('queue-verdict')?.addEventListener('change', (e) => { this.filters.verdict = e.target.value; this.load(); });
        this.el('queue-search')?.addEventListener('input', (e) => {
            clearTimeout(this.searchTimer);
            this.searchTimer = setTimeout(() => { this.filters.q = e.target.value.trim(); this.load(); }, 250);
        });
        this.el('queue-rows')?.addEventListener('click', (e) => {
            const row = e.target.closest('tr[data-case-id]');
            if (row) this.controller.openCase(row.dataset.caseId);
        });
        this.el('queue-rows')?.addEventListener('keydown', (e) => {
            const row = e.target.closest('tr[data-case-id]');
            if (row && (e.key === 'Enter' || e.key === ' ')) {
                e.preventDefault();
                this.controller.openCase(row.dataset.caseId);
            }
        });
        this.el('queue-questions-list')?.addEventListener('click', (e) => {
            const link = e.target.closest('[data-open-case]');
            if (link) this.controller.openCase(link.dataset.openCase);
        });
    }

    start() {
        this.stop();
        this.timer = setInterval(() => {
            if (this.controller.activeSection === 'queue' && !document.hidden) this.load({ quiet: true });
        }, 5000);
    }

    stop() {
        if (this.timer) clearInterval(this.timer);
        this.timer = null;
    }

    async load({ quiet = false } = {}) {
        this.bind();
        if (!this.timer) this.start();
        const params = new URLSearchParams({ limit: '200' });
        if (this.filters.status) params.set('status', this.filters.status);
        if (this.filters.verdict) params.set('verdict', this.filters.verdict);
        if (this.filters.q) params.set('q', this.filters.q);
        try {
            const [list, stats, questions] = await Promise.all([
                this.controller.api.request(`/api/cases?${params}`),
                this.controller.api.request('/api/cases/stats'),
                this.controller.api.request('/api/cases/questions'),
            ]);
            this.renderTiles(stats);
            this.renderQuestions(questions.questions || []);
            this.renderRows(list.cases || []);
            this.updateNavCount(questions.questions || []);
            const mode = this.el('queue-mode');
            if (mode) {
                mode.hidden = stats.response_mode !== 'verdict_only';
                mode.textContent = 'Verdicts only · no isolation or remediation';
            }
            if (!quiet) SOC.setStatus('queue-status', '');
        } catch (error) {
            SOC.setStatus('queue-status', `Could not load the queue: ${error.message}`, true);
        }
    }

    async refreshBadge() {
        try {
            const data = await this.controller.api.request('/api/cases/questions');
            this.updateNavCount(data.questions || []);
        } catch (_unused) { /* badge is optional */ }
    }

    updateNavCount(questions) {
        const badge = this.el('nav-queue-count');
        if (!badge) return;
        const cases = new Set(questions.map((q) => q.case_id));
        badge.hidden = cases.size === 0;
        badge.textContent = String(cases.size);
    }

    renderTiles(stats) {
        const box = SOC.clear(this.el('queue-tiles'));
        if (!box) return;
        const c = stats.counts || {};
        const v = stats.verdicts || {};
        box.appendChild(SOC.tile('Queued', c.queued || 0, 'waiting for the agent', 'queued'));
        box.appendChild(SOC.tile('Investigating', c.investigating || 0, 'agent working now', 'investigating'));
        box.appendChild(SOC.tile('Waiting on you', c.waiting_on_analyst || 0, 'agent asked a question', 'waiting'));
        box.appendChild(SOC.tile('Error', c.error || 0, 'failed after retries', 'error'));
        box.appendChild(SOC.tile('Completed', c.completed || 0, `${v.true_positive || 0} TP · ${v.false_positive || 0} FP`, 'completed'));
        const agreement = stats.analyst_agreement === null || stats.analyst_agreement === undefined
            ? null : `${Math.round(stats.analyst_agreement * 100)}%`;
        box.appendChild(SOC.tile('Analyst agreement', agreement, `${stats.reviewed || 0} verdicts reviewed`));
    }

    renderQuestions(questions) {
        const section = this.el('queue-questions');
        const list = SOC.clear(this.el('queue-questions-list'));
        if (!section || !list) return;
        section.hidden = questions.length === 0;
        questions.slice(0, 6).forEach((q) => {
            const row = SOC.make('div', 'soc-question-row');
            const link = SOC.make('button', 'soc-link', q.case_id);
            link.type = 'button';
            link.dataset.openCase = q.case_id;
            row.appendChild(link);
            row.appendChild(SOC.make('span', 'soc-question-text', q.question));
            row.appendChild(SOC.timeNode(q.at));
            list.appendChild(row);
        });
    }

    renderRows(cases) {
        const body = SOC.clear(this.el('queue-rows'));
        if (!body) return;
        this.el('queue-empty').hidden = cases.length > 0;
        cases.forEach((c) => {
            const tr = SOC.make('tr', `soc-row soc-row-${c.status}`);
            tr.dataset.caseId = c.id;
            tr.tabIndex = 0;
            tr.setAttribute('aria-label', `${c.id} ${c.title}`);

            const sev = SOC.make('td');
            sev.appendChild(SOC.severityChip(c.severity));
            tr.appendChild(sev);

            const alert = SOC.make('td', 'soc-alert-cell');
            alert.appendChild(SOC.make('div', 'soc-alert-title', c.title));
            const meta = SOC.make('div', 'soc-alert-meta');
            meta.appendChild(SOC.make('span', 'soc-case-id', c.id));
            if (c.alert_time) {
                meta.appendChild(document.createTextNode(' · '));
                meta.appendChild(SOC.timeNode(c.alert_time));
            }
            if (c.servicenow) meta.appendChild(SOC.make('span', 'soc-tag', c.servicenow));
            alert.appendChild(meta);
            tr.appendChild(alert);

            const ents = SOC.make('td', 'soc-entities');
            (c.entities || []).slice(0, 3).forEach((e) => {
                const chip = SOC.make('span', 'soc-entity', e.value);
                chip.title = e.type;
                ents.appendChild(chip);
            });
            if ((c.entities || []).length > 3) ents.appendChild(SOC.make('span', 'soc-muted', `+${c.entities.length - 3}`));
            tr.appendChild(ents);

            tr.appendChild(SOC.make('td', 'soc-source', c.source));

            const status = SOC.make('td', 'soc-status-cell');
            status.appendChild(SOC.statusChip(c.status, c.status_detail));
            const detail = c.status === 'error' ? c.error : c.status_detail;
            if (detail && c.status !== 'completed') status.appendChild(SOC.make('div', 'soc-status-detail', detail));
            tr.appendChild(status);

            const verdict = SOC.make('td');
            verdict.appendChild(SOC.verdictChip(c.verdict));
            tr.appendChild(verdict);

            const updated = SOC.make('td');
            updated.appendChild(SOC.timeNode(c.updated_at));
            tr.appendChild(updated);
            body.appendChild(tr);
        });
    }

    async pull() {
        const button = this.el('queue-pull-btn');
        if (button) button.disabled = true;
        try {
            const result = await this.controller.api.request('/api/cases/intake/pull', { method: 'POST' });
            const report = result.report || {};
            const ids = Object.keys(report);
            if (!ids.length) {
                SOC.setStatus('queue-status', 'No connector feeds the queue yet. In Connectors, set "intake": true on Splunk or Defender.');
            } else {
                const parts = ids.map((id) => (report[id].ok ? `${id}: ${report[id].created} new` : `${id}: ${report[id].error}`));
                SOC.setStatus('queue-status', parts.join(' · '), ids.some((id) => !report[id].ok));
            }
            await this.load({ quiet: true });
        } catch (error) {
            SOC.setStatus('queue-status', `Pull failed: ${error.message}`, true);
        } finally {
            if (button) button.disabled = false;
        }
    }
}
