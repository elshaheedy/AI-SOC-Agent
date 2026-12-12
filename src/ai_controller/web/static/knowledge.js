/* Knowledge: facts about the environment. The agent proposes, analysts approve. */
class KnowledgeManager {
    constructor(controller) {
        this.controller = controller;
        this.bound = false;
        this.status = '';
        this.q = '';
        this.labels = {};
        this.searchTimer = null;
    }

    el(id) { return document.getElementById(id); }

    bind() {
        if (this.bound) return;
        this.bound = true;
        this.el('knowledge-refresh-btn')?.addEventListener('click', () => this.load());
        this.el('knowledge-form')?.addEventListener('submit', (e) => { e.preventDefault(); this.add(); });
        document.querySelectorAll('[data-knowledge-status]').forEach((pill) => {
            pill.addEventListener('click', () => {
                document.querySelectorAll('[data-knowledge-status]').forEach((p) => p.classList.toggle('active', p === pill));
                this.status = pill.dataset.knowledgeStatus;
                this.load();
            });
        });
        this.el('knowledge-search')?.addEventListener('input', (e) => {
            clearTimeout(this.searchTimer);
            this.searchTimer = setTimeout(() => { this.q = e.target.value.trim(); this.load(); }, 250);
        });
        this.el('knowledge-rows')?.addEventListener('click', (e) => {
            const button = e.target.closest('[data-fact-action]');
            if (button) this.act(button.dataset.factId, button.dataset.factAction);
        });
        this.el('nav-knowledge') && this.refreshCount();
    }

    async refreshCount() {
        try {
            const data = await this.controller.api.request('/api/knowledge?status=proposed');
            const badge = this.el('nav-knowledge-count');
            const n = (data.counts || {}).proposed || 0;
            if (badge) { badge.hidden = n === 0; badge.textContent = String(n); }
        } catch (_unused) { /* badge is optional */ }
    }

    async load() {
        this.bind();
        const params = new URLSearchParams();
        if (this.status) params.set('status', this.status);
        if (this.q) params.set('q', this.q);
        try {
            const data = await this.controller.api.request(`/api/knowledge?${params}`);
            this.labels = data.about_labels || {};
            this.fillAbout(data.about || []);
            this.renderTiles(data);
            this.renderRows(data.facts || []);
            const badge = this.el('nav-knowledge-count');
            const n = (data.counts || {}).proposed || 0;
            if (badge) { badge.hidden = n === 0; badge.textContent = String(n); }
            SOC.setStatus('knowledge-status', '');
        } catch (error) {
            SOC.setStatus('knowledge-status', `Could not load knowledge: ${error.message}`, true);
        }
    }

    fillAbout(about) {
        const select = this.el('knowledge-about');
        if (!select || select.options.length) return;
        about.forEach((a) => {
            const opt = SOC.make('option', '', this.labels[a] || a);
            opt.value = a;
            select.appendChild(opt);
        });
    }

    renderTiles(data) {
        const box = SOC.clear(this.el('knowledge-tiles'));
        const c = data.counts || {};
        box.appendChild(SOC.tile('Approved facts', c.approved || 0, 'used in investigations', 'completed'));
        box.appendChild(SOC.tile('Waiting for review', c.proposed || 0, 'proposed by the agent', 'waiting'));
        box.appendChild(SOC.tile('Times used', data.total_uses || 0, 'facts added to agent prompts'));
    }

    renderRows(facts) {
        const body = SOC.clear(this.el('knowledge-rows'));
        this.el('knowledge-empty').hidden = facts.length > 0;
        facts.forEach((f) => {
            const tr = SOC.make('tr', `soc-fact soc-fact-${f.status}`);
            tr.appendChild(SOC.make('td', '', this.labels[f.about] || f.about));
            const fact = SOC.make('td', 'soc-fact-text');
            fact.appendChild(SOC.make('div', '', f.fact));
            if (f.status !== 'approved') fact.appendChild(SOC.make('span', `soc-tag soc-tag-${f.status}`, f.status === 'proposed' ? 'waiting for review' : f.status));
            tr.appendChild(fact);
            const source = SOC.make('td');
            source.appendChild(SOC.make('div', '', f.source === 'agent' ? 'Agent' : f.created_by));
            if ((f.cases || []).length) source.appendChild(SOC.make('div', 'soc-muted soc-small', f.cases.slice(-2).join(', ')));
            tr.appendChild(source);
            const added = SOC.make('td');
            added.appendChild(SOC.timeNode(f.created_at));
            tr.appendChild(added);
            tr.appendChild(SOC.make('td', '', String(f.uses || 0)));
            const actions = SOC.make('td', 'soc-actions');
            const button = (label, action, cls = 'btn-secondary') => {
                const b = SOC.make('button', `btn btn-sm ${cls}`, label);
                b.type = 'button';
                b.dataset.factId = f.id;
                b.dataset.factAction = action;
                actions.appendChild(b);
            };
            if (f.status === 'proposed') { button('Approve', 'approved', 'btn-primary'); button('Reject', 'rejected'); }
            if (f.status === 'approved') { button('Edit', 'edit'); button('Retire', 'retired'); }
            if (f.status === 'rejected' || f.status === 'retired') { button('Restore', 'approved'); button('Delete', 'delete', 'btn-danger'); }
            tr.appendChild(actions);
            body.appendChild(tr);
        });
    }

    editInline(id) {
        const button = this.el('knowledge-rows').querySelector(`[data-fact-id="${CSS.escape(id)}"]`);
        const row = button?.closest('tr');
        if (!row) return;
        const cell = row.querySelector('.soc-fact-text');
        const current = cell.querySelector('div')?.textContent || '';
        SOC.clear(cell);
        const input = SOC.make('input', 'soc-inline-input');
        input.type = 'text';
        input.maxLength = 500;
        input.value = current;
        input.dataset.editId = id;
        input.setAttribute('aria-label', 'Edit fact');
        input.addEventListener('keydown', (e) => {
            if (e.key === 'Enter') { e.preventDefault(); this.act(id, 'save'); }
            if (e.key === 'Escape') { e.preventDefault(); this.act(id, 'cancel'); }
        });
        cell.appendChild(input);
        const actions = SOC.clear(row.querySelector('.soc-actions'));
        [['Save', 'save', 'btn-primary'], ['Cancel', 'cancel', 'btn-secondary']].forEach(([label, action, cls]) => {
            const b = SOC.make('button', `btn btn-sm ${cls}`, label);
            b.type = 'button';
            b.dataset.factId = id;
            b.dataset.factAction = action;
            actions.appendChild(b);
        });
        input.focus();
    }

    async add() {
        const about = this.el('knowledge-about').value;
        const input = this.el('knowledge-fact');
        const fact = input.value.trim();
        if (!fact) return;
        try {
            await SOC.send(this.controller, '/api/knowledge', { about, fact });
            input.value = '';
            SOC.setStatus('knowledge-status', 'Fact added. The agent uses it from the next investigation.');
            await this.load();
        } catch (error) {
            SOC.setStatus('knowledge-status', error.message, true);
        }
    }

    async act(id, action) {
        try {
            if (action === 'delete') {
                const button = this.el('knowledge-rows').querySelector(`[data-fact-id="${CSS.escape(id)}"][data-fact-action="delete"]`);
                if (button && !button.dataset.armed) {
                    button.dataset.armed = '1';
                    button.textContent = 'Click again to delete';
                    setTimeout(() => { if (button.isConnected) { delete button.dataset.armed; button.textContent = 'Delete'; } }, 4000);
                    return;
                }
                await SOC.send(this.controller, `/api/knowledge/${encodeURIComponent(id)}`, undefined, 'DELETE');
            } else if (action === 'edit') {
                this.editInline(id);
                return;
            } else if (action === 'save') {
                const row = this.el('knowledge-rows').querySelector(`input[data-edit-id="${CSS.escape(id)}"]`);
                const fact = row ? row.value.trim() : '';
                if (!fact) return;
                await SOC.send(this.controller, `/api/knowledge/${encodeURIComponent(id)}`, { fact }, 'PATCH');
            } else if (action === 'cancel') {
                // just re-render below
            } else {
                await SOC.send(this.controller, `/api/knowledge/${encodeURIComponent(id)}`, { status: action }, 'PATCH');
            }
            await this.load();
        } catch (error) {
            SOC.setStatus('knowledge-status', error.message, true);
        }
    }
}
