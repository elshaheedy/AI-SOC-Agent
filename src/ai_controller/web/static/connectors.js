/* Connector Hub: list, add, test and save connectors; preview alert parsing.
 *
 * All values that come from config or from upstream systems are rendered
 * with textContent only, never as HTML: tool descriptions and alert fields can be
 * attacker-controlled.
 */
class ConnectorsManager {
    constructor(controller) {
        this.controller = controller;
        this.connectors = [];
        this.templates = [];
        this.mappings = [];
        this.editingId = null;
        this.bound = false;
    }

    el(id) {
        return document.getElementById(id);
    }

    make(tag, className, text) {
        const node = document.createElement(tag);
        if (className) node.className = className;
        if (text !== undefined && text !== null) node.textContent = String(text);
        return node;
    }

    async call(url, options = {}) {
        const init = { ...options };
        if (init.body && typeof init.body !== 'string') {
            init.body = JSON.stringify(init.body);
            init.headers = { 'Content-Type': 'application/json', ...(init.headers || {}) };
        }
        return this.controller.api.request(url, init);
    }

    bind() {
        if (this.bound) return;
        this.bound = true;
        this.el('hub-refresh-btn')?.addEventListener('click', () => this.load());
        this.el('hub-template')?.addEventListener('change', () => this.applyTemplate());
        this.el('hub-test-btn')?.addEventListener('click', () => this.testDraft());
        this.el('hub-save-btn')?.addEventListener('click', () => this.saveDraft());
        this.el('hub-new-btn')?.addEventListener('click', () => this.newDraft());
        this.el('hub-preview-btn')?.addEventListener('click', () => this.preview());
        this.el('hub-list')?.addEventListener('click', (event) => {
            const button = event.target.closest('[data-hub-action]');
            if (!button) return;
            const id = button.dataset.hubId;
            const action = button.dataset.hubAction;
            if (action === 'test') this.testSaved(id, button);
            if (action === 'edit') this.edit(id);
            if (action === 'delete') this.remove(id);
        });
    }

    setStatus(text, isError = false) {
        const status = this.el('hub-status');
        if (!status) return;
        status.hidden = !text;
        status.textContent = text || '';
        status.classList.toggle('error', Boolean(isError));
    }

    async load() {
        this.bind();
        this.setStatus('Loading connectors…');
        try {
            const [list, templates] = await Promise.all([
                this.call('/api/connectors'),
                this.templates.length ? Promise.resolve({ templates: this.templates }) : this.call('/api/connectors/templates'),
            ]);
            this.connectors = list.connectors || [];
            this.templates = templates.templates || [];
            this.setStatus('');
        } catch (error) {
            this.setStatus(`Could not load connectors: ${error.message}`, true);
            return;
        }
        this.renderTemplates();
        this.renderList();
        if (!this.el('hub-editor').value.trim()) this.applyTemplate();
    }

    renderTemplates() {
        const select = this.el('hub-template');
        if (!select || select.options.length) return;
        this.templates.forEach((template, index) => {
            const option = this.make('option', null, template.label);
            option.value = String(index);
            select.appendChild(option);
        });
    }

    applyTemplate() {
        const select = this.el('hub-template');
        const template = this.templates[Number(select?.value || 0)];
        if (!template) return;
        this.editingId = null;
        this.el('hub-editor-title').textContent = 'Add a connector';
        this.el('hub-template-help').textContent = template.help || '';
        this.el('hub-editor').value = JSON.stringify(template.entry, null, 2);
        this.clear('hub-result');
    }

    newDraft() {
        this.applyTemplate();
        this.renderList();
    }

    clear(id) {
        const node = this.el(id);
        while (node && node.firstChild) node.removeChild(node.firstChild);
        return node;
    }

    renderList() {
        const list = this.clear('hub-list');
        if (!list) return;
        if (!this.connectors.length) {
            list.appendChild(this.make('p', 'hub-help', 'No connectors yet. Pick a template on the right.'));
            return;
        }
        this.connectors.forEach((connector) => {
            const item = this.make('div', 'hub-item');
            if (connector.id === this.editingId) item.classList.add('selected');
            const head = this.make('div', 'hub-item-head');
            head.appendChild(this.make('span', 'hub-item-title', connector.name || connector.id));
            const badge = this.make('span', 'hub-badge', `${connector.kind} · ${connector.vendor}`);
            head.appendChild(badge);
            item.appendChild(head);
            const where = connector.base_url || connector.url || connector.command || connector.mcp_connector || '';
            const meta = [connector.id, connector.mode ? `mode ${connector.mode}` : '', where].filter(Boolean).join(' · ');
            item.appendChild(this.make('div', 'hub-item-meta', meta));
            if (connector.legacy) {
                item.appendChild(this.make('div', 'hub-item-meta', 'From the legacy settings page. Edit it there, or migrate with python -m src.core.connectors migrate.'));
            }
            (connector.problems || []).forEach((problem) => {
                item.appendChild(this.make('div', 'hub-badge fail', problem));
            });
            const result = this.make('div');
            result.dataset.hubResult = connector.id;
            const actions = this.make('div', 'hub-item-actions');
            actions.appendChild(this.actionButton('Test', 'test', connector.id));
            if (!connector.legacy) {
                actions.appendChild(this.actionButton('Edit', 'edit', connector.id));
                actions.appendChild(this.actionButton('Delete', 'delete', connector.id));
            }
            item.appendChild(actions);
            item.appendChild(result);
            list.appendChild(item);
        });
    }

    actionButton(label, action, id) {
        const button = this.make('button', 'btn btn-secondary btn-sm', label);
        button.type = 'button';
        button.dataset.hubAction = action;
        button.dataset.hubId = id;
        return button;
    }

    readDraft() {
        try {
            const value = JSON.parse(this.el('hub-editor').value);
            if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('Expected one JSON object');
            return value;
        } catch (error) {
            this.renderResult(this.el('hub-result'), { ok: false, steps: [{ name: 'read settings', ok: false, detail: `Not valid JSON: ${error.message}` }] });
            return null;
        }
    }

    async testDraft() {
        const draft = this.readDraft();
        if (!draft) return;
        const target = this.el('hub-result');
        this.busy(target, 'Testing connection and schema…');
        try {
            const result = await this.call('/api/connectors/test', { method: 'POST', body: { connector: draft } });
            this.renderResult(target, result);
        } catch (error) {
            this.renderResult(target, { ok: false, steps: [{ name: 'test', ok: false, detail: error.message }] });
        }
    }

    async testSaved(id, button) {
        const target = document.querySelector(`[data-hub-result="${CSS.escape(id)}"]`);
        if (button) button.disabled = true;
        this.busy(target, 'Testing…');
        try {
            const result = await this.call('/api/connectors/test', { method: 'POST', body: { id } });
            this.renderResult(target, result);
        } catch (error) {
            this.renderResult(target, { ok: false, steps: [{ name: 'test', ok: false, detail: error.message }] });
        } finally {
            if (button) button.disabled = false;
        }
    }

    async saveDraft() {
        const draft = this.readDraft();
        if (!draft) return;
        const id = String(draft.id || '').trim();
        if (!id) {
            this.renderResult(this.el('hub-result'), { ok: false, steps: [{ name: 'save', ok: false, detail: 'Set an id first.' }] });
            return;
        }
        try {
            await this.call(`/api/connectors/${encodeURIComponent(id)}`, { method: 'PUT', body: draft });
            this.editingId = id;
            if (window.toast) window.toast.success(`Saved ${id}. The MCP server reloads with it.`);
            await this.load();
            this.edit(id);
        } catch (error) {
            this.renderResult(this.el('hub-result'), { ok: false, steps: [{ name: 'save', ok: false, detail: error.message }] });
        }
    }

    edit(id) {
        const connector = this.connectors.find((item) => item.id === id);
        if (!connector) return;
        const entry = { ...connector };
        delete entry.problems;
        delete entry.legacy;
        this.editingId = id;
        this.el('hub-editor-title').textContent = `Edit ${id}`;
        this.el('hub-template-help').textContent = 'Masked secrets keep their stored value. Replace one to change it.';
        this.el('hub-editor').value = JSON.stringify(entry, null, 2);
        this.clear('hub-result');
        this.renderList();
    }

    async remove(id) {
        if (!window.confirm(`Delete connector ${id}? Its tools disappear from the agent.`)) return;
        try {
            await this.call(`/api/connectors/${encodeURIComponent(id)}`, { method: 'DELETE' });
            if (this.editingId === id) this.newDraft();
            await this.load();
        } catch (error) {
            this.setStatus(`Could not delete ${id}: ${error.message}`, true);
        }
    }

    busy(target, text) {
        if (!target) return;
        while (target.firstChild) target.removeChild(target.firstChild);
        target.appendChild(this.make('p', 'hub-help', text));
    }

    renderResult(target, result) {
        if (!target) return;
        while (target.firstChild) target.removeChild(target.firstChild);
        const head = this.make('div', 'hub-row');
        head.appendChild(this.make('span', `hub-badge ${result.ok ? 'ok' : 'fail'}`, result.ok ? 'Passed' : 'Failed'));
        if (result.version) head.appendChild(this.make('span', 'hub-item-meta', `version ${result.version}`));
        if (result.auth_user) head.appendChild(this.make('span', 'hub-item-meta', `as ${result.auth_user}`));
        target.appendChild(head);

        const steps = this.make('ul', 'hub-steps');
        (result.steps || []).forEach((step) => {
            const state = step.skipped ? 'skip' : (step.ok ? 'ok' : 'fail');
            const row = this.make('li', `hub-step ${state}`);
            row.appendChild(this.make('span', 'mark', step.skipped ? '–' : (step.ok ? '✓' : '✗')));
            const body = this.make('span');
            body.appendChild(this.make('span', null, step.name));
            if (step.detail) body.appendChild(this.make('div', 'detail', step.detail));
            row.appendChild(body);
            row.appendChild(this.make('span', 'ms', step.latency_ms != null ? `${step.latency_ms} ms` : ''));
            steps.appendChild(row);
        });
        target.appendChild(steps);

        if ((result.warnings || []).length) {
            const list = this.make('ul', 'hub-warnings');
            result.warnings.forEach((warning) => list.appendChild(this.make('li', null, warning)));
            target.appendChild(list);
        }

        const schema = result.schema || {};
        if (Array.isArray(schema.tools) && schema.tools.length) {
            const table = this.make('table', 'hub-table');
            const header = this.make('tr');
            ['Tool', 'Runs', 'Description'].forEach((label) => header.appendChild(this.make('th', null, label)));
            table.appendChild(header);
            schema.tools.forEach((tool) => {
                const row = this.make('tr');
                row.appendChild(this.make('td', null, tool.name));
                const runs = this.make('td');
                runs.appendChild(this.make('span', `hub-badge ${tool.read_only ? 'ok' : 'warn'}`, tool.read_only ? 'directly' : 'after approval'));
                row.appendChild(runs);
                row.appendChild(this.make('td', null, tool.description || ''));
                table.appendChild(row);
            });
            target.appendChild(table);
            target.appendChild(this.make('p', 'hub-untrusted', 'Tool names and descriptions come from the server and are shown as text only.'));
        } else {
            const facts = Object.entries(schema).filter(([, value]) => value !== null && typeof value !== 'object');
            if (facts.length) {
                const table = this.make('table', 'hub-table');
                facts.forEach(([key, value]) => {
                    const row = this.make('tr');
                    row.appendChild(this.make('th', null, key));
                    row.appendChild(this.make('td', null, value));
                    table.appendChild(row);
                });
                target.appendChild(table);
            }
        }
    }

    async preview() {
        const sample = this.el('hub-sample').value;
        const target = this.el('hub-preview');
        if (!sample.trim()) {
            this.busy(target, 'Paste a sample alert first.');
            return;
        }
        this.busy(target, 'Parsing…');
        let data;
        try {
            data = await this.call('/api/normalize/preview', {
                method: 'POST',
                body: { sample, mapping: this.el('hub-mapping').value || null },
            });
        } catch (error) {
            this.busy(target, `Could not parse: ${error.message}`);
            return;
        }
        this.renderMappings(data.mappings || []);
        this.clear('hub-preview');
        if (data.format === 'text') {
            target.appendChild(this.make('p', 'hub-help', data.message || 'Plain text.'));
            target.appendChild(this.entityTable(data.text_entities || []));
            return;
        }
        if (data.count > data.shown) {
            target.appendChild(this.make('p', 'hub-help', `Showing ${data.shown} of ${data.count} alerts.`));
        }
        (data.results || []).forEach((result, index) => {
            const card = this.make('div', 'hub-item');
            if (!result.ok) {
                card.appendChild(this.make('span', 'hub-badge fail', result.error));
                target.appendChild(card);
                return;
            }
            const alert = result.alert;
            const report = alert.parse_report || {};
            const head = this.make('div', 'hub-item-head');
            head.appendChild(this.make('span', 'hub-item-title', `${index + 1}. ${alert.title || '(no title)'}`));
            head.appendChild(this.make('span', 'hub-badge', `${report.mapping_id} · ${report.detected_by}`));
            card.appendChild(head);
            const coverage = Math.round((report.coverage || 0) * 100);
            card.appendChild(this.make('div', 'hub-item-meta', `Core fields found: ${coverage}%`));
            const bar = this.make('div', 'hub-coverage');
            const fill = this.make('span');
            fill.style.width = `${coverage}%`;
            bar.appendChild(fill);
            card.appendChild(bar);

            const table = this.make('table', 'hub-table');
            const rows = [
                ['id', alert.id], ['time', `${alert.time || '—'} (${alert.time_quality})`],
                ['severity', `${alert.severity} (${alert.severity_id})`], ['status', alert.status],
                ['rule', alert.rule ? [alert.rule.name, alert.rule.id].filter(Boolean).join(' · ') : '—'],
                ['MITRE ATT&CK', (alert.mitre || []).map((m) => m.technique_id || m.id || '').filter(Boolean).join(', ') || '—'],
                ['risk score', alert.risk_score ?? '—'],
            ];
            rows.forEach(([label, value]) => {
                const row = this.make('tr');
                row.appendChild(this.make('th', null, label));
                const cell = this.make('td', null, value);
                const source = (report.mapped || {})[label] || (report.fallbacks || {})[label];
                if (source) cell.title = `from ${source}`;
                row.appendChild(cell);
                table.appendChild(row);
            });
            card.appendChild(table);
            card.appendChild(this.entityTable(alert.entities || []));
            const notes = [];
            if ((report.missing || []).length) notes.push(`Missing: ${report.missing.join(', ')}`);
            (report.warnings || []).forEach((warning) => notes.push(warning));
            if ((report.unmapped_paths || []).length) notes.push(`Not used: ${report.unmapped_paths.slice(0, 12).join(', ')}${report.unmapped_paths.length > 12 ? '…' : ''}`);
            if (notes.length) {
                const list = this.make('ul', 'hub-warnings');
                notes.forEach((note) => list.appendChild(this.make('li', null, note)));
                card.appendChild(list);
            }
            target.appendChild(card);
        });
    }

    entityTable(entities) {
        const table = this.make('table', 'hub-table');
        const header = this.make('tr');
        ['Entity', 'Value', 'Role', 'From'].forEach((label) => header.appendChild(this.make('th', null, label)));
        table.appendChild(header);
        if (!entities.length) {
            const row = this.make('tr');
            const cell = this.make('td', null, 'No entities found');
            cell.colSpan = 4;
            row.appendChild(cell);
            table.appendChild(row);
        }
        entities.forEach((entity) => {
            const row = this.make('tr');
            [entity.type, entity.value, entity.role || '', entity.source || ''].forEach((value) => row.appendChild(this.make('td', null, value)));
            table.appendChild(row);
        });
        return table;
    }

    renderMappings(mappings) {
        const select = this.el('hub-mapping');
        if (!select || select.options.length > 1) return;
        mappings.forEach((id) => {
            const option = this.make('option', null, id);
            option.value = id;
            select.appendChild(option);
        });
    }
}
