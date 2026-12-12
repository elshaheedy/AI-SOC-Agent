/* Health page: heartbeats, circuit breakers, unresolved secrets, dead letters.
 * Everything is rendered with textContent; error text can echo upstream data.
 */
class HealthManager {
    constructor(controller) {
        this.controller = controller;
        this.bound = false;
    }

    el(id) { return document.getElementById(id); }

    make(tag, className, text) {
        const node = document.createElement(tag);
        if (className) node.className = className;
        if (text !== undefined && text !== null) node.textContent = String(text);
        return node;
    }

    clear(id) {
        const node = this.el(id);
        while (node && node.firstChild) node.removeChild(node.firstChild);
        return node;
    }

    async call(url, options = {}) {
        return this.controller.api.request(url, options);
    }

    bind() {
        if (this.bound) return;
        this.bound = true;
        this.el('health-refresh-btn')?.addEventListener('click', () => this.load());
        this.el('health-beat-btn')?.addEventListener('click', () => this.beat());
        this.el('health-dlq-filter')?.addEventListener('change', () => this.loadLetters());
        this.el('health-dlq')?.addEventListener('click', (event) => {
            const button = event.target.closest('[data-dlq-action]');
            if (button) this.act(button.dataset.dlqAction, button.dataset.dlqId, button);
        });
    }

    setStatus(text, isError = false) {
        const status = this.el('health-status');
        if (!status) return;
        status.hidden = !text;
        status.textContent = text || '';
        status.classList.toggle('error', Boolean(isError));
    }

    async load() {
        this.bind();
        try {
            const data = await this.call('/api/health');
            this.render(data);
            this.setStatus('');
        } catch (error) {
            this.setStatus(`Could not load health: ${error.message}`, true);
        }
        await this.loadLetters();
    }

    async beat() {
        const button = this.el('health-beat-btn');
        if (button) button.disabled = true;
        this.setStatus('Checking every connector…');
        try {
            await this.call('/api/health/heartbeat', { method: 'POST' });
            await this.load();
        } catch (error) {
            this.setStatus(`Check failed: ${error.message}`, true);
        } finally {
            if (button) button.disabled = false;
        }
    }

    when(epochSeconds) {
        if (!epochSeconds) return 'never';
        return new Date(epochSeconds * 1000).toLocaleString();
    }

    table(headers, rows) {
        const table = this.make('table', 'hub-table');
        const head = this.make('tr');
        headers.forEach((label) => head.appendChild(this.make('th', null, label)));
        table.appendChild(head);
        rows.forEach((cells) => {
            const row = this.make('tr');
            cells.forEach((cell) => {
                const td = this.make('td');
                if (cell instanceof Node) td.appendChild(cell); else td.textContent = cell == null ? '' : String(cell);
                row.appendChild(td);
            });
            table.appendChild(row);
        });
        return table;
    }

    badge(ok, yes, no) {
        return this.make('span', `hub-badge ${ok ? 'ok' : 'fail'}`, ok ? yes : no);
    }

    render(data) {
        const connectors = this.clear('health-connectors');
        const beats = Object.values(data.heartbeats || {});
        if (!beats.length) {
            const interval = data.heartbeat_interval_seconds;
            connectors.appendChild(this.make('p', 'hub-help', interval
                ? `No heartbeat yet. Connectors are checked every ${interval} s, or press Check connectors now.`
                : 'Heartbeats are off (health.heartbeat_seconds is 0). Press Check connectors now to run one.'));
        } else {
            connectors.appendChild(this.table(['Connector', 'State', 'Last check', 'Last OK', 'Details'], beats.map((beat) => [
                `${beat.connector} (${beat.kind})`,
                this.badge(beat.ok, 'up', `down ×${beat.consecutive_failures}`),
                this.when(beat.checked_at),
                this.when(beat.last_ok_at),
                beat.detail || '',
            ])));
        }

        const breakers = this.clear('health-breakers');
        const snaps = data.circuit_breakers || [];
        breakers.appendChild(snaps.length
            ? this.table(['Upstream', 'Breaker', 'Recent failures'], snaps.map((snap) => [
                snap.key, this.badge(snap.state === 'closed', 'closed', snap.state), snap.recent_failures,
            ]))
            : this.make('p', 'hub-help', 'No outbound calls yet.'));
        const refs = data.unresolved_secret_refs || [];
        breakers.appendChild(this.make('h4', null, 'Secret references'));
        breakers.appendChild(refs.length
            ? this.table(['Could not resolve'], refs.map((ref) => [ref]))
            : this.make('p', 'hub-help', 'Every secret reference resolved.'));
    }

    async loadLetters() {
        const filter = this.el('health-dlq-filter')?.value || 'open';
        const target = this.clear('health-dlq');
        let data;
        try {
            data = await this.call(`/api/dead-letters?status=${encodeURIComponent(filter)}`);
        } catch (error) {
            target.appendChild(this.make('p', 'hub-help', `Could not load failed work: ${error.message}`));
            return;
        }
        const counts = data.counts || {};
        target.appendChild(this.make('p', 'hub-help', `${counts.open || 0} open · ${counts.retried || 0} retried · ${counts.discarded || 0} discarded`));
        const letters = data.letters || [];
        if (!letters.length) {
            target.appendChild(this.make('p', 'hub-help', 'Nothing here.'));
            return;
        }
        target.appendChild(this.table(['What failed', 'Error', 'Failures', 'Last failed', ''], letters.map((letter) => {
            const what = `${(letter.payload && letter.payload.title) || letter.kind} · ${letter.source}`;
            const actions = this.make('div', 'hub-item-actions');
            if (letter.status === 'open') {
                actions.appendChild(this.button('Retry', 'retry', letter.id));
                actions.appendChild(this.button('Discard', 'discard', letter.id));
            } else {
                actions.appendChild(this.make('span', 'hub-badge', letter.status));
            }
            return [what, letter.error, letter.failures, new Date(letter.last_failed_at).toLocaleString(), actions];
        })));
    }

    button(label, action, id) {
        const button = this.make('button', 'btn btn-secondary btn-sm', label);
        button.type = 'button';
        button.dataset.dlqAction = action;
        button.dataset.dlqId = id;
        return button;
    }

    async act(action, id, button) {
        if (action === 'retry' && !window.confirm('Run this failed work again? It repeats the approved action.')) return;
        if (button) button.disabled = true;
        try {
            const result = await this.call(`/api/dead-letters/${encodeURIComponent(id)}/${action}`, { method: 'POST' });
            if (action === 'retry' && window.toast) {
                if (result.success) window.toast.success('Retried successfully.');
                else window.toast.show(`Still failing: ${(result.outcome && result.outcome.error) || 'unknown error'}`);
            }
        } catch (error) {
            this.setStatus(`${action} failed: ${error.message}`, true);
        }
        await this.load();
    }
}
