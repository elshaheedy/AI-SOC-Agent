/* Shared helpers for the Command Center, Case, Hunter and Knowledge pages.
 *
 * Everything is built with createElement + textContent. Alert fields, agent
 * output and tool results can carry attacker-controlled text, so nothing from
 * the API is ever parsed as HTML.
 */
const SOC = (() => {
    const STATUS = {
        queued: { label: 'Queued', cls: 'queued' },
        investigating: { label: 'Investigating', cls: 'investigating' },
        waiting_on_analyst: { label: 'Waiting on you', cls: 'waiting' },
        error: { label: 'Error', cls: 'error' },
        completed: { label: 'Completed', cls: 'completed' },
    };
    const VERDICT = {
        true_positive: { label: 'True positive', short: 'TP', cls: 'tp' },
        false_positive: { label: 'False positive', short: 'FP', cls: 'fp' },
        benign_true_positive: { label: 'Benign', short: 'BTP', cls: 'btp' },
        needs_review: { label: 'Needs review', short: '?', cls: 'review' },
    };
    const SEVERITY_ORDER = ['critical', 'fatal', 'high', 'medium', 'low', 'informational', 'unknown'];

    function make(tag, className, text) {
        const node = document.createElement(tag);
        if (className) node.className = className;
        if (text !== undefined && text !== null && text !== '') node.textContent = String(text);
        return node;
    }

    function clear(node) {
        while (node && node.firstChild) node.removeChild(node.firstChild);
        return node;
    }

    function statusChip(status, detail) {
        const info = STATUS[status] || { label: status || 'Unknown', cls: 'queued' };
        const chip = make('span', `soc-status soc-status-${info.cls}`);
        chip.appendChild(make('span', 'soc-dot'));
        chip.appendChild(document.createTextNode(info.label));
        if (detail) chip.title = detail;
        return chip;
    }

    function verdictChip(verdict) {
        if (!verdict || !verdict.label) return make('span', 'soc-muted', '—');
        const info = VERDICT[verdict.label] || { label: verdict.label, cls: 'review' };
        const wrap = make('span', 'soc-verdict-cell');
        wrap.appendChild(make('span', `soc-verdict-chip soc-verdict-${info.cls}`, info.label));
        if (typeof verdict.confidence === 'number') {
            wrap.appendChild(make('span', 'soc-conf', `${Math.round(verdict.confidence * 100)}%`));
        }
        if (verdict.by === 'analyst') {
            const tick = make('span', 'soc-reviewed', '✓');
            tick.title = 'Reviewed by an analyst';
            wrap.appendChild(tick);
        }
        return wrap;
    }

    function severityChip(severity) {
        const sev = (severity || 'unknown').toLowerCase();
        const chip = make('span', `soc-sev soc-sev-${sev}`, sev === 'informational' ? 'info' : sev);
        return chip;
    }

    function parseTime(value) {
        if (!value) return null;
        const date = new Date(value);
        return Number.isNaN(date.getTime()) ? null : date;
    }

    function localTime(value, withDate = true) {
        const date = parseTime(value);
        if (!date) return '';
        const opts = withDate
            ? { year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' }
            : { hour: '2-digit', minute: '2-digit' };
        return date.toLocaleString(undefined, opts);
    }

    function relativeTime(value) {
        const date = parseTime(value);
        if (!date) return '';
        const seconds = Math.round((Date.now() - date.getTime()) / 1000);
        if (seconds < 45) return 'just now';
        const minutes = Math.round(seconds / 60);
        if (minutes < 60) return `${minutes} min ago`;
        const hours = Math.round(minutes / 60);
        if (hours < 24) return `${hours} h ago`;
        const days = Math.round(hours / 24);
        if (days < 7) return `${days} d ago`;
        return localTime(value);
    }

    function timeNode(value, relative = true) {
        const node = make('time', 'soc-time', relative ? relativeTime(value) : localTime(value));
        if (value) {
            node.dateTime = value;
            node.title = localTime(value);
        }
        return node;
    }

    function dayBucket(value) {
        const date = parseTime(value);
        if (!date) return 'Earlier';
        const start = new Date();
        start.setHours(0, 0, 0, 0);
        const diff = (start.getTime() - date.getTime()) / 86400000;
        if (date >= start) return 'Today';
        if (diff <= 1) return 'Yesterday';
        if (diff <= 7) return 'This week';
        return 'Earlier';
    }

    function setStatus(id, text, isError = false) {
        const node = document.getElementById(id);
        if (!node) return;
        node.hidden = !text;
        node.textContent = text || '';
        node.classList.toggle('error', Boolean(isError));
    }

    function tile(label, value, hint, cls) {
        const node = make('div', `soc-tile${cls ? ` soc-tile-${cls}` : ''}`);
        node.appendChild(make('div', 'soc-tile-value', value === null || value === undefined ? '—' : value));
        node.appendChild(make('div', 'soc-tile-label', label));
        if (hint) node.appendChild(make('div', 'soc-tile-hint', hint));
        return node;
    }

    function send(controller, url, body, method = 'POST') {
        const options = { method, headers: { 'Content-Type': 'application/json' } };
        if (body !== undefined) options.body = JSON.stringify(body);
        return controller.api.request(url, options);
    }

    return {
        send,
        STATUS, VERDICT, SEVERITY_ORDER, make, clear, statusChip, verdictChip, severityChip,
        localTime, relativeTime, timeNode, dayBucket, setStatus, tile,
    };
})();
