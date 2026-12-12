/* Hunter: saved conversations with the investigation assistant. Times show in the analyst's local time. */
class HunterManager {
    constructor(controller) {
        this.controller = controller;
        this.bound = false;
        this.conversations = [];
        this.activeId = null;
        this.active = null;
        this.poll = null;
        this.filter = '';
        this.sending = false;
    }

    el(id) { return document.getElementById(id); }

    bind() {
        if (this.bound) return;
        this.bound = true;
        this.el('hunter-new-btn')?.addEventListener('click', () => this.create());
        this.el('hunter-form')?.addEventListener('submit', (e) => { e.preventDefault(); this.send(); });
        this.el('hunter-input')?.addEventListener('keydown', (e) => {
            if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); this.send(); }
        });
        this.el('hunter-search')?.addEventListener('input', (e) => { this.filter = e.target.value.trim().toLowerCase(); this.renderList(); });
        this.el('hunter-archived')?.addEventListener('change', () => this.loadList());
        this.el('hunter-conversations')?.addEventListener('click', (e) => {
            const item = e.target.closest('[data-conv-id]');
            if (item) this.select(item.dataset.convId);
        });
        this.el('hunter-rename-btn')?.addEventListener('click', () => this.rename());
        this.el('hunter-archive-btn')?.addEventListener('click', () => this.toggleArchive());
        this.el('hunter-messages')?.addEventListener('click', (e) => {
            const link = e.target.closest('[data-open-case]');
            if (link) this.controller.openCase(link.dataset.openCase);
        });
        this.el('hunter-needs-you-list')?.addEventListener('click', (e) => {
            const link = e.target.closest('[data-open-case]');
            if (link) this.controller.openCase(link.dataset.openCase);
        });
    }

    async load() {
        this.bind();
        await this.loadList();
        await this.loadNeedsYou();
        if (this.activeId) await this.select(this.activeId, { keepScroll: true });
        else this.renderEmpty();
    }

    async loadList() {
        const archived = this.el('hunter-archived')?.checked ? 'true' : 'false';
        try {
            const data = await this.controller.api.request(`/api/hunter/conversations?archived=${archived}`);
            this.conversations = data.conversations || [];
            this.renderList();
        } catch (error) {
            this.toast(`Could not load conversations: ${error.message}`);
        }
    }

    async loadNeedsYou() {
        try {
            const data = await this.controller.api.request('/api/cases/questions');
            const box = this.el('hunter-needs-you');
            const list = SOC.clear(this.el('hunter-needs-you-list'));
            const questions = data.questions || [];
            box.hidden = questions.length === 0;
            questions.slice(0, 5).forEach((q) => {
                const row = SOC.make('div', 'soc-question-row soc-question-compact');
                const link = SOC.make('button', 'soc-link', q.case_id);
                link.type = 'button';
                link.dataset.openCase = q.case_id;
                row.appendChild(link);
                row.appendChild(SOC.make('span', 'soc-question-text', q.question));
                list.appendChild(row);
            });
        } catch (_unused) {
            /* optional panel */
        }
    }

    renderList() {
        const box = SOC.clear(this.el('hunter-conversations'));
        const rows = this.conversations.filter((c) => !this.filter
            || (c.title || '').toLowerCase().includes(this.filter)
            || (c.last_message || '').toLowerCase().includes(this.filter)
            || (c.case_id || '').toLowerCase().includes(this.filter));
        if (!rows.length) {
            box.appendChild(SOC.make('p', 'soc-empty', this.filter ? 'No conversation matches.' : 'No conversations yet. Press New to start one.'));
            return;
        }
        let bucket = null;
        rows.forEach((c) => {
            const b = SOC.dayBucket(c.updated_at);
            if (b !== bucket) {
                bucket = b;
                box.appendChild(SOC.make('div', 'soc-day', b));
            }
            const item = SOC.make('button', `soc-conv${c.id === this.activeId ? ' active' : ''}`);
            item.type = 'button';
            item.dataset.convId = c.id;
            const top = SOC.make('div', 'soc-conv-top');
            top.appendChild(SOC.make('span', 'soc-conv-title', c.title));
            top.appendChild(SOC.make('span', 'soc-conv-time', (b === 'Today' || b === 'Yesterday') ? SOC.localTime(c.updated_at, false) : new Date(c.updated_at).toLocaleDateString(undefined, { month: 'short', day: 'numeric' })));
            item.appendChild(top);
            const bottom = SOC.make('div', 'soc-conv-bottom');
            if (c.case_id) bottom.appendChild(SOC.make('span', 'soc-tag', c.case_id));
            if (c.pending) bottom.appendChild(SOC.make('span', 'soc-tag soc-tag-live', 'answering…'));
            bottom.appendChild(SOC.make('span', 'soc-conv-last', c.last_message || 'No messages yet'));
            item.appendChild(bottom);
            box.appendChild(item);
        });
    }

    renderEmpty() {
        this.el('hunter-title').textContent = 'Start a conversation';
        this.el('hunter-subtitle').textContent = 'Ask about an alert, a host, a user, or a hunt. Conversations are saved with dates and times.';
        this.el('hunter-rename-btn').hidden = true;
        this.el('hunter-archive-btn').hidden = true;
        const box = SOC.clear(this.el('hunter-messages'));
        const hints = SOC.make('div', 'soc-hunter-hints');
        hints.appendChild(SOC.make('p', 'soc-muted', 'Try:'));
        ['Which hosts ran encoded PowerShell in the last 24 hours?',
            'Summarize today\'s true positives for the shift handover.',
            'Write a Defender KQL hunt for new local admin accounts.'].forEach((text) => {
            const b = SOC.make('button', 'soc-hint', text);
            b.type = 'button';
            b.addEventListener('click', async () => {
                await this.create();
                this.el('hunter-input').value = text;
                this.el('hunter-input').focus();
            });
            hints.appendChild(b);
        });
        box.appendChild(hints);
    }

    async create(caseId = null) {
        try {
            const body = caseId ? { case_id: caseId, title: `About ${caseId}` } : {};
            const data = await SOC.send(this.controller, '/api/hunter/conversations', body);
            this.activeId = data.conversation.id;
            await this.loadList();
            await this.select(this.activeId);
            this.el('hunter-input')?.focus();
            return data.conversation;
        } catch (error) {
            this.toast(`Could not start a conversation: ${error.message}`);
            return null;
        }
    }

    async openForCase(caseId) {
        this.bind();
        await this.loadList();
        const existing = this.conversations.find((c) => c.case_id === caseId);
        if (existing) {
            this.activeId = existing.id;
            await this.select(existing.id);
        } else {
            await this.create(caseId);
        }
        await this.loadNeedsYou();
    }

    async select(id, { keepScroll = false } = {}) {
        this.activeId = id;
        try {
            const data = await this.controller.api.request(`/api/hunter/conversations/${encodeURIComponent(id)}`);
            this.active = data.conversation;
            this.renderConversation(keepScroll);
            document.querySelectorAll('.soc-conv').forEach((n) => n.classList.toggle('active', n.dataset.convId === id));
            const pending = (this.active.messages || []).some((m) => m.status === 'pending');
            this.setPolling(pending);
        } catch (error) {
            this.toast(`Could not open the conversation: ${error.message}`);
        }
    }

    setPolling(on) {
        if (on && !this.poll) {
            this.poll = setInterval(() => {
                if (this.controller.activeSection !== 'hunter' || !this.activeId) return;
                this.select(this.activeId, { keepScroll: true }).then(() => {
                    if (!(this.active?.messages || []).some((m) => m.status === 'pending')) this.loadList();
                });
            }, 1500);
        } else if (!on && this.poll) {
            clearInterval(this.poll);
            this.poll = null;
        }
        const send = this.el('hunter-send-btn');
        if (send) {
            send.disabled = on;
            send.textContent = on ? 'Answering…' : 'Send';
        }
    }

    renderConversation(keepScroll) {
        const c = this.active;
        this.el('hunter-title').textContent = c.title;
        const sub = SOC.clear(this.el('hunter-subtitle'));
        sub.appendChild(document.createTextNode(`Started ${SOC.localTime(c.created_at)}`));
        if (c.case_id) {
            sub.appendChild(document.createTextNode(' · about '));
            const link = SOC.make('button', 'soc-link', c.case_id);
            link.type = 'button';
            link.addEventListener('click', () => this.controller.openCase(c.case_id));
            sub.appendChild(link);
        }
        this.el('hunter-rename-btn').hidden = false;
        const archive = this.el('hunter-archive-btn');
        archive.hidden = false;
        archive.textContent = c.archived ? 'Unarchive' : 'Archive';

        const box = this.el('hunter-messages');
        const nearBottom = box.scrollHeight - box.scrollTop - box.clientHeight < 80;
        SOC.clear(box);
        let lastDay = null;
        (c.messages || []).forEach((m) => {
            const day = new Date(m.at).toDateString();
            if (day !== lastDay) {
                lastDay = day;
                box.appendChild(SOC.make('div', 'soc-day-sep', SOC.localTime(m.at).split(',').slice(0, 2).join(',')));
            }
            box.appendChild(this.message(m));
        });
        if (!(c.messages || []).length) box.appendChild(SOC.make('p', 'soc-empty', 'Ask Hunter anything about your alerts, hosts, users or a hunt.'));
        if (!keepScroll || nearBottom) box.scrollTop = box.scrollHeight;
    }

    message(m) {
        const wrap = SOC.make('div', `soc-msg soc-msg-${m.role}${m.status === 'error' ? ' soc-msg-error' : ''}`);
        const head = SOC.make('div', 'soc-msg-head');
        head.appendChild(SOC.make('strong', '', m.role === 'hunter' ? 'Hunter' : m.author));
        const time = SOC.make('time', 'soc-msg-time', SOC.localTime(m.at, false));
        time.dateTime = m.at;
        time.title = SOC.localTime(m.at);
        head.appendChild(time);
        if (m.tokens) head.appendChild(SOC.make('span', 'soc-muted soc-small', `${Number(m.tokens).toLocaleString()} tokens`));
        wrap.appendChild(head);
        if (m.status === 'pending') {
            const live = SOC.make('div', 'soc-typing');
            const tools = (m.trace || []);
            live.textContent = tools.length ? `Running ${tools[tools.length - 1].name}…` : 'Thinking…';
            wrap.appendChild(live);
        } else {
            wrap.appendChild(SOC.make('div', 'soc-msg-text', m.text));
        }
        const tools = m.trace || [];
        if (tools.length && m.status !== 'pending') {
            const details = SOC.make('details', 'soc-tools');
            details.appendChild(SOC.make('summary', '', `${tools.length} tool call${tools.length === 1 ? '' : 's'}`));
            tools.forEach((t) => {
                const item = SOC.make('div', 'soc-tool');
                item.appendChild(SOC.make('div', 'soc-trace-tool', t.name));
                if (t.args) item.appendChild(SOC.make('pre', 'soc-pre', t.args));
                if (t.result) item.appendChild(SOC.make('pre', 'soc-pre soc-pre-result', t.result));
                details.appendChild(item);
            });
            wrap.appendChild(details);
        }
        return wrap;
    }

    async send() {
        const input = this.el('hunter-input');
        const text = (input?.value || '').trim();
        if (!text || this.sending) return;
        if (!this.activeId) {
            const created = await this.create();
            if (!created) return;
        }
        this.sending = true;
        try {
            const data = await SOC.send(this.controller, `/api/hunter/conversations/${encodeURIComponent(this.activeId)}/messages`, { text });
            input.value = '';
            this.active = data.conversation;
            this.renderConversation(false);
            this.setPolling(true);
            this.loadList();
        } catch (error) {
            this.toast(error.message);
        } finally {
            this.sending = false;
        }
    }

    rename() {
        const heading = this.el('hunter-title');
        if (!heading || !this.active || heading.querySelector('input')) return;
        const input = SOC.make('input', 'soc-inline-input');
        input.type = 'text';
        input.maxLength = 120;
        input.value = this.active.title || '';
        input.setAttribute('aria-label', 'Conversation title');
        const finish = async (save) => {
            const title = input.value.trim();
            if (save && title && title !== this.active.title) await this.patch({ title });
            else this.renderConversation(true);
        };
        input.addEventListener('keydown', (e) => {
            if (e.key === 'Enter') { e.preventDefault(); finish(true); }
            if (e.key === 'Escape') { e.preventDefault(); finish(false); }
        });
        input.addEventListener('blur', () => finish(true), { once: true });
        SOC.clear(heading).appendChild(input);
        input.focus();
        input.select();
    }

    async toggleArchive() {
        await this.patch({ archived: !this.active?.archived });
    }

    async patch(body) {
        try {
            const data = await SOC.send(this.controller, `/api/hunter/conversations/${encodeURIComponent(this.activeId)}`, body, 'PATCH');
            this.active = data.conversation;
            this.renderConversation(true);
            await this.loadList();
        } catch (error) {
            this.toast(error.message);
        }
    }

    toast(text) {
        if (window.toast && typeof window.toast.error === 'function') window.toast.error(text);
        else console.warn('[Hunter]', text);
    }
}
