"use strict";

window.LinkScopeLogDetails = (() => {
    const dialog = document.getElementById('record-detail');
    const statusLabels = {
        101:'Protocol switched', 200:'OK', 201:'Created', 202:'Accepted',
        204:'No content', 301:'Moved permanently', 302:'Redirected', 304:'Not modified',
        400:'Bad request', 401:'Sign-in required', 403:'Forbidden', 404:'Not found',
        405:'Method not allowed', 408:'Request timed out', 409:'Conflict',
        413:'Payload too large', 429:'Too many requests', 500:'Server error',
        502:'Bad gateway', 503:'Service unavailable', 504:'Gateway timed out'
    };
    function httpStatus(code) {
        if (code == null || code === '' || code === 0) return '—';
        return statusLabels[code] ? code + ' · ' + statusLabels[code] : String(code);
    }
    function text(value) {
        return value == null || value === '' ? '—' : String(value);
    }
    function attach(row, buttonCell, label, title, summary, fields) {
        const button = document.createElement('button');
        button.type = 'button';
        button.className = 'log-record-link';
        button.textContent = text(label);
        button.title = button.textContent;
        button.setAttribute('aria-haspopup', 'dialog');
        function open() {
            if (dialog.open) return;
            document.getElementById('record-detail-title').textContent = title;
            const description = document.getElementById('record-detail-summary');
            description.textContent = summary;
            description.hidden = !summary;
            const list = document.getElementById('record-detail-fields');
            list.replaceChildren(...fields.flatMap(([label, value]) => {
                const key = document.createElement('dt');
                const detail = document.createElement('dd');
                key.textContent = label;
                detail.textContent = text(value);
                return [key, detail];
            }));
            dialog.showModal();
        }
        button.addEventListener('click', open);
        row.addEventListener('dblclick', open);
        buttonCell.append(button);
    }
    return {attach, httpStatus};
})();
