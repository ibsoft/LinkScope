'use strict';
(() => {
    const indicator = document.createElement('div');
    indicator.className = 'ls-global-loading';
    indicator.hidden = true;
    indicator.setAttribute('role', 'status');
    indicator.setAttribute('aria-atomic', 'true');

    const ring = document.createElement('span');
    ring.className = 'ls-spinner';
    ring.setAttribute('aria-hidden', 'true');
    const caption = document.createElement('span');
    indicator.append(ring, caption);
    document.body.append(indicator);

    const pending = new Map();
    let timer = null;
    function sync() {
        if (!pending.size) {
            clearTimeout(timer);
            timer = null;
            indicator.hidden = true;
            caption.textContent = '';
            return;
        }
        if (!indicator.hidden) {
            const {label} = Array.from(pending.values()).pop();
            if (caption.textContent !== label) caption.textContent = label;
        } else if (timer === null) {
            timer = setTimeout(() => {
                timer = null;
                indicator.hidden = false;
                sync();
            }, 200);
        }
    }
    function begin(label, key = Symbol()) {
        const action = {label};
        pending.delete(key);
        pending.set(key, action);
        sync();
        return () => {
            if (pending.get(key) !== action) return;
            pending.delete(key);
            sync();
        };
    }
    async function run(label, operation) {
        const done = begin(label);
        try { return await operation(); }
        finally { done(); }
    }
    window.LinkScopeBusy = {begin, run};
    if (document.readyState !== 'complete') {
        window.addEventListener('load', begin('Loading page…'), {once: true});
    }
})();

window.LinkScopeConfirm = (() => {
const makeElement=(tag,text)=>{const node=document.createElement(tag);if(text!=null)node.textContent=text;return node;};
let activeConfirmation = false;
function confirmAction(title, message, action, destructive = false) {
    if (activeConfirmation) return Promise.resolve(false);
    const dialog = makeElement('dialog');
    dialog.className = 'ls-confirm-dialog';
    dialog.setAttribute('aria-labelledby', 'ls-confirm-title');
    dialog.setAttribute('aria-describedby', 'ls-confirm-message');
    const heading = makeElement('h2', title); heading.id = 'ls-confirm-title';
    const description = makeElement('p', message); description.id = 'ls-confirm-message';
    const footer = makeElement('div'); footer.className = 'ls-confirm-actions';
    const cancel = makeElement('button', 'Cancel'); cancel.type = 'button'; cancel.className = 'secondary'; cancel.autofocus = true;
    const accept = makeElement('button', action); accept.type = 'button';
    if (destructive) accept.className = 'ls-confirm-danger';
    footer.append(cancel, accept); dialog.append(heading, description, footer);
    const previous = document.activeElement;
    return new Promise(resolve => {
        let settled = false;
        function finish(approved) {
            if (settled) return;
            settled = true; activeConfirmation = false;
            if (dialog.open) dialog.close();
            dialog.remove();
            if (previous && previous.isConnected) previous.focus();
            resolve(approved);
        }
        cancel.addEventListener('click', () => finish(false));
        accept.addEventListener('click', () => finish(true));
        dialog.addEventListener('cancel', event => { event.preventDefault(); finish(false); });
        dialog.addEventListener('close', () => finish(false));
        activeConfirmation = true;
        document.body.append(dialog);
        try { dialog.showModal(); cancel.focus(); }
        catch (error) { finish(false); throw error; }
    });
}
return confirmAction;
})();

window.LinkScopeActionIcon=function(button,kind,label){
    button.title=label;
    button.setAttribute('aria-label',label);
    if(button.dataset.actionIcon===kind&&button.firstElementChild)return button;
    button.dataset.actionIcon=kind;
    const ns='http://www.w3.org/2000/svg',svg=document.createElementNS(ns,'svg'),path=document.createElementNS(ns,'path');
    svg.setAttribute('viewBox','0 0 24 24');svg.setAttribute('width','16');svg.setAttribute('height','16');
    svg.setAttribute('aria-hidden','true');svg.setAttribute('focusable','false');
    path.setAttribute('fill','none');path.setAttribute('stroke','currentColor');path.setAttribute('stroke-width','2');
    path.setAttribute('stroke-linecap','round');path.setAttribute('stroke-linejoin','round');
    path.setAttribute('d',kind==='delete'?'M3 6h18M9 6V3h6v3M6 6l1 14h10l1-14M10 10v6m4-6v6':'m4 12 5 5L20 6');
    svg.append(path);button.replaceChildren(svg);return button;
};
for(const [id,kind,label] of [
    ['quarantine-delete','delete','Permanently delete selected quarantined files'],
    ['read-all','read','Mark all alerts as read through this snapshot, including alerts outside this search']
]){
    const button=document.getElementById(id);
    if(button)window.LinkScopeActionIcon(button,kind,label);
}
