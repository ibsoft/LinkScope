'use strict';
(()=>{const $=id=>document.getElementById(id);let before=null,revision=0;
const outcomeDetails = {
    'Success': 'LinkScope recorded this action as successful.',
    'Denied': 'LinkScope denied the action or sign-in attempt.',
    'Error': 'An error occurred while processing the action.',
    'Password change required': 'The account must change its password before continuing.',
    'MFA required': 'The account must complete multi-factor authentication before continuing.',
    'Authorized response': 'LinkScope authorized the requested response.',
    'Requested': 'LinkScope recorded the request.'
};
function renderRow(record) {
    const [id, seconds, actor, peer, action, status, result] = record;
    const date = new Date(seconds * 1000);
    const row = document.createElement('tr');
    for (const value of [date.toLocaleString(), actor, peer]) row.insertCell().textContent = value || '—';
    const actionCell = row.insertCell();
    const statusCell = row.insertCell();
    statusCell.textContent = status || '—';
    statusCell.title = LinkScopeLogDetails.httpStatus(status);
    const badge = document.createElement('span');
    const style = result === 'Success' ? 'ok' : result === 'Error' || result === 'Denied' ? 'fail' : 'review';
    badge.className = 'health-badge ' + style;
    badge.textContent = result || '—';
    row.insertCell().append(badge);
    const summary = outcomeDetails[result] || outcomeDetails[(result || '').split(' [')[0]];
    LinkScopeLogDetails.attach(row, actionCell, action, 'Audit record', summary, [
        ['Action', action], ['Result', result], ['User', actor], ['Client IP', peer],
        ['HTTP status', LinkScopeLogDetails.httpStatus(status)],
        ['Local time', date.toLocaleString()], ['UTC time', date.toISOString()], ['Record ID', id]
    ]);
    return row;
}
async function load(cursor=null){const n=++revision;const q=new URLSearchParams();for(const k of ['q','result','from','until']){const v=$('audit-'+k).value.trim();if(v)q.set(k,k==='from'||k==='until'?String(Math.floor(new Date(v).getTime()/1000)):v);}if(cursor)q.set('before',cursor);$('audit-next').disabled=true;$('audit-status').textContent='Loading…';try{const response=await fetch('/ui/audit?'+q,{cache:'no-store'});if(response.status===401||response.status===403){location.assign('/login');return;}if(!response.ok)throw Error('HTTP '+response.status);const data=await response.json();if(n!==revision)return;const rows=data.rows;$('audit-rows').replaceChildren(...rows.map(renderRow));before=rows.length?rows[rows.length-1][0]:null;$('audit-next').disabled=!data.more;$('audit-status').textContent=rows.length+' records · '+Intl.DateTimeFormat().resolvedOptions().timeZone;}catch(e){if(n===revision){$('audit-status').textContent='Audit logs unavailable: '+e.message;window.LinkScopeToast?.message('error','Audit logs unavailable',e.message);}}}
$('audit-form').onsubmit=e=>{e.preventDefault();load();};$('audit-clear').onclick=()=>{$('audit-form').reset();load();};$('audit-next').onclick=()=>load(before);$('audit-first').onclick=()=>load();load();})();
