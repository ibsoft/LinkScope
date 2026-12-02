'use strict';
(()=>{
    const id=k=>document.getElementById(k);
    let filters=new URLSearchParams(),page=1,size=25,pages=1,total=0,through=null,version=0;
    const pager=LinkScopePages.controls('Application logs',(p,s)=>load(p,s,filters,false));
    id('log-pager').append(pager.root);
    function read(){
        const q=new URLSearchParams();
        for(const k of ['q','level','module','operation','status','peer','from','until']){
            const v=id('log-'+k).value.trim();if(!v)continue;
            q.set(k,['from','until'].includes(k)?String(Math.floor(new Date(v).getTime()/1000)):v);
        }
        if(q.has('from')&&q.has('until')&&Number(q.get('until'))<=Number(q.get('from')))throw Error('Until must be later than From.');
        return q;
    }
    function row(item){
        const tr=document.createElement('tr');
        tr.insertCell().textContent=new Date(item.utc).toLocaleString();
        const badge=document.createElement('span');
        badge.className='log-badge log-'+({Debug:'debug',Info:'info',Warning:'warning',Error:'error'}[item.level]||'info');
        badge.textContent=item.level;tr.insertCell().append(badge);
        tr.insertCell().textContent = item.module || '—';
        const operationCell = tr.insertCell();
        const messagePreview = document.createElement('span');
        messagePreview.className = 'log-record-preview';
        const statusText = LinkScopeLogDetails.httpStatus(item.status);
        const httpSummary = /^HTTP \d{3}\.?$/.test(item.message || '');
        messagePreview.textContent = httpSummary && item.status != null ? statusText : item.message || '—';
        tr.insertCell().append(messagePreview);
        const duration = item.elapsedMs == null ? '—' : item.elapsedMs + ' ms';
        for (const value of [item.peer || '—', item.status ?? '—', duration]) tr.insertCell().textContent = value;
        const levelSummary = {
            Debug: 'Diagnostic information recorded by the module.',
            Info: 'An informational event recorded by the module.',
            Warning: 'The module reported a condition that may need attention.',
            Error: 'The module reported an error.'
        };
        LinkScopeLogDetails.attach(tr, operationCell, item.operation || item.module, 'Application log entry',
            httpSummary && item.status != null ? statusText : levelSummary[item.level], [
                ['Message', item.message], ['Level', item.level], ['Module', item.module], ['Operation', item.operation],
                ['Client / target IP', item.peer], ['HTTP status', statusText], ['Duration', duration],
                ['Local time', new Date(item.utc).toLocaleString()], ['UTC time', item.utc], ['Record ID', item.id]
            ]);
        return tr;
    }
    async function load(p,s,criteria,fresh){
        const v=++version,q=new URLSearchParams(criteria);q.set('page',p);q.set('size',s);
        if(!fresh&&through!=null)q.set('through',through);
        pager.update(page,pages,total,size,true);id('log-feedback').textContent='Searching…';
        const done=LinkScopeBusy.begin('Loading application logs…','logs');
        try{
            const r=await fetch('/ui/logs/search?'+q,{credentials:'same-origin',cache:'no-store'});
            if(r.status===401){location.assign('/login#logs');return;}
            const d=await r.json();if(!r.ok)throw Error(d.error||'Log search failed.');
            if(v!==version)return;
            page=d.page;size=d.size;total=d.total;pages=d.pages;through=d.through;filters=criteria;
            id('log-list').replaceChildren(...d.items.map(row));
            const mod=id('log-module'),selected=mod.value;
            mod.replaceChildren(new Option('All modules',''),...[...new Set([...d.modules,...(selected?[selected]:[])])].sort().map(x=>new Option(x,x)));
            mod.value=selected;id('log-feedback').textContent=total?'':criteria.toString()?'No log entries match these filters.':'No application logs recorded yet.';
        }catch(err){if(v===version)id('log-feedback').textContent=err.message;}
        finally{done();if(v===version)pager.update(page,pages,total,size);}
    }
    id('log-form').onsubmit=e=>{e.preventDefault();try{load(1,size,read(),true);}catch(err){id('log-feedback').textContent=err.message;}};
    id('log-clear').onclick=()=>{id('log-form').reset();load(1,size,new URLSearchParams(),true);};
    id('log-refresh').onclick=()=>load(1,size,filters,true);
    load(1,size,filters,true);
})();
