const $ = id => document.getElementById(id);
const paths = {
  upload:'M12 16V3m-5 5 5-5 5 5M4 14v5q0 2 2 2h12q2 0 2-2v-5',
  download:'M12 3v13m-5-5 5 5 5-5M4 16v3q0 2 2 2h12q2 0 2-2v-3',
  lock:'M5 10h14v11H5zM8 10V7a4 4 0 0 1 8 0v3M12 14v3',
  book:'M12 6q-4-3-10-2v15q6-1 10 2 4-3 10-2V4q-6-1-10 2v15',
  x:'M6 6l12 12M18 6 6 18',
  ok:'M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0M7 12l3.5 3.5 6.5-7',
  fail:'M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0M9 9l6 6m0-6-6 6',
  stack:'M2 7l10-5 10 5-10 5zM2 12l10 5 10-5M2 17l10 5 10-5',
  alert:'M10.3 4a2 2 0 0 1 3.4 0l8.4 14a2 2 0 0 1-1.7 3H3.6a2 2 0 0 1-1.7-3zM12 9v4m0 4h.01',
  sliders:'M3 7h3m5 0h10M3 17h10m5 0h3M6 7a2.5 2.5 0 1 1 5 0 2.5 2.5 0 1 1-5 0m7 10a2.5 2.5 0 1 1 5 0 2.5 2.5 0 1 1-5 0',
  info:'M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0M12 11v6m0-10h.01',
  timer:'M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0M12 6v6l4 2'
};
function node(tag, cls, value) {
  const el=document.createElement(tag);
  if (cls) el.className=cls;
  if (value !== undefined) el.textContent=value;
  return el;
}
function svg(tag, attrs, parent, value) {
  const el=document.createElementNS('http://www.w3.org/2000/svg',tag);
  for (const [k,v] of Object.entries(attrs)) el.setAttribute(k,v);
  if (value !== undefined) el.textContent=value;
  parent.append(el);
  return el;
}
function icon(name,el=node('i')) {
  const box=svg('svg',{viewBox:'0 0 24 24',fill:'none',stroke:'currentColor','stroke-width':1.9,'stroke-linecap':'round','stroke-linejoin':'round','aria-hidden':'true'},el);
  svg('path',{d:paths[name]},box);
  return el;
}
for (const el of document.querySelectorAll('[data-icon]')) icon(el.dataset.icon,el);

const num=n=>n.toLocaleString('ru-RU');
const iso=t=>new Date(t).toISOString();
const clock=t=>iso(t).slice(11,19);
const day=t=>new Date(t).toLocaleDateString('ru-RU',{timeZone:'UTC'});
const short=t=>iso(t).slice(11,16);
const stamp=t=>day(t)+' '+clock(t);
const countText=n=>num(n)+' '+(n%100>=11 && n%100<=14 ? 'отказов' :
  n%10===1 ? 'отказ' : n%10>=2 && n%10<=4 ? 'отказа' : 'отказов');
function defaults() {
  const offset=-new Date().getTimezoneOffset();
  return {threshold:3,minutes:5,byIp:false,year:new Date().getFullYear(),
    offset:(offset<0?'-':'+')+String(Math.floor(Math.abs(offset)/60)).padStart(2,'0')+':'+String(Math.abs(offset)%60).padStart(2,'0')};
}
let rule=defaults(), log=null, findings=[], active=0, shown=0, inputText='', fileName='', isDemo=false, ticket=0;

function drawChart() {
  if (!log) return;
  const root=$('chart'), w=root.clientWidth, h=root.clientHeight;
  if (!w) return;
  root.replaceChildren();
  const data=log.events, first=data[0].time, last=data.at(-1).time;
  const maxBars = Math.max(10, Math.floor(w/23));
  const options=[1,2,5,10,15,30,60,120,180,360,720,1440,2880,10080,43200,129600,525600];
  const step=(options.find(m=> (last-first)/(60000*m) < maxBars) || Math.ceil((last-first)/60000/maxBars))*60000;
  const start=Math.floor(first/step)*step;
  const bins=Array.from({length:Math.floor((last-start)/step)+1},()=>[0,0]);
  for(const e of data) bins[Math.floor((e.time-start)/step)][e.success ? 0 : 1]++;
  const high=Math.max(2,...bins.map(b=>b[0]+b[1]));
  const rows=high<=4 ? high : 4, cap=Math.ceil(high/rows)*rows;
  const left=String(cap).length*7+14, base=h-25, dy=(base-9)/cap, width=w-left-3, cell=width/bins.length;
  const chart=svg('svg',{viewBox:'0 0 '+w+' '+h},root);
  for(let i=0;i<=rows;i++){
    const n=i*cap/rows,y=base-dy*n;
    svg('line',{x1:left,y1:y,x2:w,y2:y,stroke:'#e1e9e9','stroke-dasharray':i?'4 4':'0'},chart);
    svg('text',{x:left-10,y:y+4,'text-anchor':'end'},chart,n);
  }
  const days=day(start)!==day(last), textWidth=step>=86400000?72:days?86:44;
  const stride=Math.ceil(textWidth/cell);
  bins.forEach(([ok,fail],i)=>{
    const x=left+cell*(i+.5),bw=Math.min(48,cell*.50),t=start+i*step;
    const g=svg('g',{},chart);
    svg('title',{},g,stamp(t)+' — '+stamp(t+step-1)+' UTC · Входы: '+ok+' · Отказы: '+fail);
    svg('rect',{x:x-cell/2,y:5,width:cell,height:base-5,fill:'transparent'},g);
    const y=base-(ok+fail)*dy;
    if(ok) svg('rect',{x:x-bw/2,y:base-ok*dy,width:bw,height:ok*dy,rx:Math.min(4,dy*ok/3),fill:'var(--teal)'},g);
    if(fail) svg('rect',{x:x-bw/2,y,width:bw,height:Math.max(.5,fail*dy-(ok?2:0)),rx:Math.min(4,dy*fail/3),fill:'var(--orange)'},g);
    if(i%stride===0 && (i===0 || left+width-x>textWidth/2-5 || stride===1)){
      const label=step>=86400000 ? day(t).slice(0,5) : days ? day(t).slice(0,5)+' '+short(t) : short(t);
      svg('text',{x:Math.min(w-textWidth/2,Math.max(textWidth/2,x)),y:h-4,'text-anchor':'middle'},chart,label);
    }
  });
}
new ResizeObserver(drawChart).observe($('chart'));

function makeTable(root,data,page=0,detail=false) {
  root.replaceChildren();
  if (!data.length) { root.append(node('p','blank','Событий по этому запросу нет.')); return; }
  const limit=detail?8:25;
  const slice=data.slice(page*limit,(page+1)*limit);
  const fields=[
    ['Время UTC',e=>day(data[0].time)===day(data.at(-1).time) && detail ? clock(e.time):stamp(e.time)],
    ['Результат',e=>e.success ? 'Вход':'Отказ'],
    ...(!detail?[['Пользователь',e=>e.user]]:[]),
    ['IP-адрес',e=>e.ip],
    ['Устройство',e=>e.device],['Узел',e=>e.host],['Метод / код',e=>e.method],['ID / строка',e=>e.ref]
  ].filter(([name,get])=> !['Устройство','Узел','Метод / код'].includes(name) || slice.some(get));
  const table=node('table'), tr=table.createTHead().insertRow();
  fields.forEach(([name])=>tr.append(node('th','',name)));
  const body=table.createTBody();
  for (const e of slice) {
    const row=body.insertRow();
    fields.forEach(([name,get])=>{
      const cell=row.insertCell(), value=get(e) || '—';
      if(name==='Результат') cell.append(node('span',e.success?'res':'res no',value));
      else { cell.textContent=value; if(name==='IP-адрес') cell.className='code'; }
      cell.title=name==='Время UTC'?iso(e.time):value;
    });
  }
  const wrap=node('div','tableWrap');
  wrap.append(table); root.append(wrap);
  if(data.length>limit) {
    const pager=node('div','pager');
    pager.append(node('span','',num(page*limit+1)+'–'+num(page*limit+slice.length)+' из '+num(data.length)));
    for (const dir of [-1,1]) {
      const btn=node('button','',dir<0?'Назад':'Далее');
      btn.disabled=page+dir<0 || (page+dir)*limit>=data.length;
      btn.onclick=()=>makeTable(root,data,page+dir,detail);
      pager.append(btn);
    }
    root.append(pager);
  }
}
function filterEvents() {
  if(!log) return;
  const query=$('search').value.trim().toLowerCase(), mode=$('outcome').value;
  makeTable($('rows'),log.events.filter(e=>(mode==='any' || (mode==='ok')===e.success) &&
    (!query || [e.user,e.ip,e.device,e.host,e.ref,e.method].some(v=>v.toLowerCase().includes(query)))));
}
function displayTab(all) {
  $('findings').hidden=all;
  $('all').hidden=!all;
  $('alerts').setAttribute('aria-pressed',String(!all));
  $('events').setAttribute('aria-pressed',String(all));
  if(all) filterEvents();
}
$('events').onclick=()=>displayTab(true);
$('alerts').onclick=()=>displayTab(false);
$('search').oninput=filterEvents;
$('outcome').onchange=filterEvents;

function select(index) {
  active=index;
  for (const el of $('list').querySelectorAll('[data-index]')) el.setAttribute('aria-pressed',String(+el.dataset.index===active));
  const item=findings[index], box=$('detail');
  box.replaceChildren();
  if(!item) {
    box.classList.add('blank');
    box.append(icon('ok'),node('h2','','Совпадений с правилом нет'),
      node('p','','Проверьте период журнала, число пропущенных записей и выбранный порог.'));
    return;
  }
  box.classList.remove('blank');
  const login=item.kind==='login', group=item.items, last=group.at(-1);
  const head=node('div','detailHead');
  head.append(node('h2','',last.user),node('span','tag '+(login?'red':'orange'),login?'Вход после отказов':'Серия отказов'));
  const client=group.every(e=>e.ip && e.ip===last.ip);
  const span=day(group[0].time)===day(last.time)
    ? day(last.time)+' · '+clock(group[0].time)+'–'+clock(last.time)
    : stamp(group[0].time)+' – '+stamp(last.time);
  const description=countText(item.count)+(login?' и успешный вход':'')+' · '+span+' UTC';
  const tbl=node('div'), recommendation=node('div','recommend');
  const advice=login ?
    'Уточните у владельца, узнаёт ли он этот вход. Проверьте устройство и события после входа.':
    'Проверьте, не связан ли отказ с устаревшим паролем или настройкой службы. Сверьте события с владельцем учётной записи.';
  const context=client ? '' : group.some(e=>!e.ip) ? 'Часть адресов неизвестна. ' : 'В серии разные IP-адреса. ';
  recommendation.append(icon('info'),node('span','',context+advice));
  box.append(head,node('p','',description),tbl,recommendation);
  makeTable(tbl,group,0,true);
}
function moreFindings() {
  $('more')?.remove();
  const end=Math.min(shown+40,findings.length);
  for(;shown<end;shown++) {
    const i=shown,item=findings[i],last=item.items.at(-1),login=item.kind==='login';
    const b=node('button'), title=node('div','entryHead');
    b.dataset.index=i;
    b.setAttribute('aria-pressed',String(i===active));
    title.append(icon(login?'alert':'timer',node('i',login?'red':'orange')),
      node('span','',login?'Вход после отказов':'Серия отказов'),node('time','',short(item.time)));
    const addr=item.items.every(e=>e.ip===last.ip) ? (last.ip||'IP неизвестен'):'Разные адреса';
    b.append(title,node('span','who',last.user),node('span','sub',addr+' · '+countText(item.count)));
    b.title=stamp(item.time)+' UTC'+(last.host?' · '+last.host:'');
    b.onclick=()=>{select(i); if(window.innerWidth<=760) $('detail').scrollIntoView({block:'nearest'});};
    $('list').append(b);
  }
  if(shown<findings.length) {
    const more=node('button','','Показать ещё');
    more.id='more'; more.onclick=moreFindings; $('list').append(more);
  }
}

function refresh() {
  $('dash').hidden=false; $('empty').hidden=true;
  $('demo').hidden=!isDemo;
  $('filename').textContent=fileName; $('filename').title=fileName;
  const data=log.events, n=data.length;
  const first=data[0].time,last=data.at(-1).time;
  $('period').textContent=log.format+' · '+stamp(first)+' – '+(day(first)===day(last)?clock(last):stamp(last))+' UTC';
  const ok=data.reduce((sum,e)=>sum+Number(e.success),0);
  findings=detect(log,rule.threshold,rule.minutes,rule.byIp);
  for(const [id,value] of Object.entries({total:n,ok,fail:n-ok,hits:findings.length,acount:findings.length,ecount:n})) $(id).textContent=num(value);
  $('rule').textContent=countText(rule.threshold)+' за '+rule.minutes+' мин'+(rule.byIp?' · один IP':'');
  const notes=[];
  if(log.legacy) notes.push('В строках SSH без года применены '+rule.year+' г. и UTC'+rule.offset+'. При необходимости измените их в настройках правила.');
  if(log.bad) notes.push('Некорректных записей пропущено: '+num(log.bad)+'.');
  if(log.ignored) notes.push('Других событий пропущено: '+num(log.ignored)+'.');
  $('notice').hidden=!notes.length; $('notice').textContent=notes.join(' ');
  $('list').replaceChildren(); $('list').scrollTop=0; $('list').hidden=!findings.length;
  $('findings').style.gridTemplateColumns=findings.length?'':'1fr';
  shown=0;active=0; moreFindings(); select(0); drawChart();
  $('rows').replaceChildren();$('search').value='';$('outcome').value='any';displayTab(false);
}
function warn(msg) {
  $('message').textContent=msg;
  $('message').hidden=!msg;
  if(msg) $('message').scrollIntoView({block:'nearest'});
}
function loadLog(text,name,demo=false) {
  const parsed=parseLog(text,{...rule,csv:/\.csv$/i.test(name)});
  inputText=text; fileName=name; isDemo=demo; log=parsed;
  warn(''); refresh();
}
function resetLog() {
  ticket++;
  log=null; inputText=''; fileName=''; findings=[]; isDemo=false;
  for (const id of ['filename','period','notice','rows','detail','list','chart','total','ok','fail','hits','acount','ecount']) $(id).replaceChildren();
  $('filename').title=''; $('search').value=''; $('file').value='';
  $('dash').hidden=true; $('empty').hidden=false;warn('');
}
async function openFile(file) {
  if(!file) return;
  resetLog();
  const id=ticket;
  try {
    if(file.size>MAX_BYTES) throw Error('Размер файла превышает 12 МБ. Выберите меньший период.');
    const bytes=await file.arrayBuffer();
    if(ticket!==id) return;
    loadLog(decodeLog(bytes),file.name);
  } catch(e) { if(ticket===id) warn('Файл не открыт. '+e.message); }
}
function sample() {
  ticket++; rule=defaults();
  loadLog(SAMPLE,'login-events-training.csv',true);
}
$('clear').onclick=resetLog;
$('sample').onclick=sample;
$('openEmpty').onclick=$('pick').onclick=()=>$('file').click();
$('file').onchange=()=>openFile($('file').files[0]);
document.ondragover=e=>{e.preventDefault(); if(!document.querySelector('dialog[open]')) $('drop').hidden=false;};
document.ondragleave=e=>{if(!e.relatedTarget) $('drop').hidden=true;};
document.ondrop=e=>{
  e.preventDefault();$('drop').hidden=true;
  if(document.querySelector('dialog[open]')) return;
  if(e.dataTransfer.files.length!==1) {warn('Перетащите один файл.');return;}
  openFile(e.dataTransfer.files[0]);
};
function fillForm(r) {
  for(const key of ['threshold','minutes','year','offset']) $(key).value=r[key];
  $('byIp').checked=r.byIp;
}
$('guideBtn').onclick=()=>$('help').showModal();
$('tune').onclick=()=>{
  fillForm(rule);
  $('legacy').hidden=!log.legacy;
  $('settings').showModal();
};
$('defaults').onclick=()=>fillForm(defaults());
$('choose').onsubmit=e=>{
  e.preventDefault();
  const next={threshold:+$('threshold').value,minutes:+$('minutes').value,
    byIp:$('byIp').checked,year:+$('year').value,offset:$('offset').value};
  $('settings').close();
  try {
    if(log.legacy) log=parseLog(inputText,next);
    rule=next;warn('');refresh();
  } catch(err) {warn(err.message);}
};
document.querySelectorAll('[data-close]').forEach(e=>e.onclick=()=>e.closest('dialog').close());
function saveFile(name,type,content) {
  const uri=URL.createObjectURL(new Blob([content],{type}));
  const link=node('a');
  link.href=uri; link.download=name;
  document.body.append(link);link.click();link.remove();
  setTimeout(()=>URL.revokeObjectURL(uri),30000);
}
$('sampleFile').onclick=()=>saveFile('login-events-training.csv','text/csv;charset=utf-8',SAMPLE+'\n');
$('download').onclick=()=>{
  if (!log) return;
  const report={application:'LoginWatch 1.0',createdAt:iso(Date.now()),demo:isDemo,
    source:fileName,format:log.format,rule,notes:'Times in UTC. Rule matches require human review.',
    counts:{accepted:log.events.length,success:log.events.filter(e=>e.success).length,
      failure:log.events.filter(e=>!e.success).length,malformed:log.bad,unrelated:log.ignored,findings:findings.length},
    range:[iso(log.events[0].time),iso(log.events.at(-1).time)],
    findings:findings.map(f=>({type:f.kind==='login'?'success_after_failures':'failure_burst',
      failures:f.count,events:f.items.map(e=>({...e,time:iso(e.time)}))}))};
  saveFile('LoginWatch-'+(isDemo?'demo-':'')+iso(Date.now()).slice(0,10)+'.json','application/json',JSON.stringify(report,null,2));
};
sample();
