// Input adapters share a small event schema. Only the XML adapter needs a DOM.
const MAX_BYTES = 12 * 1024 * 1024;
const MAX_RECORDS = 100000;

function decodeLog(buffer) {
  const b = new Uint8Array(buffer);
  if (!b.length) throw Error('Файл пуст.');
  if (b.length > MAX_BYTES) throw Error('Файл больше 12 МБ. Экспортируйте меньший период.');
  if (b[0] === 69 && b[1] === 108 && b[2] === 102 && b[3] === 70) {
    throw Error('Нужен экспорт событий в XML. Как его получить, показано в инструкции для Windows.');
  }
  let codec = 'utf-8';
  if ((b[0] === 255 && b[1] === 254) || (b[0] === 60 && b[1] === 0)) codec = 'utf-16le';
  if ((b[0] === 254 && b[1] === 255) || (b[0] === 0 && b[1] === 60)) codec = 'utf-16be';
  let text;
  try { text = new TextDecoder(codec, {fatal: true}).decode(buffer); }
  catch { throw Error('Не удалось прочитать текст. Сохраните журнал в UTF-8 или UTF-16.'); }
  if (text.includes('\0')) throw Error('Ожидается текстовый журнал, XML или CSV.');
  return text;
}

// Parse only explicitly zoned timestamps. Reject invalid calendar dates.
function instant(value) {
  const m = /^(\d{4})-(\d\d)-(\d\d)[T ](\d\d):(\d\d):(\d\d)(?:\.(\d{1,9}))?(Z|[+-]\d\d:?\d\d)$/.exec(value);
  if (!m || +m[1] < 1970 || +m[2] < 1 || +m[2] > 12 || +m[3] < 1 ||
      +m[4] > 23 || +m[5] > 59 || +m[6] > 59) return NaN;
  const time = Date.UTC(+m[1], +m[2]-1, +m[3], +m[4], +m[5], +m[6],
                         +(m[7] || '').padEnd(3,'0').slice(0,3));
  if (new Date(time).getUTCDate() !== +m[3]) return NaN;
  if (m[8] === 'Z') return time;
  const zone = m[8].replace(':','');
  const h = +zone.slice(1,3), min = +zone.slice(3);
  if (h > 14 || min > 59 || (h === 14 && min)) return NaN;
  return time - (zone[0] === '-' ? -1 : 1) * (h * 60 + min) * 60000;
}

function csvRow(line, sep) {
  const cells = [];
  let val = '', quoted = false, closed = false;
  for (let i=0; i<line.length; i++) {
    const ch = line[i];
    if (quoted) {
      if (ch !== '"') val += ch;
      else if (line[i+1] === '"') { val += '"'; i++; }
      else { quoted = false; closed = true; }
    } else if (ch === sep) {
      cells.push(val.trim());
      if (cells.length > 100) return null;
      val = ''; closed = false;
    } else if (ch === '"' && val === '' && !closed) quoted = true;
    else if (ch === '"' || (closed && ch.trim())) return null;
    else val += ch;
  }
  return quoted ? null : cells.concat(val.trim());
}

function parseCSV(lines, out) {
  out.format = 'CSV';
  const sep = lines[0].includes(';') ? ';' : ',';
  const cols = csvRow(lines[0], sep)?.map(name => name.toLowerCase());
  if (!cols || new Set(cols).size !== cols.length ||
      !['timestamp_utc','user_id','result'].every(key => cols.includes(key))) {
    throw Error('В заголовке CSV нужны timestamp_utc, user_id и result. Пример есть в инструкции.');
  }
  for (let i=1; i<lines.length; i++) {
    if (!lines[i].trim()) continue;
    const row = lines[i].length <= 16384 && csvRow(lines[i],sep);
    if (!row || row.length !== cols.length) { out.bad++; continue; }
    const field = key => row[cols.indexOf(key)] || '';
    const status = field('result').toLowerCase();
    if (status !== 'success' && status !== 'failure') { out.bad++; continue; }
    add(out, {
      time: instant(field('timestamp_utc')), user: field('user_id'),
      ip: field('source_ip'), device: field('device_id'), host: field('target_host'),
      ref: field('event_id') || String(i+1), method:'', success:status === 'success'
    });
  }
}

function add(out, event) {
  const fields = [event.user,event.ip,event.host,event.device,event.ref,event.method];
  if (!Number.isFinite(event.time) || !event.user || event.user === '-' ||
      fields.some(s => s.length > 512 || /[\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069]/.test(s))) {
    out.bad++;
    return;
  }
  if (event.ip === '-') event.ip = '';
  event.ip = event.ip.replace(/^::ffff:(?=\d+\.)/i,'').toLowerCase();
  if (event.device === '-') event.device = '';
  out.events.push(event);
}

function parseWindows(text, out) {
  if (/<!DOCTYPE|<!ENTITY/i.test(text)) throw Error('XML с DTD или объявлениями сущностей не поддерживается.');
  const doc = new DOMParser().parseFromString(text, 'application/xml');
  if (doc.getElementsByTagNameNS('*','parsererror').length) {
    throw Error('Некорректный XML. Экспортируйте выбранные события из журнала «Безопасность».');
  }
  const items = doc.getElementsByTagNameNS('*','Event');
  if (items.length > MAX_RECORDS) throw Error('Выберите до 100 000 записей.');
  out.format = 'Windows';
  const child = (el,key) => el?.getElementsByTagNameNS('*',key)[0];
  const val = (el,key) => child(el,key)?.textContent.trim() || '';
  for (let i=0; i<items.length; i++) {
    const e = items[i], sys = child(e,'System');
    const id = val(sys,'EventID');
    const provider = child(sys,'Provider')?.getAttribute('Name');
    if (!['4624','4625'].includes(id) || (provider && provider !== 'Microsoft-Windows-Security-Auditing')) {
      out.ignored++; continue;
    }
    const data = Object.create(null);
    const group = child(e,'EventData');
    if (group) for (const d of group.getElementsByTagNameNS('*','Data')) {
      data[d.getAttribute('Name')] = d.textContent.trim();
    }
    const domain = data.TargetDomainName;
    const prefix = domain && domain !== '-' ? domain + '\\' : '';
    const login = data.TargetUserName;
    add(out, {
      time:instant(child(sys,'TimeCreated')?.getAttribute('SystemTime') || ''),
      user:login && login !== '-' ? prefix + login : '',
      ip:data.IpAddress || '', host:val(sys,'Computer'), device:data.WorkstationName || '',
      method:id + (data.LogonType ? ' · тип ' + data.LogonType : ''),
      ref:val(sys,'EventRecordID') || String(i+1), success:id === '4624'
    });
  }
}

function parseSSH(lines,out,options) {
  out.format = 'SSH';
  const months = 'Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec'.split(' ');
  let year = Number(options.year), prevMonth = 0;
  const stamp = /^(\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d{1,9})?(?:Z|[+-]\d\d:?\d\d))\s+(\S+)$/;
  const legacy = /^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d\d:\d\d:\d\d)\s+(\S+)$/;
  for (let i=0; i<lines.length; i++) {
    const line = lines[i].trim();
    if (!line) continue;
    if (line.length>16384) { out.bad++; continue; }
    const m = /\s+sshd(?:-session)?(?:\[\d+\])?:\s+(Accepted|Failed)\s+(\S+)\s+for\s+(?:invalid user\s+)?(.+?)\s+from\s+(\S+)\s+port\s+\d+\b/.exec(line);
    if (!m) {
      if (/sshd(?:-session)?(?:\[\d+\])?:\s+(?:Accepted|Failed)\b/.test(line)) out.bad++;
      else out.ignored++;
      continue;
    }
    const header = line.slice(0,m.index);
    const iso = stamp.exec(header), old = legacy.exec(header);
    let time, host;
    if (iso) { time=instant(iso[1]); host=iso[2]; }
    else if (old) {
      out.legacy = true;
      const month = months.indexOf(old[1])+1;
      if (prevMonth === 12 && month === 1) year++;
      prevMonth = month;
      time = instant(year+'-'+String(month).padStart(2,'0')+'-'+old[2].padStart(2,'0')+'T'+old[3]+options.offset);
      host=old[4];
    } else { out.bad++; continue; }
    add(out,{time,host,user:m[3],ip:m[4],device:'',ref:String(i+1),method:m[2],success:m[1]==='Accepted'});
  }
}

function parseLog(text, options = {}) {
  const out = {format:'',events:[],ignored:0,bad:0,legacy:false};
  text = text.trim();
  if (!text) throw Error('Журнал пуст.');
  if (text.startsWith('<')) parseWindows(text,out);
  else {
    const lines = text.split(/\r\n?|\n/);
    if (lines.length > MAX_RECORDS+1) throw Error('Выберите до 100 000 строк.');
    if (/timestamp_utc|^"?event_id"?[,;]|^"?user_id"?[,;]/i.test(lines[0]) || options.csv)
      parseCSV(lines,out);
    else parseSSH(lines,out,{year:new Date().getUTCFullYear(),offset:'+00:00',...options});
  }
  if (!out.events.length) throw Error('Нет распознанных входов. Проверьте формат и даты. Пропущено строк или событий: '+(out.bad+out.ignored)+'.');
  // Event Viewer commonly saves newest first. Equal timestamps preserve file order.
  out.events.sort((a,b)=>a.time-b.time);
  return out;
}

// For each user and target, keep a rolling failure window since the last success.
// A burst yields one finding: a qualifying success, otherwise the densest window.
function detect(log, threshold=3, minutes=5, byIp=false) {
  if (!Number.isInteger(threshold) || threshold<2 || threshold>100 ||
      !Number.isInteger(minutes) || minutes<1 || minutes>1440) throw Error('Проверьте параметры правила.');
  const width = minutes*60000, groups = new Map(), findings = [];
  function finish(state,success) {
    if (success && state.all.length-state.first >= threshold) {
      const items=state.all.slice(state.first);
      items.push(success);
      findings.push({kind:'login',items,time:success.time,count:items.length-1});
    } else if (state.peak>=threshold) {
      const items=state.all.slice(state.start,state.start+state.peak);
      findings.push({kind:'burst',items,time:items.at(-1).time,count:items.length});
    }
  }
  const norm=s=>log.format==='Windows' ? s.toLowerCase() : s;
  for (const e of log.events) {
    const key=JSON.stringify([norm(e.host),norm(e.user),byIp ? e.ip : '']);
    let state=groups.get(key);
    if (state && e.time-state.all.at(-1).time>width) {
      finish(state,null);
      groups.delete(key);
      state=null;
    }
    if (!state && e.success) continue;
    if (!state) {
      state={all:[],first:0,peak:0,start:0};
      groups.set(key,state);
    }
    while (state.first < state.all.length && state.all[state.first].time<e.time-width) state.first++;
    if (e.success) {
      finish(state,e);
      groups.delete(key);
    } else {
      state.all.push(e);
      const n=state.all.length-state.first;
      if (n>state.peak) { state.peak=n; state.start=state.first; }
    }
  }
  for (const state of groups.values()) finish(state,null);
  return findings.sort((a,b)=>a.kind===b.kind ? b.time-a.time : a.kind==='login' ? -1 : 1);
}

if (typeof module !== 'undefined') module.exports={instant,parseLog,decodeLog,detect};
