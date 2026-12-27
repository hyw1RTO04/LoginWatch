const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {parseLog, detect, instant, decodeLog} = require('../src/core.js');
const sample = name => fs.readFileSync(path.join(__dirname,'..','samples',name),'utf8');

function event(seconds,success=false,ip='192.0.2.1',user='demo',host='srv'){
  return {time:seconds*1000,user,host,success,ip};
}
const base = [event(0),event(40),event(90)];
const hits = (events,t=3,m=5,ip=false) => detect({events,format:'CSV'},t,m,ip);

test('training data distinguishes two types of finding',()=>{
  const log=parseLog(sample('login-events-training.csv'));
  assert.equal(log.events.length,20);
  assert.deepEqual(detect(log).map(f=>[f.kind,f.items.map(e=>e.ref)]),
    [['login',['E03','E05','E08','E11']],['burst',['E12','E14','E15']]]);
});
test('SSH ISO timestamps, method and offset',()=>{
  const data=parseLog(sample('ssh-example.txt'));
  assert.equal(data.events[0].time,Date.parse('2026-03-12T09:00:00Z'));
  assert.equal(data.events.at(-1).method,'publickey');
  assert.equal(detect(data)[0].kind,'login');
});
test('classic syslog handles December rollover, IPv6 and invalid user prefix',()=>{
  const log=parseLog([
    'Dec 31 23:59:51 host sshd-session[14]: Failed password for invalid user test from 2001:db8::1 port 50000 ssh2',
    'Jan  1 00:01:01 host sshd[15]: Accepted publickey for test from 2001:db8::1 port 50045 ssh2',
    'Jan  1 00:01:02 host systemd[1]: session started'
  ].join('\n'),{year:2025,offset:'+03:00'});
  assert.equal(log.legacy,true);
  assert.equal(log.events[0].ip,'2001:db8::1');
  assert.equal(log.events[0].user,'test');
  assert.equal(log.ignored,1);
  assert.equal(log.events[1].time,Date.parse('2025-12-31T21:01:01Z'));
});
test('the left boundary is inclusive',()=>{
  assert.equal(hits([...base,event(300,true)])[0].kind,'login');
  assert.equal(hits([...base,event(301,true)])[0].kind,'burst');
});
test('success resets the window and cannot be counted twice',()=>{
  assert.equal(hits([event(0),event(1,true),event(2),event(3),event(4,true)]).length,0);
  assert.equal(hits([...base,event(94,true),event(100,true)]).length,1);
});
test('accounts and destination machines stay separate',()=>{
  assert.equal(hits([event(0),event(1),event(3,false,'192.0.2.1','other'),event(4,false,'192.0.2.1','demo','other')]).length,0);
});
test('the same IP can be required',()=>{
  const items=[...base,event(100,true,'192.0.2.2')];
  assert.equal(hits(items)[0].kind,'login');
  assert.equal(hits(items,3,5,true)[0].kind,'burst');
});
test('sliding window excludes old failures and merges overlapping bursts',()=>{
  const list=[0,5,20,61,65,66,67,68].map(n=>event(n));
  const result=hits(list,3,1);
  assert.equal(result.length,1);
  assert.equal(result[0].count,6);
  assert.equal(hits([event(0),event(200),event(400)]).length,0);
});
test('two distant groups are two findings',()=>{
  assert.equal(hits([...base,event(600),event(630),event(640)]).length,2);
});
test('quoted fields, reverse order, bad rows, calendar and timezone',()=>{
  const log=parseLog('timestamp_utc;user_id;result\r\n2026-05-02T03:04:05Z;"a;""b";success\nbad;u;success\n2026-02-29T00:00:01Z;x;success\n2026-05-01T22:04:05-03:00;user;failure');
  assert.equal(log.bad,2);
  assert.equal(log.events[0].user,'user');
  assert.equal(log.events[1].user,'a;"b');
  assert.equal(instant('2026-05-01T22:04:05.3219999-03:00'),Date.parse('2026-05-02T01:04:05.321Z'));
  assert.ok(Number.isNaN(instant('2026-03-21T12:15:00')));
});
test('UTF-16 input, missing data and binary EVTX',()=>{
  const b=Buffer.from('\ufeff'+sample('windows-example.xml'),'utf16le');
  assert.match(decodeLog(b),/^<\?xml/);
  assert.throws(()=>decodeLog(Buffer.from('ElfFile')),/XML/);
  assert.throws(()=>parseLog('wrong header\nno events'));
  assert.throws(()=>parseLog('timestamp_utc,user_id\n1,demo'));
  assert.throws(()=>parseLog('<!DOCTYPE Events><Events/>'));
  assert.throws(()=>hits(base,1));
});
test('Windows account matching ignores case and preserves domain',()=>{
  const mixed=[...base,event(120,true,'192.0.2.1','DEMO')];
  assert.equal(detect({events:mixed,format:'Windows'})[0].kind,'login');
  assert.equal(hits(mixed)[0].kind,'burst');
  assert.equal(detect({events:[...base,event(120,true,'192.0.2.1','LAB\\demo')],format:'Windows'})[0].kind,'burst');
});
