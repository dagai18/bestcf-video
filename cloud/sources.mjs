import { SEEDS, H, POLICY as P } from './config.mjs';
import { api, cause, check, endpoint, hash, pool, read, safeURL, sleep } from './net.mjs';
import { discover, gitSource, linked, robots } from './discovery.mjs';

export const fresh=(at,now,hours)=>Number.isFinite(at) && at>0 && at<=now+300000 && now-at<=hours*H;
function localTime(text,now) {
  const m=text.match(/(20\d\d)[-\/]?(\d\d)[-\/]?(\d\d)[ _T](\d\d):(\d\d)(?::(\d\d))?/);
  if(m) return Date.parse(m[1]+'-'+m[2]+'-'+m[3]+'T'+m[4]+':'+m[5]+':'+(m[6]??'00')+'+08:00');
  const n=text.match(/\|\s*(\d\d)-(\d\d) (\d\d):(\d\d)\s*\|/);
  if(n) {
    const y=new Date(now+8*H).getUTCFullYear();
    const parse=yr=>Date.parse(yr+'-'+n[1]+'-'+n[2]+'T'+n[3]+':'+n[4]+':00+08:00');
    return parse(y)>now+300000?parse(y-1):parse(y);
  }
}
export function parseSource(s,text,modified,now) {
  const rows=new Map();
  let stamp=0, total=0;
  function add(key,label,at) {
    if(!endpoint(key) || rows.size>=3500) return;
    total++;
    if(!fresh(at,now,s.hours)) return;
    const unicom=/(联通|unicom|(?:^|[\s#|,])cu(?:$|[\s#|,]))/i.test(label);
    const south=unicom && /广东|广州|深圳|佛山|东莞|华南|guangdong|guangzhou|shenzhen/i.test(label);
    const hint=/中转|relay/i.test(label)?'中转':/反代|reverse/i.test(label)?'反代':s.hint;
    stamp=Math.max(at,stamp);
    const affinity=south?2:unicom?1:0;
    if(!rows.has(key) || rows.get(key).affinity<affinity) rows.set(key,{key,affinity,at,hint});
  }
  if(s.kind==='hub') {
    const doc=JSON.parse(text);
    for(const x of doc.pools??[]) {
      if(x.family!==4 || !x.published || !['unicom','national'].includes(x.isp)) continue;
      for(const line of x.ips) add(line.ip+':443',x.isp,Number(doc.updated_at)*1000);
    }
  } else if(s.kind==='wet') {
    for(const m of text.matchAll(/<tr\b[^>]*>([\s\S]*?)<\/tr>/gi)) {
      const line=m[1].replace(/<[^>]*>/g,' ').replace(/\s+/g,' ');
      const ip=line.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/)?.[0];
      if(ip && /联通|移动|电信/.test(line)) add(ip+':443',line,localTime(line,now));
    }
  } else {
    check(!/<(?:html|script|body|!doctype)\b/i.test(text),'format');
    let at=modified;
    const lines=text.replace(/^\uFEFF/,'').trim().split(/\r?\n/);
    let processed=0;
    for(const raw of lines) {
      const line=raw.trim();
      if(!line || line.length>400) continue;
      if(/^(?:#.*(?:scanned at|更新|updated)|.*updated\.at#|[^#]+#.*优选.*\|\s*\d\d-\d\d \d\d:\d\d)/i.test(line)) {
        // Do not interpret synthetic timestamp header addresses as candidates.
        const t=localTime(line,now);
        if(t!==undefined) at=Math.min(t,modified);
        continue;
      }
      if(line.startsWith('#') || /^(?:ip|地址)(?:地址)?[,，]/i.test(line)) continue;
      processed++;
      const m=/^((?:\d{1,3}\.){3}\d{1,3})(?::(\d{1,5}))?(?=$|[,\s#，|])/.exec(line);
      if(!m) continue;
      const port=m[2]??line.slice(m[1].length).match(/^,\s*(\d{2,5})(?=,|$)/)?.[1]??443;
      add(m[1]+':'+port,line,at);
      if(rows.size>=3500) break;
    }
    check(total>=processed*0.5,'format');
  }
  check(rows.size>=P.minRows,total>=P.minRows?'stale':'few');
  return {rows,stamp};
}
export async function loadSource(s,now,get=read) {
  let url=s.url, modified;
  if(s.kind==='git') {
    const path='/repos/'+s.repo+'/commits?per_page=1&path='+encodeURIComponent(s.path);
    const commit=(await api(path,get))[0];
    check(/^[a-f0-9]{40}$/.test(commit?.sha),'commit');
    modified=Date.parse(commit.commit.committer.date);
    check(fresh(modified,now,s.hours),'stale');
    url=url.replace('/HEAD/','/'+commit.sha+'/');
  }
  if(s.kind==='web') await robots(safeURL(url),get);
  const res=await get(url);
  return parseSource(s,res.text,modified??res.modified,now);
}
function family(s) {
  if(s.repo) return 'gh/'+s.repo.split('/')[0].toLowerCase();
  const parts=new URL(s.url).hostname.split('.');
  return parts.slice(-2).join('.');
}
export function mirror(a,b) {
  const ips=rows=>new Set([...rows.keys()].map(k=>k.split(':')[0]));
  const left=ips(a),right=ips(b);
  let n=0;
  for(const key of left) if(right.has(key)) n++;
  return n>=P.minRows && n>=P.overlap*Math.min(left.size,right.size);
}
function restore(x) {
  if(!x || typeof x.url!=='string') return;
  const s=x.kind==='git'?gitSource(x.repo,x.path):linked(x.url);
  if(s && s.url===x.url && s.id===x.id) return s;
}
function trim(s,now) {
  s.dynamic=(s.dynamic??[]).map(restore).filter(Boolean).filter(x=>{
    const h=s.health[x.id];
    return !h || now-(h.lastOK||h.added)<P.lifetime;
  });
  const live=new Set([...SEEDS,...s.dynamic].map(x=>x.id));
  for(const id of Object.keys(s.health)) if(!live.has(id)) delete s.health[id];
}
export async function sources(state,now,{find=discover,load=loadSource,delay=sleep}={}) {
  state.health??={};
  trim(state,now);
  let discovery={skipped:true};
  const due=!state.searchAt || now-state.searchAt>=P.discoverEvery;
  if(due) {
    state.searchAt=now;
    state.cursor=(state.cursor??0)+1;
    try {
      const r=await find(now,state.cursor-1,read,[...SEEDS,...state.dynamic]);
      discovery={...r.events,added:0};
      for(const item of r.found) {
        const x=restore(item);
        if(!x || [...SEEDS,...state.dynamic].some(y=>y.url===x.url)) continue;
        if(state.dynamic.length>=P.maxDynamic) {
          const rank=s=>{
            const h=state.health[s.id];
            return (h?.fails??0)*1000 + (h?.stage==='active'?0:100) +
              (now-(h?.added??now))/(24*H);
          };
          state.dynamic.sort((a,b)=>rank(b)-rank(a));
          // Rotate one old healthy slot only when all slots are healthy.
          if(rank(state.dynamic[0])<100 && discovery.added) break;
          state.dynamic.shift();
        }
        state.dynamic.push(x);
        discovery.added++;
      }
      trim(state,now);
    } catch(e) {discovery={error:cause(e)};}
  }
  const initial=new Set(SEEDS.map(x=>x.id));
  const available=state.dynamic.filter(x=>(state.health[x.id]?.retry??0)<=now);
  available.sort((a,b)=>(state.health[a.id]?.checked??0)-(state.health[b.id]?.checked??0));
  const all=[...SEEDS,...state.dynamic], selected=new Set(available.slice(0,P.maxDynamicFetch).map(x=>x.id));
  const stats=[],todo=[];
  for(const s of all) {
    const h=state.health[s.id]??={added:now,stage:initial.has(s.id)?'active':'trial',passes:0,fails:0};
    if(h.retry>now || (!initial.has(s.id)&&!selected.has(s.id))) {
      stats.push({id:s.id,status:h.retry>now?'cooldown':'rotation'});
    } else todo.push(s);
  }
  todo.sort((a,b)=>Number(state.health[b.id].stage==='active')-Number(state.health[a.id].stage==='active'));
  const pending=new Map();
  const result=await pool(todo,4,async (s,i)=>{
    const host=new URL(s.url).hostname, previous=pending.get(host);
    let unlock;
    pending.set(host,new Promise(resolve=>{unlock=resolve;}));
    try {
      if(previous) {await previous; await delay(450);}
      else if(i) await delay(250+(i%4)*130);
      const {rows,stamp}=await load(s,now);
      return {s,rows,stamp};
    } catch(e) {return {s,error:cause(e)};}
    finally {unlock();}
  });
  const active=[], seen=[], candidates=new Map();
  for(const {s,rows,stamp,error} of result) {
    const h=state.health[s.id], group=family(s);
    const copy=rows && seen.find(other=>mirror(rows,other.rows));
    if(rows) {
      const fingerprint=hash([...rows.keys()].sort().join(','));
      if(h.fingerprint!==fingerprint) {h.fingerprint=fingerprint;h.changed=now;}
    }
    const status=copy?'mirror':error || (now-h.changed>48*H?'unchanged':null);
    h.checked=now;
    if(status) {
      if(status==='http429') h.retry=now+2*H;
      else {
        h.fails++;
        h.passes=0;
        if(h.fails>=P.strikeLimit) {
          h.stage='disabled';
          h.retry=now+P.cool*Math.min(8,2**(h.fails-P.strikeLimit));
        }
      }
      stats.push({id:s.id,status,copyOf:copy?.id,stage:h.stage,count:rows?.size??0});
      continue;
    }
    if(h.stage==='disabled') h.stage='trial';
    if(!h.passes || now-h.lastOK>=P.trialInterval) {h.passes++; h.lastOK=now;}
    h.fails=0;
    h.retry=0;
    if(h.passes>=2) h.stage='active';
    stats.push({id:s.id,status:h.stage,count:rows.size,updated:stamp});
    seen.push({id:s.id,rows});
    if(h.stage!=='active') continue;
    active.push(s.id);
    for(const row of rows.values()) {
      if(!candidates.has(row.key)) candidates.set(row.key,[]);
      candidates.get(row.key).push({...row,id:s.id,label:s.label,group,expiry:row.at+s.hours*H});
    }
  }
  return {candidates,active,stats,discovery};
}

// Only attribute probe failures to a source when other pools are working.
export function accountForFailures(state,data,tests,now) {
  if(Object.values(tests).filter(t=>t.ok).length<2) return;
  const tested=new Map();
  for(const [key,t] of Object.entries(tests)) {
    for(const id of new Set((data.candidates.get(key)??[]).map(x=>x.id))) {
      const group=tested.get(id)??{passed:0,total:0};
      group.total++;
      if(t.ok) group.passed++;
      tested.set(id,group);
    }
  }
  for(const [id,group] of tested) {
    const h=state.health?.[id];
    if(!h) continue;
    if(group.passed) {h.dry=0;h.misses=0;continue;}
    h.dry=(h.dry??0)+1;
    h.misses=(h.misses??0)+group.total;
    if(h.dry>=3 && h.misses>=6) {
      h.stage='disabled';h.passes=0;h.retry=now+P.cool;h.dry=0;h.misses=0;
      const row=data.stats.find(x=>x.id===id);
      if(row) row.status='probe-cooldown';
    }
  }
}
