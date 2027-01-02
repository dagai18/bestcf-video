import { POLICY as P, DAY, H } from './config.mjs';
import { check, endpoint, cf, hash } from './net.mjs';
import { metrics, probe } from './probe.mjs';
import { sources, accountForFailures } from './sources.mjs';

export function oldKeys(text='') {
  return [...new Set(text.split(/\r?\n/).map(x=>x.split('#')[0].trim()).filter(endpoint))].slice(0,P.limit);
}
export function feedback(input,state,previous,now) {
  state.votes??={};
  for(const [k,v] of Object.entries(state.votes)) if(v.until<=now) delete state.votes[k];
  if(!input.trim()) return;
  const parts=input.trim().split(/\s+/), [key,load,stalls]=parts;
  check(parts.length===3 && previous.includes(key) && endpoint(key) &&
    /^\d{1,3}(?:\.\d{1,2})?$/.test(load) && /^\d{1,3}$/.test(stalls),'feedback');
  const verdict=+stalls>0 || +load>=10?'avoid':+load<=4?'good':'slow';
  state.votes[key]={verdict,until:now+(verdict==='good'?7:3)*DAY};
}
const prefix=key=>key.split('.').slice(0,3).join('.');
const ipv4=key=>key.split(':')[0];
function summarize(key,rows) {
  const groups=[...new Set(rows.map(r=>r.group))];
  const affinity=Math.max(...rows.map(x=>x.affinity));
  const best=[...rows].sort((a,b)=>b.affinity-a.affinity || a.id.localeCompare(b.id))[0];
  const type=cf(ipv4(key))?'CF段':rows.some(x=>x.hint==='中转')?'中转候选':
    rows.some(x=>x.hint==='反代')?'反代候选':'非CF段';
  return {key,groups,affinity,type,source:best.label,sourceId:best.id};
}
function prepare(data,state,previous,now) {
  const pool=new Map(data.candidates);
  const live=new Set(data.stats.filter(x=>['active','rotation'].includes(x.status)).map(x=>x.id));
  for(const [key,rec] of Object.entries(state.recent??{})) {
    if(pool.has(key) || now-rec.seen>=P.recent) continue;
    const evidence=rec.rows.filter(r=>live.has(r.id) && r.expiry>=now);
    if(evidence.length) pool.set(key,evidence);
  }
  const catalog=new Map();
  for(const [key,rows] of pool) {
    if(!endpoint(key) || state.votes[key]?.verdict==='avoid') continue;
    const valid=rows.filter(r=>r.expiry>=now);
    if(valid.length) catalog.set(key,summarize(key,valid));
  }
  const choice=[],picked=new Set(),prefixes=new Set(),used=new Map();
  function push(key) {
    const item=catalog.get(key);
    if(!item || picked.has(ipv4(key)) || choice.length>=P.probeCount) return;
    choice.push(key);
    picked.add(ipv4(key)); prefixes.add(prefix(key));
    used.set(item.sourceId,(used.get(item.sourceId)??0)+1);
  }
  for(const k of previous) push(k);
  push(state.race?.key);
  for(const k of Object.keys(state.votes)) if(state.votes[k].verdict==='good') push(k);
  const round=Math.floor(now/(H/2));
  const bins=[[],[]];
  for(const a of catalog.values()) {
    const last=state.history[a.key]?.at??0;
    const priority=Math.min(2,a.groups.length-1)*2 + a.affinity*1.6 +
      Math.min(4,(now-last)/H) + parseInt(hash(round+a.key).slice(0,6),16)/0x1000000*4;
    bins[Number(!cf(ipv4(a.key)))].push({...a,priority});
  }
  // Alternate exploration of listed on- and off-range addresses, without quotas at publication.
  for(const bin of bins) bin.sort((a,b)=>b.priority-a.priority);
  for(let n=0;choice.length<P.probeCount;n++) {
    const bin=bins[n%2].length?bins[n%2]:bins[1-n%2];
    if(!bin.length) break;
    let idx=-1,best=-Infinity;
    for(let i=0;i<bin.length;i++) {
      const item=bin[i];
      if(picked.has(ipv4(item.key))) continue;
      const value=item.priority-(used.get(item.sourceId)??0)*3-(prefixes.has(prefix(item.key))?3:0);
      if(value>best) {idx=i;best=value;}
    }
    if(idx<0) {bin.length=0;continue;}
    push(bin.splice(idx,1)[0].key);
  }
  return {catalog,choice};
}
export function rank(qualified,previous,state,now) {
  qualified.sort((a,b)=>b.vote-a.vote || b.score-a.score || a.key.localeCompare(b.key));
  const current=qualified.find(x=>x.key===previous[0]);
  const leader=qualified[0];
  let top=leader;
  const last=state.race;
  delete state.race;
  if(current && leader.key!==current.key && leader.vote===current.vote) {
    top=current;
    const better=x=>x.key!==current.key && x.vote===current.vote && x.score>=current.score*P.margin;
    // Preserve a credible contender across small order changes between challengers.
    const contender=qualified.find(x=>x.key===last?.key && better(x))??qualified.find(better);
    if(contender) {
      const same=last?.key===contender.key && last.against===current.key && now-last.at<=2*H;
      const advance=!same || now-last.at>=P.trialInterval;
      const wins=same?last.wins+Number(advance):1;
      if(wins>=P.wins) top=contender;
      else state.race={key:contender.key,against:current.key,wins,at:advance?now:last.at};
    }
  }
  if(!top) return [];
  const chosen=[top];
  while(chosen.length<P.limit) {
    const groups=new Set(chosen.flatMap(x=>x.groups));
    const value=x=>x.score+10*x.vote+(previous.includes(x.key)?9:0)+
      (x.groups.some(g=>!groups.has(g))?13:0)+
      (chosen.some(y=>prefix(y.key)===prefix(x.key))?0:28);
    const next=qualified.filter(x=>!chosen.some(y=>ipv4(y.key)===ipv4(x.key)))
      .sort((a,b)=>value(b)-value(a))[0];
    if(!next) break;
    chosen.push(next);
  }
  return chosen;
}
export function line(x) {
  const tag=x.affinity===2?'华南联通标':x.affinity===1?'联通标':'';
  return x.key+'#'+[x.source,tag,x.type,'云测双域TLS6段',ipv4(x.key)].filter(Boolean).join('-');
}
function evaluate(c,test,state,now) {
  const h=state.history[c.key]??={runs:[]};
  h.at=now;
  h.runs=[...h.runs,test?.ok?test.score:null].slice(-10);
  if(!test?.ok) return;
  const ok=h.runs.filter(x=>x!==null);
  const stable=ok.reduce((a,b)=>a+b,0)/ok.length;
  const reliability=(ok.length+2)/(h.runs.length+2);
  const score=+((0.63*test.score+0.37*stable)*reliability +
    Math.min(3,c.groups.length-1)*2+2*c.affinity+Math.min(ok.length-1,5)).toFixed(2);
  const flag=state.votes[c.key]?.verdict;
  return {...c,score,vote:flag==='good'?1:flag==='slow'?-1:0};
}
export function validTest(t) {
  if(!t?.ok || !Array.isArray(t.samples) || t.samples.length!==P.perWave*P.waves) return false;
  if(!t.samples.every(s=>Array.isArray(s) && s.length===3 && s.every(Number.isSafeInteger) &&
    s[0]>=0 && s[0]<=P.startMs && s[1]>=0 && s[1]<=P.gapMs &&
    s[2]>=Math.max(1,s[0],s[1]) && s[2]<=P.totalMs && P.bytes*8/(1000*s[2])>=P.minMbps)) return false;
  return metrics(t.samples).score===t.score;
}
export async function round({now,old='',input='',state={},collect=sources,measure=probe}) {
  const previous=oldKeys(old);
  state.history??={};
  feedback(input,state,previous,now);
  for(const [key,h] of Object.entries(state.history)) if(now-h.at>2*DAY) delete state.history[key];
  const data=await collect(state,now);
  const {choice,catalog}=prepare(data,state,previous,now);
  const tests=await measure(choice);
  const qualified=[];
  const checked=Object.fromEntries(choice.map(key=>[key,catalog.get(key)]));
  for(const key of choice) {
    if(!validTest(tests[key])) tests[key]={ok:false,reason:tests[key]?.reason??'invalid',completed:tests[key]?.completed};
    const item=evaluate(catalog.get(key),tests[key],state,now);
    if(item) qualified.push(item);
  }
  accountForFailures(state,data,tests,now);
  const chosen=rank(qualified,previous,state,now);
  const publish=chosen.length>=2;
  const entries=publish?chosen:[];
  const recent={};
  if(!publish) delete state.race;
  const retain=publish?entries.map(x=>x.key):previous;
  for(const key of [...retain,state.race?.key,...Object.keys(state.votes)].filter(Boolean)) {
    if(data.candidates.has(key)) recent[key]={seen:now,rows:data.candidates.get(key)};
    else if(state.recent?.[key] && now-state.recent[key].seen<P.recent) recent[key]=state.recent[key];
  }
  state.recent=recent;
  state.lastRun=now;
  state.lastMode=publish?'published':'held';
  if(publish) state.lastPublished=now;
  const audit={at:now,mode:state.lastMode,lastPublished:state.lastPublished??null,discovery:data.discovery,
    sources:data.stats,pool:data.candidates.size,checked,tests,qualified,entries,race:state.race,
    previousCount:previous.length};
  return {state,audit,body:publish?entries.map(line).join('\n')+'\n':null};
}
