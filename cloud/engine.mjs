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
// File feedback channel: ip/feedback.json, written by the maintainer (Muse)
// from the user's real playback reports, e.g.
// {"entries":[{"key":"1.2.3.4:443","verdict":"avoid","until":<epoch ms>}]}.
// Unlike the workflow_dispatch input it can cover several entries at once and
// entries no longer on the list. Applied only when the file content changes
// (hash tracked in state), so a later workflow-input verdict can override it.
// Malformed entries are ignored rather than failing the round; expiry is
// capped at 7 days so a typo cannot ban an entry forever. To lift an avoid
// early, write a "good" entry for the same key.
export function fileFeedback(text,state,now) {
  state.votes??={};
  if(!text?.trim()) return 0;
  const digest=hash(text);
  if(state.feedbackHash===digest) return 0;
  state.feedbackHash=digest;
  let doc;
  try { doc=JSON.parse(text); } catch { return 0; }
  const entries=Array.isArray(doc)?doc:doc?.entries;
  if(!Array.isArray(entries)) return 0;
  let applied=0;
  for(const e of entries.slice(0,64)) {
    if(!e || !endpoint(e.key) || !['good','slow','avoid'].includes(e.verdict) ||
      !Number.isFinite(e.until) || e.until<=now) continue;
    state.votes[e.key]={verdict:e.verdict,until:Math.min(e.until,now+7*DAY)};
    applied++;
  }
  return applied;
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
  const choice=[],picked=new Set(),prefixes=new Set(),used=new Map(),usedGroup=new Map();
  function push(key) {
    const item=catalog.get(key);
    // One entry per /24, incumbents included: same-subnet entries share fate
    // on the user's line and waste probe slots.
    if(!item || picked.has(ipv4(key)) || prefixes.has(prefix(key)) ||
      choice.length>=P.probeCount) return;
    choice.push(key);
    picked.add(ipv4(key)); prefixes.add(prefix(key));
    used.set(item.sourceId,(used.get(item.sourceId)??0)+1);
    for(const g of item.groups) usedGroup.set(g,(usedGroup.get(g)??0)+1);
  }
  for(const k of previous) push(k);
  push(state.race?.key);
  for(const k of Object.keys(state.votes)) if(state.votes[k].verdict==='good') push(k);
  const round=Math.floor(now/(H/2));
  const bins=[[],[]];
  for(const a of catalog.values()) {
    const last=state.history[a.key]?.at??0;
    const runs=state.history[a.key]?.runs;
    // Cloud metrics correlate weakly with the user's Guangdong Unicom line,
    // so Unicom-labelled sources and multi-source consensus dominate the
    // exploration priority; randomness is only a tie-breaker. Entries that
    // qualified in a recent round but were not published get retested first.
    const priority=Math.min(3,a.groups.length-1)*4 + a.affinity*6 +
      (typeof runs?.at(-1)==='number'?3:0) +
      Math.min(4,(now-last)/H) + parseInt(hash(round+a.key).slice(0,6),16)/0x1000000*1.5;
    bins[Number(!cf(ipv4(a.key)))].push({...a,priority});
  }
  // Explore on-range and off-range (reverse-proxy/relay) addresses 3:1.
  // Off-range candidates failed cloud validation far more often in early
  // rounds; they still compete, but no longer take half the probe slots.
  // No quotas at publication.
  for(const bin of bins) bin.sort((a,b)=>b.priority-a.priority);
  for(let n=0;choice.length<P.probeCount;n++) {
    const want=n%4===3?1:0;
    const bin=bins[want].length?bins[want]:bins[1-want];
    if(!bin.length) break;
    let idx=-1,best=-Infinity;
    for(let i=0;i<bin.length;i++) {
      const item=bin[i];
      if(picked.has(ipv4(item.key)) || prefixes.has(prefix(item.key))) continue;
      const value=item.priority-(used.get(item.sourceId)??0)*2-
        Math.max(0,...item.groups.map(g=>usedGroup.get(g)??0))*2;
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
  // User-verified good entries that pass this round are always retained,
  // even if one slow cloud segment dragged their score down: real playback
  // on the user's line outranks cloud metrics. Still one per /24.
  for(const x of qualified.filter(x=>x.vote===1)) {
    if(chosen.length>=P.limit) break;
    if(!chosen.some(y=>ipv4(y.key)===ipv4(x.key) || prefix(y.key)===prefix(x.key)))
      chosen.push(x);
  }
  while(chosen.length<P.limit) {
    const groups=new Set(chosen.flatMap(x=>x.groups));
    // Backups favour Unicom-labelled and multi-source entries over raw cloud
    // score, which predicts the user's line only weakly. Hard one-per-/24.
    const value=x=>x.score+10*x.vote+(previous.includes(x.key)?9:0)+
      (x.affinity??0)*6+Math.min(3,x.groups.length-1)*4+
      (x.groups.some(g=>!groups.has(g))?6:0);
    const next=qualified.filter(x=>!chosen.some(y=>ipv4(y.key)===ipv4(x.key) ||
      prefix(y.key)===prefix(x.key)))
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
    Math.min(3,c.groups.length-1)*3+4*c.affinity+Math.min(ok.length-1,5)).toFixed(2);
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
export async function round({now,old='',input='',fileInput='',state={},collect=sources,measure=probe}) {
  const previous=oldKeys(old);
  state.history??={};
  const applied=fileFeedback(fileInput,state,now);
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
    previousCount:previous.length,feedbackApplied:applied};
  return {state,audit,body:publish?entries.map(line).join('\n')+'\n':null};
}
