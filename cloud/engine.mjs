import { POLICY as P, DAY, H, SOURCE_TRUST, DEFAULT_TRUST, SUBNET_PRIOR } from './config.mjs';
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
export const trustOf=(id,type)=>id==='rev'&&type==='CF段'
  ?{weight:-10,probeCap:1,publishCap:1}:(SOURCE_TRUST[id]??DEFAULT_TRUST);
export const subnetPrior=key=>SUBNET_PRIOR[key.split('.').slice(0,2).join('.')]??0;
function summarize(key,rows) {
  const groups=[...new Set(rows.map(r=>r.group))];
  const affinity=Math.max(...rows.map(x=>x.affinity));
  // Attribute a multi-source candidate to its most trusted source, so an IP
  // listed by both a demoted pool and CFHub counts as CFHub evidence.
  const type=cf(ipv4(key))?'CF段':rows.some(x=>x.hint==='中转')?'中转候选':
    rows.some(x=>x.hint==='反代')?'反代候选':'非CF段';
  const best=[...rows].sort((a,b)=>trustOf(b.id,type).weight-trustOf(a.id,type).weight ||
    b.affinity-a.affinity || a.id.localeCompare(b.id))[0];
  return {key,groups,affinity,type,source:best.label,sourceId:best.id,
    sourceIds:[...new Set(rows.map(r=>r.id))],trust:trustOf(best.id,type).weight};
}
function prepare(data,state,previous,now) {
  const pool=new Map(data.candidates);
  const live=new Set(data.stats.filter(x=>['active','rotation'].includes(x.status)).map(x=>x.id));
  for(const [key,rec] of Object.entries(state.recent??{})) {
    if(pool.has(key) || now-rec.seen>=P.recent) continue;
    const evidence=rec.rows.filter(r=>live.has(r.id) && r.expiry>=now);
    // A user-verified good entry must survive its source having a bad round
    // (CFHub network error / GSlege stale on 2027-01-02 dropped two good
    // entries). It still has to pass this round's probe to be published.
    if(evidence.length) pool.set(key,evidence);
    else if(state.votes[key]?.verdict==='good' && rec.rows.length) pool.set(key,rec.rows);
  }
  const catalog=new Map();
  for(const [key,rows] of pool) {
    if(!endpoint(key) || state.votes[key]?.verdict==='avoid') continue;
    const valid=rows.filter(r=>r.expiry>=now || state.votes[key]?.verdict==='good');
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
  // Retest only the incumbent leader, the sticky challenger and user-verified
  // good entries. Retesting all 12 previous entries burned a third of the
  // probe budget on backups cloud scores already misjudged once; the rest
  // re-enter through exploration if their source still lists them.
  push(previous[0]);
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
    // Source trust dominates: on 2027-01-02 the demoted pools' cloud winners
    // were unreachable on the user's line while CFHub/vvHan/GSlege entries
    // worked. Affinity (Unicom label) is kept small because WeTest/CFYes
    // carry the label too and still failed locally.
    const priority=a.trust + Math.min(3,a.groups.length-1)*3 + a.affinity*3 +
      subnetPrior(a.key) + (typeof runs?.at(-1)==='number'?3:runs?.length?-10:0) +
      (runs?.at(-2)===null?-5:0) +
      Math.min(4,(now-last)/H) + parseInt(hash(round+a.key).slice(0,6),16)/0x1000000*1.5;
    bins[Number(!cf(ipv4(a.key)))].push({...a,priority});
  }
  // Reserve real probe slots for off-range (reverse-proxy/relay) entries:
  // previously they got a 1-in-4 share after incumbents and only 2 true
  // reverse-proxy candidates were tested, both failing the gate. Now up to
  // offRangeQuota off-range candidates are selected first (reverse/relay
  // hints ahead of unknown non-CF), then CF-range candidates fill the rest.
  // Per-source probe caps stop demoted pools flooding the budget.
  for(const bin of bins) bin.sort((a,b)=>b.priority-a.priority);
  function take(bin,relax=false) {
    let idx=-1,best=-Infinity;
    for(let i=0;i<bin.length;i++) {
      const item=bin[i];
      if(picked.has(ipv4(item.key)) || prefixes.has(prefix(item.key))) continue;
      if(!relax && (used.get(item.sourceId)??0)>=trustOf(item.sourceId,item.type).probeCap) continue;
      const value=item.priority-(used.get(item.sourceId)??0)*1.2-
        Math.max(0,...item.groups.map(g=>usedGroup.get(g)??0))*0.5;
      if(value>best) {idx=i;best=value;}
    }
    if(idx<0) return false;
    push(bin.splice(idx,1)[0].key);
    return true;
  }
  const off=bins[1].sort((a,b)=>
    Number(['反代候选','中转候选'].includes(b.type))-
    Number(['反代候选','中转候选'].includes(a.type)) || b.priority-a.priority);
  let offTaken=choice.filter(k=>!cf(ipv4(k))).length;
  while(choice.length<P.probeCount && offTaken<P.offRangeQuota && take(off)) offTaken++;
  while(choice.length<P.probeCount && take(bins[0])) {}
  while(choice.length<P.probeCount && take(off)) {}
  // Caps are a priority, not a hard wall: if trusted pools cannot fill the
  // probe budget, demoted candidates still get tested rather than wasting
  // slots. They were simply picked last.
  while(choice.length<P.probeCount && take(bins[0],true)) {}
  while(choice.length<P.probeCount && take(off,true)) {}
  return {catalog,choice};
}
export function rank(qualified,previous,state,now) {
  // Leader selection uses trust-adjusted score, not raw cloud score: a
  // demoted pool's cloud winner must not take the top slot on metrics that
  // already proved meaningless on the user's line.
  const rankScore=x=>x.score+(x.trust??trustOf(x.sourceId,x.type).weight)*0.8+subnetPrior(x.key);
  qualified.sort((a,b)=>b.vote-a.vote || rankScore(b)-rankScore(a) || a.key.localeCompare(b.key));
  const current=qualified.find(x=>x.key===previous[0]);
  const leader=qualified[0];
  let top=leader;
  const last=state.race;
  delete state.race;
  if(current && leader.key!==current.key && leader.vote===current.vote) {
    top=current;
    const better=x=>x.key!==current.key && x.vote===current.vote && rankScore(x)>=rankScore(current)*P.margin;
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
  // Reverse-proxy/relay entries that passed the same dual-domain gate get a
  // small publication quota, so a validated proxy is not crowded out by a
  // dozen CF-range entries with inflated cloud scores. No quota ever admits
  // an entry that failed validation.
  const isReverse=x=>['反代候选','中转候选'].includes(x.type);
  let reverse=chosen.filter(isReverse).length;
  const value=x=>rankScore(x)+10*x.vote+(previous.includes(x.key)?4:0)+
    (x.affinity??0)*2+Math.min(3,x.groups.length-1)*3;
  const byValue=(a,b)=>value(b)-value(a) || a.key.localeCompare(b.key);
  const free=x=>!chosen.some(y=>ipv4(y.key)===ipv4(x.key) || prefix(y.key)===prefix(x.key));
  for(const x of qualified.filter(x=>isReverse(x)&&free(x)).sort(byValue)) {
    if(reverse>=P.reverseQuota || chosen.length>=P.limit) break;
    chosen.push(x); reverse++;
  }
  // General fill with per-source publish caps: demoted pools contribute at
  // most one trial entry each, at the tail, instead of half the list.
  const perSource=new Map();
  for(const x of chosen) perSource.set(x.sourceId,(perSource.get(x.sourceId)??0)+1);
  while(chosen.length<P.limit) {
    const groups=new Set(chosen.flatMap(x=>x.groups));
    const next=qualified.filter(x=>free(x) &&
      (perSource.get(x.sourceId)??0)<trustOf(x.sourceId,x.type).publishCap)
      .sort((a,b)=>value(b)+(b.groups.some(g=>!groups.has(g))?3:0)-
        (value(a)+(a.groups.some(g=>!groups.has(g))?3:0)))[0];
    if(!next) break;
    chosen.push(next);
    perSource.set(next.sourceId,(perSource.get(next.sourceId)??0)+1);
  }
  // Same principle at publication: caps order the list, but if trusted
  // qualified entries cannot fill it, remaining qualified entries append at
  // the tail instead of publishing a short list.
  while(chosen.length<P.limit) {
    const next=qualified.filter(free).sort(byValue)[0];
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
    Math.min(3,c.groups.length-1)*3+2*c.affinity+0.5*c.trust+
    subnetPrior(c.key)+Math.min(ok.length-1,5)).toFixed(2);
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
