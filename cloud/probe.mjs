import { POLICY as P, BENCH } from './config.mjs';
import { endpoint, check, request, cause, pool, sleep } from './net.mjs';

export const TRACE = 'www.cloudflare.com';
export function traceOK(r) {
  const text=r.body.toString('utf8');
  check(r.headers['cf-ray'] && /^text\/plain\b/i.test(r.headers['content-type']) &&
    /^h=www\.cloudflare\.com\r?$/m.test(text) &&
    /^colo=[A-Z]{3}\r?$/m.test(text) && /^tls=TLSv1\.[23]\r?$/m.test(text),'trace');
  // Trace also contains the runner address. Never log or retain the raw response.
}
export function segment(r) {
  check(r.headers['cf-ray'] && /^application\/octet-stream\b/i.test(r.headers['content-type']) &&
    !r.headers['cf-mitigated'] && !/^\s*<(?:!doctype|html|script)/i.test(r.body.toString('ascii',0,80)),'content');
  check(r.body.length===P.bytes,'length');
  check(r.first>=0 && r.first<=P.startMs,'first');
  check(r.gap>=0 && r.gap<=P.gapMs,'gap');
  check(r.total>0 && r.total>=r.first && r.total<=P.totalMs,'duration');
  check(P.bytes*8/(1000*Math.ceil(r.total))>=P.minMbps,'sustain');
  return [Math.ceil(r.first), Math.ceil(r.gap), Math.ceil(r.total)];
}

// Higher is better. Performance above a modest ceiling doesn't win extra points.
export function metrics(samples) {
  check(samples.length===P.waves*P.perWave,'incomplete');
  const times=samples.map(s=>s[2]).sort((a,b)=>a-b);
  const worst=times.at(-1), mid=(times[2]+times[3])/2;
  const gap=Math.max(...samples.map(s=>s[1])), first=Math.max(...samples.map(s=>s[0]));
  const tail=Math.min(1,300/worst);
  const even=Math.min(1,Math.max(150,mid)/worst);
  const score=+(100*(0.48*tail+0.25*even+0.17*(1-gap/P.gapMs)+
    0.10*(1-first/P.startMs))).toFixed(2);
  return {ok:true, score, worstMs:worst, gapMs:gap, firstMs:first, samples};
}
export async function probe(keys, {send=request,wait=sleep}={}) {
  const records=keys.map(key=>({key,samples:[]}));
  for(let wave=0;wave<P.waves;wave++) {
    const live=records.filter(x=>!x.reason);
    if (!live.length) break;
    if(wave) await wait(P.separate);
    await pool(live,P.parallel,async rec=>{
      let phase='trace';
      try {
        const target=endpoint(rec.key);
        check(target,'target');
        traceOK(await send({...target,host:TRACE,path:'/cdn-cgi/trace',limit:4096,timeout:4000}));
        phase='down';
        for(let i=0;i<P.perWave;i++) {
          if(i) await wait(P.pause);
          rec.samples.push(segment(await send({...target,host:BENCH,
            path:'/__down?bytes='+P.bytes,limit:P.bytes,timeout:P.totalMs})));
        }
      } catch(e) {rec.reason=phase+'-'+cause(e);}
    });
  }
  return Object.fromEntries(records.map(r=>[r.key,r.reason?
    {ok:false,reason:r.reason,completed:r.samples.length}:metrics(r.samples)]));
}
