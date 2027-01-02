import https from 'node:https';
import { Resolver } from 'node:dns/promises';
import { isIPv4, isIP } from 'node:net';
import { createHash } from 'node:crypto';
import { BLOCKS, PORTS, REPO } from './config.mjs';

export const hash = s => createHash('sha256').update(s).digest('hex').slice(0,12);
export const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
export function check(ok, code) {
  if (!ok) throw Object.assign(new Error(code), {reason:code});
}
export function cause(e) {
  return e?.reason ?? (/^(?:CERT_|ERR_TLS|UNABLE_TO_|DEPTH_ZERO|SELF_SIGNED)/.test(e?.code) ?
    'tls' : 'network');
}
export async function pool(values, n, fn) {
  let at = 0;
  const out = [];
  await Promise.all(Array.from({length:Math.min(n,values.length)}, async () => {
    while (at < values.length) {
      const i = at++;
      out[i] = await fn(values[i], i);
    }
  }));
  return out;
}
const num = ip => ip.split('.').reduce((a,b)=>a*256+Number(b),0);
function networks(list) {
  const ranges = list.map(c => {
    const [ip,bits] = c.split('/');
    return [num(ip),num(ip)+2**(32-Number(bits))];
  });
  return ip => isIPv4(ip) && ranges.some(([lo,hi])=>num(ip)>=lo && num(ip)<hi);
}
const reserved = networks([
  '0.0.0.0/8','10.0.0.0/8','100.64.0.0/10','127.0.0.0/8','169.254.0.0/16',
  '172.16.0.0/12','192.0.0.0/24','192.0.2.0/24','192.31.196.0/24',
  '192.52.193.0/24','192.88.99.0/24','192.168.0.0/16','192.175.48.0/24',
  '198.18.0.0/15','198.51.100.0/24','203.0.113.0/24','224.0.0.0/3',
  '168.63.129.16/32'
]);
export const publicIP = ip => typeof ip === 'string' && isIPv4(ip) && !reserved(ip);
export const cf = networks(BLOCKS);
export function endpoint(key) {
  const m = /^([\d.]+):([1-9]\d{1,4})$/.exec(key);
  if (m && publicIP(m[1]) && PORTS.includes(+m[2])) return {ip:m[1],port:+m[2]};
}
export function safeURL(input) {
  const u = new URL(input);
  check(u.protocol==='https:' && !u.port && !u.username && !u.password &&
    !u.hash && !isIP(u.hostname) && u.hostname.length<=200 &&
    /^(?:[a-z0-9-]+\.)+[a-z]{2,32}$/.test(u.hostname) &&
    !/\.(?:local|internal|invalid|test|localhost|onion|arpa)$/.test(u.hostname),'url');
  return u;
}
async function resolve(host) {
  const answers = await new Resolver({timeout:2000,tries:1}).resolve4(host);
  check(answers.length && answers.every(publicIP),'dns');
  return answers[0]; // Pin the checked DNS answer for fetching a source only.
}

// HTTPS to an explicitly pinned public IP. No redirects, cookies, implicit proxy or connection reuse.
export function request({ip,port=443,host,path,limit,timeout,headers={}}) {
  check(publicIP(ip) && PORTS.includes(port),'target');
  return new Promise((resolve,reject)=>{
    const start = performance.now();
    let size=0, first, gap=0, prev, chunks=[];
    const req = https.request({
      hostname:ip, port, servername:host, method:'GET', path, agent:false,
      family:4, rejectUnauthorized:true, minVersion:'TLSv1.2',
      headers:{'User-Agent':'BestCFVideo/1.0 (+https://github.com/'+REPO+')',
        'Accept-Encoding':'identity', ...headers, Host:host, Connection:'close'}
    });
    const timer = setTimeout(()=>fail('timeout'),timeout);
    function fail(reason,region) {
      clearTimeout(timer);
      req.destroy();
      reject(Object.assign(new Error(reason),{reason,region}));
    }
    req.on('error',e=>{clearTimeout(timer);reject(e);});
    req.on('response',res=>{
      const h=res.headers;
      res.on('error',()=>fail('body'));
      if (!res.socket.authorized || res.socket.remoteAddress!==ip) return fail('tls');
      if (res.statusCode!==200) {
        const region=host==='www.bing.com' && /^https:\/\/cn\.bing\.com\/search\?/.test(h.location)
          ? 'cn.bing.com':undefined;
        return fail('http'+res.statusCode,region);
      }
      if (h['cf-mitigated']==='challenge') return fail('challenge');
      if ((h['content-encoding']??'identity')!=='identity') return fail('encoding');
      if (+h['content-length'] > limit) return fail('oversize');
      res.on('data',chunk=>{
        const t=performance.now();
        if (first===undefined) first=t-start;
        if (prev!==undefined) gap=Math.max(gap,t-prev);
        prev=t;
        size+=chunk.length;
        if (size>limit) return fail('oversize');
        chunks.push(chunk);
      });
      res.on('end',()=>{
        clearTimeout(timer);
        if (!res.complete || size===0) return fail('body');
        const t=performance.now();
        resolve({headers:h, body:Buffer.concat(chunks), first, gap:Math.max(gap,t-prev), total:t-start});
      });
    });
    req.end();
  });
}
export async function read(url,{limit=400000,timeout=5500,api=false}={}) {
  const u=safeURL(url);
  const headers={};
  if(api) {
    check(u.hostname==='api.github.com' && /^\/(?:repos|search)\//.test(u.pathname),'api');
    if(process.env.GH_TOKEN) headers.Authorization='Bearer '+process.env.GH_TOKEN;
    headers.Accept='application/vnd.github+json';
  }
  const res=await request({ip:await resolve(u.hostname), host:u.hostname,
    path:u.pathname+u.search, limit,timeout,headers});
  return {text:res.body.toString('utf8'), modified:Date.parse(res.headers['last-modified'])};
}
export async function api(path, get=read) {
  const res=await get('https://api.github.com'+path,{api:true,limit:1500000});
  return JSON.parse(res.text);
}
