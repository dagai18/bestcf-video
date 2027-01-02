import { REPO, POLICY as P, ghURL } from './config.mjs';
import { api, check, hash, read, safeURL, cause, pool } from './net.mjs';

const relevant=/(?:cloudflare|bestcf|cf[-_ ]?(?:cdn|ip|pool|优选)|优选ip)/i;
const deny=/(?:notls|no[-_]tls|domain|cidr|warp|subscription|vless|trojan|clash|password|secret|token|private|config|\/\.|\.{2}|[a-z0-9_-]{33,})/i;
const fileOK=path=>path.length<=100 && !deny.test(path) &&
  /^(?:[a-z0-9_-]{1,28}\/){0,4}[a-z0-9][a-z0-9._-]{0,45}\.(?:txt|csv)$/i.test(path) &&
  /(?:ip|cf|proxy|relay|best|cu|all|add|tls|unicom|preferred|result|pool)/i.test(path);
export const repoOK=v=>typeof v==='string' && /^[\w-]{1,32}\/[a-z0-9._-]{1,40}$/i.test(v) &&
  !deny.test(v) && v.toLowerCase()!==REPO.toLowerCase();
export function gitSource(repo,path) {
  if (!repoOK(repo) || !fileOK(path)) return;
  const url=ghURL(repo,path), id='g'+hash(url);
  return {id,kind:'git',repo,path,url,label:'GH-'+repo.split('/')[0].slice(0,12)+'-'+id.slice(1,5),hours:12};
}
export function linked(input) {
  try {
    const u=safeURL(input);
    if(u.search || u.href.length>180 || deny.test(u.hostname)) return;
    const parts=u.pathname.slice(1).split('/');
    if(u.hostname==='raw.githubusercontent.com' || u.hostname==='github.com') {
      const repo=parts.splice(0,2).join('/');
      if(u.hostname==='github.com' && !['blob','raw'].includes(parts.shift())) return;
      if(parts[0]==='refs' && parts[1]==='heads') parts.splice(0,2);
      if(!['HEAD','main','master'].includes(parts.shift())) return;
      return gitSource(repo,parts.join('/'));
    }
    if(/(?:githubusercontent\.com|github\.com|jsdelivr\.net|github\.io|githubassets\.com|github\.dev)$/.test(u.hostname)) return;
    if(!fileOK(parts.join('/')) || !/(?:cloudflare|bestcf|cf|ip|unicom|relay|proxy)/i.test(u.hostname+u.pathname)) return;
    const id='w'+hash(u.href);
    return {kind:'web',url:u.href,id,hours:8,label:'Web-'+id.slice(1,7)};
  } catch {return;}
}
const robotsCache=new Map();
export async function robots(u,get) {
  // Conservative. Never follow an external redirect or bypass a robots exclusion.
  if(!robotsCache.has(u.origin)) robotsCache.set(u.origin,(async ()=>{
    try {
      const res=await get(u.origin+'/robots.txt',{limit:80000,timeout:3500});
      return res.text.split(/\r?\n/).map(s=>s.replace(/#.*/,'').trim())
        .filter(s=>/^disallow:\s*\//i.test(s))
        .map(s=>s.split(':').slice(1).join(':').trim().split(/[*$]/)[0]);
    } catch(e) {return cause(e)==='http404'?[]:['/'];}
  })());
  check(!(await robotsCache.get(u.origin)).some(x=>u.pathname.startsWith(x)),'robots');
}
function links(text) {
  return [...text.matchAll(/https:\/\/[a-z0-9.-]+\/[\w./-]{1,128}\.(?:txt|csv)(?=[\s"'<>),\]`]|$)/gi)]
    .map(x=>linked(x[0])).filter(Boolean);
}
const terms=['Cloudflare 优选IP','Cloudflare 反代 IP','bestcf ip','Cloudflare 联通',
  'cloudflare relay IP','Cloudflare 中转 优选','Cloudflare IP pool','CF 优选IP 广东'];
export async function discover(now,cursor=0,get=read,known=[]) {
  const events={}, found=new Map(), visited=new Set(known.map(x=>x.url));
  const add=list=>list.forEach(x=>{if(x && !visited.has(x.url)) found.set(x.url,x);});
  const term=terms[cursor%terms.length];
  const start=Date.now();
  const within=()=>Date.now()-start<22000;
  async function attempt(name,fn) {
    try { await fn(); events[name]='ok'; }
    catch(e) {events[name]=cause(e);}
  }
  await Promise.all([
    attempt('repos',async ()=>{
      const q=encodeURIComponent(term+' in:name,description fork:false archived:false');
      const repos=await api('/search/repositories?q='+q+'&sort=updated&per_page=15',get);
      const rows=(repos.items??[]).filter(x=>repoOK(x.full_name) && !x.fork && !x.archived &&
        now-Date.parse(x.pushed_at)<3*86400000 && relevant.test(x.full_name+' '+x.description));
      const picks=rows.sort((a,b)=>Number(known.some(x=>x.repo===a.full_name))-
        Number(known.some(x=>x.repo===b.full_name)) || hash(cursor+a.full_name).localeCompare(hash(cursor+b.full_name)));
      await pool(picks.slice(0,4),2,async (r,i)=>{
        if(!within()) return;
        await attempt('tree'+i,async ()=>{
          const tree=await api('/repos/'+r.full_name+'/git/trees/HEAD?recursive=1',get);
          const files=(tree.tree??[]).filter(x=>x.type==='blob' && x.size>=25 &&
            x.size<390000 && fileOK(x.path));
          files.sort((a,b)=>Number(/unicom|best|ipv4|relay|proxy/i.test(b.path))-
            Number(/unicom|best|ipv4|relay|proxy/i.test(a.path)) || a.size-b.size);
          add(files.map(x=>gitSource(r.full_name,x.path)).filter(x=>x && !visited.has(x.url)).slice(0,1));
        });
      });
    }),
    attempt('community',async ()=>{
      const q=encodeURIComponent('"Cloudflare" "优选IP" in:body is:issue');
      const data=await api('/search/issues?q='+q+'&sort=updated&per_page=8',get);
      for(const issue of data.items??[]) if(relevant.test(issue.body)) add(links(String(issue.body)));
    }),
    attempt('directory',async ()=>{
      const page=await get('https://bestcf.tools12345.com/',{limit:950000});
      add(links(page.text));
    }),
    attempt('web',async ()=>{
      const path='/search?format=rss&q='+encodeURIComponent(term+' "ipv4.txt"');
      let feed;
      try {feed=await get('https://www.bing.com'+path,{limit:150000});}
      catch(e) {
        if(e.region!=='cn.bing.com') throw e;
        feed=await get('https://cn.bing.com'+path,{limit:150000});
      }
      check(/<rss\b/i.test(feed.text),'rss');
      const pages=[];
      for(const m of feed.text.matchAll(/<item>([\s\S]*?)<\/item>/gi)) {
        if(!relevant.test(m[1])) continue;
        const raw=m[1].match(/<link>(https:\/\/[^<]+)<\/link>/i)?.[1];
        if(!raw) continue;
        const entry=linked(raw);
        if(entry) {add([entry]);continue;}
        try {
          const u=safeURL(raw);
          if(u.search || deny.test(u.pathname) || u.href.length>200 ||
            !/\/(?:blog|post|article|archives|p|t|20\d\d|cloudflare|cf-|bestcf|view|news|thread)/i.test(u.pathname) ||
            pages.some(x=>x.host===u.host)) continue;
          pages.push(u);
        } catch { /* skip unverifiable search links */ }
      }
      await pool(pages.slice(0,2),2,async (u,i)=>{
        if(!within()) return;
        await attempt('article'+i,async ()=>{
          await robots(u,get);
          const res=await get(u.href,{limit:480000,timeout:4000});
          if(relevant.test(res.text)) add(links(res.text));
        });
      });
    })
  ]);
  const list=[...found.values()].sort((a,b)=>hash(cursor+a.id).localeCompare(hash(cursor+b.id)));
  return {found:list.slice(0,P.maxAdded),events};
}
