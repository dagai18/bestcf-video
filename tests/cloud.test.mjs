import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, writeFileSync, rmSync, existsSync, mkdirSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { tmpdir } from 'node:os';
import https from 'node:https';
import { EventEmitter } from 'node:events';
import { POLICY as P, BENCH, H, DAY, STATE, AUDIT, PATHS, SEEDS } from '../cloud/config.mjs';
import { check, endpoint, publicIP, safeURL, cf, request } from '../cloud/net.mjs';
import { discover, linked, gitSource } from '../cloud/discovery.mjs';
import { parseSource, sources, loadSource, mirror, accountForFailures } from '../cloud/sources.mjs';
import { TRACE, probe, segment, metrics, traceOK } from '../cloud/probe.mjs';
import { feedback, fileFeedback, rank, round, validTest } from '../cloud/engine.mjs';
import { run, verify } from '../cloud/run.mjs';

// No sockets are opened by any test. Addresses are inert parser fixtures.
const t0=Date.UTC(2026,0,2,5), half=H/2;
const A='104.16.1.8:443', B='104.17.2.9:443', C='104.16.1.9:443',
  D='23.45.67.89:8443', E='45.70.60.50:443', F='104.18.3.8:2096';
const pass=(ms=180)=>metrics(Array.from({length:6},()=>[Math.min(84,ms),15,ms]));
const bad={ok:false,reason:'down-tls'};
const sleep=async()=>{};
const error=reason=>{check(false,reason);};
const body=(...keys)=>keys.join('\n')+'\n';
const parsed=(keys,now=t0)=>parseSource({kind:'feed',hours:6},body(...keys),now,now);
const lab=(keys,group='one')=>async (state,now)=>({
  candidates:new Map(keys.map(key=>[key,[{key,group,id:group,label:group,affinity:0,
    at:now,expiry:now+4*H,hint:key===E?'中转':key===D?'反代':undefined}]])),
  stats:[{id:group,status:'active'}],discovery:{}
});
const measure=(overrides={})=>async keys=>Object.fromEntries(keys.map(k=>[k,overrides[k]??pass()]));
function temp(t) {
  const root=mkdtempSync(join(tmpdir(),'bestcf-test-'));
  t.after(()=>rmSync(root,{force:true,recursive:true}));
  return root;
}
function fixtureTrace() {
  return {headers:{'cf-ray':'mock','content-type':'text/plain'},
    body:Buffer.from('h=www.cloudflare.com\ncolo=ABC\ntls=TLSv1.3\n')};
}
function fixturePart() {
  return {headers:{'cf-ray':'mock','content-type':'application/octet-stream'},
    body:Buffer.alloc(P.bytes),first:40,total:200,gap:25};
}
test('拒绝私网、保留地址、IPv6、域名、非 TLS 端口和异常 URL',()=>{
  for(const ip of ['0.0.0.0','100.100.100.200','127.0.0.1','169.254.169.254','192.168.0.5',
    '172.20.0.1','10.0.0.5','192.0.2.8','198.18.0.1','::1','224.0.0.1','168.63.129.16'])
    assert.equal(publicIP(ip),false);
  for(const key of ['example.org:443','127.1:443','104.17.1.1:22','1.2.3.4:80']) assert.ok(!endpoint(key));
  for(const url of ['https://127.1/','http://example.org','https://example.org:4444/',
    'https://user@example.org/','https://a.local/']) assert.throws(()=>safeURL(url));
  assert.ok(endpoint(D)); assert.ok(!cf(endpoint(D).ip)); assert.ok(cf(endpoint(A).ip));
});
test('域名行、多余说明、伪造首行与源标称速度都不生成候选分数',()=>{
  const r=parseSource({kind:'feed',hours:6},
    '162.159.198.1:443#CFYes优选IPv4 | 01-02 12:33 | example.org\nexample.org:443\n'+
    A+'#广东联通 9999MB/s\n'+D+'#反代\n'+E+'#中转\n127.0.0.1:443',t0,t0);
  assert.deepEqual([...r.rows.keys()],[A,D,E]);
  assert.equal(r.rows.get(A).affinity,2);
  assert.equal(r.rows.get(A).score,undefined);
  assert.equal(r.rows.get(E).hint,'中转');
});
test('按行解析 WeTest 时间，过滤旧行；CFHub 要求发布状态',()=>{
  const wet=['104.16.1.8','104.17.2.9','104.16.1.9'].map((ip,i)=>
    '<tr><td>联通</td><td>'+ip+'</td><td>2026-01-02 '+(i===2?'02':'12')+':30:10</td></tr>').join('');
  assert.equal(parseSource(SEEDS[0],wet,0,t0).rows.size,2);
  const hub={updated_at:t0/1000,pools:[{family:4,isp:'unicom',published:true,
    ips:[{ip:'104.16.1.8'},{ip:'104.17.2.9'}]}]};
  assert.equal(parseSource(SEEDS[1],JSON.stringify(hub),0,t0).rows.size,2);
  hub.pools[0].published=false;
  assert.throws(()=>parseSource(SEEDS[1],JSON.stringify(hub),0,t0),/few/);
});
test('陈旧、无时间、未来来源及 HTML 假列表拒绝',()=>{
  for(const when of [undefined,t0-90*DAY,t0+7*H]) {
    assert.throws(()=>parseSource({kind:'web',hours:8},body(A,B),when,t0),/stale/);
  }
  assert.throws(()=>parsed(['<html>',A,B]),/format/);
});
test('GitHub 只认具体文件提交时间，锁定同一提交读取',async()=>{
  const def=gitSource('sample/CloudflareIP','pool/ipv4.txt');
  let urls=[];
  const get=async url=>{
    urls.push(url);
    return {text:url.includes('api.github.com')?JSON.stringify([{sha:'a'.repeat(40),
      commit:{committer:{date:new Date(t0).toISOString()}}}]):body(A,B)};
  };
  await loadSource(def,t0,get);
  assert.ok(urls[0].includes('path=pool%2Fipv4.txt'));
  assert.ok(urls[1].includes('/'+'a'.repeat(40)+'/'));
  await assert.rejects(loadSource(def,t0+20*DAY,get),/stale/);
  assert.equal(urls.length,3);
});
test('镜像按较小集合覆盖率拒绝，同站不同池计为同一组',async()=>{
  assert.ok(mirror(parsed([A,B,C,D,E]).rows,parsed([A,B,C,D,F]).rows));
  const result=await sources({searchAt:t0},t0,{delay:sleep,load:async s=>{
    if(s.id==='wet') return parsed([A,B]);
    if(s.id==='hub') return parsed([B,A]);
    if(s.id==='yes') return parsed([C,D]);
    if(s.id==='han') return parsed([D,E]);
    error('http404');
  }});
  assert.equal(result.stats.find(x=>x.id==='hub').status,'mirror');
  assert.equal(result.candidates.get(A).length,1);
  assert.equal(new Set(result.candidates.get(D).map(x=>x.group)).size,1);
});
test('死源停用，冷却不请求，失效时同轮切换来源',async()=>{
  const state={searchAt:t0}; let wetCalls=0;
  for(let i=0;i<5;i++) {
    const now=t0+i*half;
    const result=await sources(state,now,{delay:sleep,load:async s=>{
      if(s.id==='wet') {wetCalls++; if(i===0) return parsed([A,B],now);}
      if(s.id==='hub') return parsed([D,E],now);
      error('timeout');
    }});
    assert.ok(result.candidates.has(D));
    assert.equal(result.candidates.has(A),i===0);
  }
  assert.equal(state.health.wet.stage,'disabled');assert.equal(wetCalls,4);
});
test('新源试用间隔、转正及失效淘汰',async()=>{
  const fresh=gitSource('user/cloudflare-ip','best-ip.txt'),state={};
  const find=async()=>({events:{},found:[fresh]});
  for(const [i,step] of [0,120000,half].entries()) {
    const now=t0+step;
    const r=await sources(state,now,{delay:sleep,find,load:async s=>
      s.id===fresh.id?parsed([A,C],now):error('timeout')});
    assert.equal(r.candidates.has(A),i===2);
  }
  await sources(state,t0+16*DAY,{delay:sleep,find:async()=>({events:{},found:[]}),load:async()=>error('timeout')});
  assert.equal(state.dynamic.length,0);
});
test('GitHub 搜索 429 不阻塞网页发现或现有来源',async()=>{
  const get=async url=>{
    if(url.includes('api.github.com')) error('http429');
    if(url.includes('bing.com')) return {text:'<rss><item>Cloudflare<link>https://lists.example.org/cf/ips.txt</link></item></rss>'};
    return {text:''};
  };
  const r=await discover(t0,0,get,[]);
  assert.equal(r.events.repos,'http429');assert.equal(r.found.length,1);
  const data=await sources({},t0,{find:async()=>error('http429'),delay:sleep,
    load:async s=>s.id==='hub'?parsed([D,E]):error('timeout')});
  assert.equal(data.candidates.size,2);
});
test('发现拒绝订阅、密钥参数、自环和不安全路径；解析社区与文章',async()=>{
  for(const s of ['https://a.example/cf.txt?key=x','https://a.example/private/cf.txt',
    'https://raw.githubusercontent.com/dagai18/bestcf-video/main/ip/all.txt',
    'https://example.com/warp/ipv4.txt']) assert.ok(!linked(s));
  const r=await discover(t0,0,async url=>{
    if(url.includes('bing.com'))return {text:'<rss><item>cloudflare<link>https://blog.example.org/post/cf</link></item></rss>'};
    if(url.endsWith('robots.txt'))return {text:'User-agent: *\nDisallow: /admin/'};
    if(url.includes('blog.example'))return {text:'Cloudflare https://cf.example.org/ipv4.txt'};
    if(url.includes('issues'))return {text:JSON.stringify({items:[{body:'Cloudflare https://raw.githubusercontent.com/public/cf-ip/main/best.txt'}]})};
    return {text:'{}'};
  });
  assert.equal(r.found.length,2);
});
test('反代、中转和官方段统一固定 IP 双域验证，第二轮失败整条丢弃',async()=>{
  const calls=[],waits=[];
  const send=async req=>{
    calls.push(req);
    if(req.host===TRACE) return fixtureTrace();
    if(req.ip===endpoint(E).ip && calls.filter(x=>x.ip===req.ip && x.host===BENCH).length===5) error('tls');
    return fixturePart();
  };
  const tests=await probe([A,D,E],{send,wait:async ms=>{waits.push(ms);}});
  assert.ok(validTest(tests[A]) && validTest(tests[D]));
  assert.ok(!tests[E].ok);assert.equal(tests[E].completed,4);
  assert.equal(calls.filter(x=>x.host===TRACE).length,6);
  assert.equal(calls.filter(x=>x.host===BENCH && x.port===8443).length,6);
  assert.ok(calls.every(x=>[BENCH,TRACE].includes(x.host)));
  assert.ok(waits.includes(P.separate));
});
test('拒绝挑战页、截断、错误内容、超时、间隔过大和单段慢速',()=>{
  assert.throws(()=>traceOK({...fixtureTrace(),body:Buffer.from('h=other')}),/trace/);
  for(const change of [{gap:1500},{first:2700},{total:1300},{total:5000},
    {body:Buffer.alloc(1)},{headers:{'cf-mitigated':'challenge'}},
    {body:Buffer.from('<html>'+'.'.repeat(P.bytes-6))}])
    assert.throws(()=>segment({...fixturePart(),...change}));
  assert.ok(!validTest({...pass(),samples:pass().samples.slice(0,5)}));
  assert.ok(!validTest({...pass(),samples:[...pass().samples.slice(1),[5,1,1500]]}));
});
test('尾部停顿受罚，极端峰值没有加分',()=>{
  const even=metrics(Array.from({length:6},()=>[30,10,200]));
  const spike=metrics([[30,10,35],...even.samples.slice(1)]);
  const paused=metrics([[30,10,990],...even.samples.slice(1)]);
  assert.equal(spike.score,even.score);assert.ok(paused.score<even.score);
});
test('全部 TLS 失败、不足两条、无历史首轮都不写任何订阅路径',async t=>{
  const root=temp(t);
  for(const overrides of [{[A]:bad,[B]:bad},{[A]:bad}]) {
    const r=await run(root,{now:t0+Number(!overrides[B])*half,collect:lab([A,B]),measure:measure(overrides)});
    assert.equal(r.mode,'held');assert.equal(verify(root),'held');
    assert.ok(PATHS.every(p=>!existsSync(join(root,p))));
  }
});
test('发布原子边界，失败项不写，九份结果一致；零条和一条时原字节不变',async t=>{
  const root=temp(t);
  const r=await run(root,{now:t0,collect:lab([A,B,D,E]),measure:measure({[A]:bad})});
  assert.equal(r.entries.length,3);
  const old=readFileSync(join(root,PATHS[0]),'utf8');
  assert.ok(!old.includes(A));assert.match(old,/反代候选/);assert.match(old,/中转候选/);
  assert.equal(verify(root),'published');
  for(const [i,list] of [[1,[]],[2,[A]]]) {
    await run(root,{now:t0+i*half,collect:lab(list,'other'),measure:measure({[B]:bad,[E]:bad,[D]:bad})});
    assert.equal(verify(root),'held');
    assert.ok(PATHS.every(p=>readFileSync(join(root,p),'utf8')===old));
  }
  writeFileSync(join(root,PATHS[1]),'');
  assert.throws(()=>verify(root),/hold-changed/);
});
test('保留不同版本的旧文件及缺失的别名，不以首个文件填充其他路径',async t=>{
  const root=temp(t);
  for(const [i,p] of PATHS.slice(0,3).entries()) {
    mkdirSync(dirname(join(root,p)),{recursive:true});
    writeFileSync(join(root,p),'legacy '+i+'\r\n');
  }
  await run(root,{now:t0,collect:lab([]),measure:measure()});
  assert.equal(verify(root),'held');assert.equal(readFileSync(join(root,PATHS[2]),'utf8'),'legacy 2\r\n');
  assert.ok(!existsSync(join(root,PATHS[3])));
});
test('同 IP 不同端口不能凑两条，篡改证据或名单触发复核失败',async t=>{
  const root=temp(t);
  await run(root,{now:t0,collect:lab([A,A.replace('443','8443')]),measure:measure()});
  assert.equal(verify(root),'held');
  const report=await run(root,{now:t0+half,collect:lab([A,B]),measure:measure()});
  const saved=readFileSync(join(root,AUDIT),'utf8');
  report.tests[A].ok=false;
  writeFileSync(join(root,AUDIT),JSON.stringify(report));
  assert.throws(()=>verify(root),/evidence/);
  writeFileSync(join(root,AUDIT),saved);
  writeFileSync(join(root,PATHS[8]),'');
  assert.throws(()=>verify(root),/paths/);
});
test('连续三轮明显胜出才换首位，现任失败立即退出，优先不同子网',()=>{
  const state={};
  const item=(key,score)=>({key,score,vote:0,groups:[key===B?'other':'one']});
  const rows=[item(A,70),item(C,98),item(B,78)];
  for(let i=0;i<3;i++) {
    const order=rank([...rows],[A],state,t0+i*half);
    assert.equal(order[0].key,i<2?A:C);
    assert.equal(order[1].key,B);
  }
  assert.equal(rank([rows[1],rows[2]],[A],state,t0)[0].key,C);
  assert.equal(rank([item(A,90),item(B,99)],[A],{},t0)[0].key,A);
});
test('重复触发不额外累计胜场，间隔过长重新计算',()=>{
  const state={};
  const next=time=>rank([{key:A,score:60,vote:0,groups:[]},{key:B,score:95,vote:0,groups:[]}],[A],state,time);
  next(t0);next(t0+30000);assert.equal(state.race.wins,1);
  next(t0+half);assert.equal(state.race.wins,2);
  next(t0+4*H);assert.equal(state.race.wins,1);
});
test('真人好评优先，不能豁免失败，卡顿反馈暂时排除，过期恢复',async()=>{
  const state={};
  const opts={old:body(A,B,D),state,collect:lab([A,B,D]),measure:measure({[B]:pass(700)})};
  const a=await round({...opts,now:t0,input:B+' 2.4 0'});
  assert.equal(a.audit.entries[0].key,B);
  const b=await round({...opts,now:t0+half,measure:measure({[B]:bad})});
  assert.ok(!b.body.includes(B));
  const c=await round({...opts,now:t0+H,input:A+' 6 2'});
  assert.ok(!c.body.includes(A));
  feedback('',state,[],t0+10*DAY);assert.deepEqual(state.votes,{});
  assert.throws(()=>feedback('invalid',state,[A],t0),/feedback/);
});
test('文件反馈多条排除与好评，内容不变不重放，坏条目忽略且期限封顶',async()=>{
  const state={};
  const text=JSON.stringify({entries:[
    {key:A,verdict:'avoid',until:t0+3*DAY},
    {key:B,verdict:'good',until:t0+365*DAY},
    {key:'999.1.1.1:443',verdict:'avoid',until:t0+DAY},
    {key:D,verdict:'bogus',until:t0+DAY},
    {key:E,verdict:'avoid',until:t0-1}]});
  assert.equal(fileFeedback(text,state,t0),2);
  assert.equal(state.votes[A].verdict,'avoid');
  assert.equal(state.votes[B].until,t0+7*DAY);
  assert.equal(fileFeedback(text,state,t0+half),0);
  assert.equal(fileFeedback('not json',state,t0),0);
  const r=await round({now:t0,state,old:body(A,B,D),fileInput:'',collect:lab([A,B,D]),
    measure:measure({[B]:pass(700)})});
  assert.ok(!r.body.includes(A));
  assert.equal(r.audit.entries[0].key,B);
});
test('好评条目合格必保留，不被云端低分挤出',()=>{
  const rows=Array.from({length:20},(_,i)=>({key:'104.16.'+i+'.1:443',score:100-i,
    vote:0,affinity:1,groups:['g'+i]}));
  rows.push({key:B,score:40,vote:1,affinity:1,groups:['one']});
  const order=rank(rows,[],{},t0);
  assert.equal(order.length,P.limit);
  assert.ok(order.some(x=>x.key===B));
});
test('同 /24 只测一条也只发布一条',async()=>{
  const {audit}=await round({now:t0,collect:lab([A,C,B]),measure:measure()});
  assert.equal(Object.keys(audit.tests).length,2);
  assert.ok(audit.tests[B] && Boolean(audit.tests[A])!==Boolean(audit.tests[C]));
  assert.equal(audit.entries.length,2);
});
test('定时触发去重，历史只短暂延用，失效来源不保留',async t=>{
  const root=temp(t);
  await run(root,{now:t0,collect:lab([A,B]),measure:measure()});
  const skip=await run(root,{now:t0+120000,collect:()=>assert.fail('unexpected fetch')});
  assert.equal(skip.mode,'skipped');
  const r=await run(root,{now:t0+half,collect:lab([D,E]),measure:measure()});
  assert.ok(r.tests[A]);
  const r2=await run(root,{now:t0+H,collect:lab([D,E],'new'),measure:measure()});
  assert.ok(!r2.tests[A] && !r2.tests[B]);
  assert.equal(JSON.parse(readFileSync(join(root,STATE))).lastPublished,t0+H);
});
test('预算与名单上限，候选充足时探索网段外入口',async()=>{
  const list=Array.from({length:120},(_,i)=>'104.16.'+i+'.1:443');
  const {audit}=await round({now:t0,collect:lab([...list,D,E]),measure:measure()});
  assert.equal(Object.keys(audit.tests).length,P.probeCount);
  assert.ok(audit.tests[D] && audit.tests[E]);
  assert.equal(audit.entries.length,P.limit);
});
test('真实 HTTPS 参数构造、证书拒绝、跳转、挑战和重绑定均不绕过',async t=>{
  const target=endpoint(D);
  let override={},seen;
  t.mock.method(https,'request',options=>{
    seen=options;
    const req=new EventEmitter();
    req.destroy=()=>{};
    req.end=()=>queueMicrotask(()=>{
      const res=Object.assign(new EventEmitter(),{statusCode:200,headers:{},complete:true,
        socket:{authorized:true,remoteAddress:target.ip}},override);
      req.emit('response',res);
      res.emit('data',Buffer.from('ok'));
      res.emit('end');
    });
    return req;
  });
  const load=()=>request({...target,host:BENCH,path:'/__down?bytes=2',limit:2,timeout:1000});
  assert.equal((await load()).body.toString(),'ok');
  assert.equal(seen.hostname,target.ip);assert.equal(seen.port,8443);
  assert.equal(seen.servername,BENCH);assert.equal(seen.headers.Host,BENCH);
  assert.equal(seen.rejectUnauthorized,true);assert.equal(seen.agent,false);
  assert.equal(seen.headers.Authorization,undefined);
  for(override of [{statusCode:302},{headers:{'cf-mitigated':'challenge'}},{complete:false},
    {socket:{authorized:false,remoteAddress:target.ip}},{socket:{authorized:true,remoteAddress:'127.0.0.1'}}])
    await assert.rejects(load());
});
test('源时间头可否决新 HTTP 时间，长期不变或整组不可用则冷却',async()=>{
  assert.throws(()=>parseSource({kind:'git',hours:12},
    'ipv4.list.updated.at#Upd20250102_12:00\n'+body(A,B),t0,t0),/stale/);
  const state={searchAt:t0};
  for(const now of [t0,t0+49*H]) {
    state.searchAt=now;
    const r=await sources(state,now,{delay:sleep,load:async s=>s.id==='wet'?parsed([A,B],now):error('timeout')});
    assert.equal(r.stats.find(x=>x.id==='wet').status,now===t0?'active':'unchanged');
  }
  const data=await lab([A,B],'wet')({},t0);
  for(let i=0;i<3;i++) accountForFailures(state,data,{[A]:bad,[B]:bad},t0);
  assert.equal(state.health.wet.stage,'active');
  for(let i=0;i<3;i++) accountForFailures(state,data,{[A]:bad,[B]:bad,[D]:pass(),[E]:pass()},t0+i*half);
  assert.equal(state.health.wet.stage,'disabled');
});
test('全链离线回放，从换源、SNI、下载、排名写盘到全失败冻结',async t=>{
  const root=temp(t);
  let phase=0;
  const collect=(state,now)=>sources(state,now,{delay:sleep,
    find:async()=>error('http429'),load:async s=>{
      if(phase===0 && s.id==='wet') return parsed([A,B],now);
      if(phase>0 && s.id==='hub') return parsed([D,E],now);
      error('timeout');
    }});
  const measure=keys=>probe(keys,{wait:sleep,send:async r=>{
    if(phase===2) error('tls');
    return r.host===TRACE?fixtureTrace():fixturePart();
  }});
  for(phase=0;phase<3;phase++) {
    const result=await run(root,{now:t0+phase*half,collect,measure});
    assert.equal(verify(root),phase===2?'held':'published');
    const list=readFileSync(join(root,PATHS[0]),'utf8');
    assert.ok(list.includes(phase===0?A:D) && list.includes(phase===0?B:E));
    if(phase===2) assert.ok(Object.values(result.tests).every(x=>!x.ok));
  }
});
const wfURL=new URL('../.github/workflows/update.yml',import.meta.url);
test('工作流文件名、时刻、离线测试、校验和无强推约束',
  {skip:!existsSync(wfURL) && !process.env.GITHUB_ACTIONS},()=>{
  const wf=readFileSync(wfURL,'utf8');
  for(const expected of ['17,47 * * * *','workflow_dispatch:','contents: write',
    'node --test tests/cloud.test.mjs','node cloud/run.mjs --verify','git push origin HEAD:main'])
    assert.ok(wf.includes(expected));
  assert.ok(!wf.includes('--force'));
  assert.ok(wf.indexOf('--verify')<wf.indexOf('git commit'));
});

test('源信任权重压过云分，降权源只占试用名额，反代合格有发布配额',()=>{
  const item=(key,score,sourceId,type='CF段')=>({key,score,sourceId,type,
    vote:0,affinity:1,groups:[sourceId]});
  const rows=[
    ...Array.from({length:12},(_,i)=>item('104.19.'+i+'.1:443',99-i,'wet')),
    item('172.67.9.1:443',88,'hub'),
    item('104.17.9.1:443',87,'han'),
    item('23.45.9.1:443',70,'rev','反代候选'),
    item('23.46.9.1:443',69,'rev','反代候选')
  ];
  const order=rank(rows,[],{},t0);
  assert.equal(order[0].sourceId,'hub');
  assert.ok(order.some(x=>x.sourceId==='han'));
  assert.equal(order.filter(x=>x.type==='反代候选').length,2);
  // Demoted WeTest entries appear only at the tail, after trusted/reverse.
  const firstWet=order.findIndex(x=>x.sourceId==='wet');
  assert.ok(firstWet>=4);
});

test('候选选择给反代保底名额，降权源不 flooding 测试预算',async()=>{
  const mk=(keys,id,hint)=>keys.map(key=>[key,[{key,group:id,id,label:id,
    affinity:id==='wet'?1:0,at:t0,expiry:t0+4*H,hint}]]);
  const candidates=new Map([
    ...mk(Array.from({length:40},(_,i)=>'104.19.'+i+'.1:443'),'wet'),
    ...mk(Array.from({length:20},(_,i)=>'172.67.'+i+'.1:443'),'hub'),
    ...mk(Array.from({length:20},(_,i)=>'104.17.'+i+'.1:443'),'han'),
    ...mk(Array.from({length:20},(_,i)=>'162.159.'+i+'.1:443'),'gle'),
    ...mk(Array.from({length:20},(_,i)=>'45.10.'+i+'.1:443'),'rev','反代')
  ]);
  const collect=async()=>({candidates,stats:[],discovery:{}});
  const {audit}=await round({now:t0,collect,measure:measure()});
  const checked=Object.values(audit.checked);
  assert.equal(checked.length,P.probeCount);
  assert.ok(checked.filter(x=>x.type==='反代候选').length>=P.offRangeQuota-2);
  assert.ok(checked.filter(x=>x.sourceId==='wet').length<=1);
  assert.ok(checked.filter(x=>x.sourceId==='hub').length>=8);
});

test('好评条目在来源故障轮次仍保留候选资格，但仍须过探针',async()=>{
  const state={votes:{[B]:{verdict:'good',until:t0+DAY}},
    recent:{[B]:{seen:t0-H,rows:[{key:B,group:'hub',id:'hub',label:'CFHub',
      affinity:1,at:t0-DAY,expiry:t0-H}]}}};
  const {audit}=await round({now:t0,state,old:body(B,A),collect:lab([A]),
    measure:measure()});
  assert.ok(audit.tests[B]);
  assert.ok(audit.entries.some(x=>x.key===B));
});
