import { existsSync, readFileSync, writeFileSync, appendFileSync, mkdirSync, renameSync,
  lstatSync, rmSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { createHash, randomUUID } from 'node:crypto';
import { check, cause, endpoint, hash } from './net.mjs';
import { PATHS, AUDIT, STATE, FEEDBACK, POLICY as P } from './config.mjs';
import { round, line, validTest } from './engine.mjs';

function file(root,name) {
  const p=join(root,name);
  for(const f of [dirname(p),p]) if(existsSync(f)) check(!lstatSync(f).isSymbolicLink(),'symlink');
  return p;
}
const raw=(root,name)=>existsSync(file(root,name))?readFileSync(file(root,name)):null;
const digest=b=>b===null?null:createHash('sha256').update(b).digest('hex');
const snapshot=root=>PATHS.map(p=>digest(raw(root,p)));
const json=x=>JSON.stringify(x,null,2)+'\n';
function write(root,name,body) {
  const p=file(root,name);
  mkdirSync(dirname(p),{recursive:true});
  const tmp=p+'.'+randomUUID()+'.tmp';
  try {
    writeFileSync(tmp,body,{flag:'wx'});
    renameSync(tmp,p);
  } finally {rmSync(tmp,{force:true});}
}
export function verify(root) {
  const audit=JSON.parse(raw(root,AUDIT)), state=JSON.parse(raw(root,STATE));
  check(audit.at===state.lastRun && audit.mode===state.lastMode,'state');
  if(audit.mode==='held') {
    check(!audit.entries.length && audit.qualified.length<P.minPublish,'hold-count');
    check(JSON.stringify(snapshot(root))===JSON.stringify(audit.before),'hold-changed');
    return 'held';
  }
  const list=audit.entries;
  check(audit.mode==='published' && list.length>=P.minPublish && list.length<=P.limit,'size');
  check(new Set(list.map(x=>endpoint(x.key)?.ip)).size===list.length,'duplicate');
  for(const item of list) {
    check(endpoint(item.key) && validTest(audit.tests[item.key]) &&
      audit.checked[item.key]?.sourceId===item.sourceId &&
      audit.qualified.some(x=>x.key===item.key) && state.votes[item.key]?.verdict!=='avoid','evidence');
    check(typeof item.source==='string' && item.source.length<=40 &&
      ['HK','TW','JP','MO','KR','SG','MY','PH','ID','VN','TH','IN','RU','KZ','AU','NZ'].includes(item.region),'label');
  }
  const expected=list.map(line).join('\n')+'\n';
  check(PATHS.every(p=>raw(root,p)?.toString('utf8')===expected),'paths');
  return 'published';
}
export async function run(root,{now=Date.now(),input='',collect,measure}={}) {
  const saved=raw(root,STATE);
  // Version 2 is the Asia reverse-proxy rebuild: any older state (sources,
  // history, votes) is discarded wholesale instead of migrated.
  const parsed=saved?JSON.parse(saved):null;
  const state=parsed?.version===2?parsed:{version:2};
  const fileInput=raw(root,FEEDBACK)?.toString('utf8')??'';
  // A changed feedback file bypasses the duplicate-trigger skip so new
  // playback verdicts take effect on the next trigger, not 20 minutes later.
  const feedbackChanged=fileInput.trim()!=='' && hash(fileInput)!==state.feedbackHash;
  if(!input.trim() && !feedbackChanged && state.lastRun &&
    now-state.lastRun>=0 && now-state.lastRun<P.duplicate) {
    return {mode:'skipped',lastMode:state.lastMode};
  }
  const old=raw(root,PATHS[0])?.toString('utf8')??'';
  const before=snapshot(root);
  const {audit,body}=await round({state,old,now,input,fileInput,collect,measure});
  if(body===null) audit.before=before;
  else {
    check(audit.entries.length>=P.minPublish && audit.entries.every(x=>validTest(audit.tests[x.key])),'guard');
    for(const p of PATHS) write(root,p,body);
  }
  write(root,STATE,json(state));
  write(root,AUDIT,json(audit));
  verify(root);
  return audit;
}
function summary(a) {
  if(a.mode==='skipped') return '20 分钟内已执行，跳过重复触发。上一轮 '+a.lastMode+'\n';
  const fail={};
  for(const t of Object.values(a.tests)) if(!t.ok) fail[t.reason]=(fail[t.reason]??0)+1;
  const lines=[
    '### 亚洲反代入口检查 · '+a.mode,
    '候选 '+a.pool+'，本轮测试 '+Object.keys(a.tests).length+'，合格 '+a.qualified.length+
    '，本轮发布 '+a.entries.length+'。云端验证反代转发 CF 域名持续下载，未验证真实 Worker 和广东联通。','',
    '发现结果 `'+JSON.stringify(a.discovery)+'`','',
    '未通过 `'+JSON.stringify(fail)+'`','',
    '|源 ID|状态|有效条目|重复对象|','|---|---|---:|---|',
    ...a.sources.map(x=>'|'+x.id+'|'+x.status+'|'+(x.count??'-')+'|'+(x.copyOf??'-')+'|'),''
  ];
  if(a.mode==='held') lines.push('**合格不足 '+P.minPublish+' 条，未写入任何订阅路径，保留旧名单。**');
  else lines.push('九个路径已校验。第 1 名 `'+a.entries[0].key+'`。最终以 Git 推送结果为准。');
  if(a.race) lines.push('挑战者 `'+a.race.key+'` 已连续领先 '+a.race.wins+' 轮。');
  return lines.join('\n')+'\n';
}
async function main() {
  const root=process.cwd();
  if(process.argv[2]==='--verify') {console.log(verify(root));return;}
  check(process.env.GITHUB_ACTIONS==='true','actions-only');
  const a=await run(root,{input:process.env.PLAYBACK??''});
  const msg=summary(a);
  console.log(msg);
  if(process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY,msg);
  if(process.env.GITHUB_OUTPUT) appendFileSync(process.env.GITHUB_OUTPUT,'mode='+a.mode+'\n');
}
if(process.argv[1] && import.meta.url===pathToFileURL(resolve(process.argv[1])).href) {
  main().catch(e=>{
    console.error('Refresh stopped ('+cause(e)+'). No publication commit should be made.');
    process.exitCode=1;
  });
}
