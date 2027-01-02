export const H = 3600_000, DAY = 24 * H;
export const REPO = 'dagai18/bestcf-video';
export const PATHS = [
  'ip/fresh.txt', 'ip/panel.txt', 'ip/video.txt', 'ip/cf.txt', 'ip/proxy.txt',
  'ip/all.txt', 'ip/unicom.txt', 'ip/proxy-stable.txt', 'domain/all.txt'
];
export const STATE = 'ip/cloud-state.json';
export const AUDIT = 'ip/cloud-audit.json';
// Maintainer-written playback feedback (good/slow/avoid with expiry). The bot
// only reads it; see fileFeedback in engine.mjs. Never put secrets here.
export const FEEDBACK = 'ip/feedback.json';
export const BENCH = 'speed.cloudflare.com';
export const POLICY = Object.freeze({
  // Publish up to 12 qualified entries (never pad with failures) and probe 32
  // candidates per round at 8-way parallelism: worst-case probe time stays
  // ~2 waves x 4 batches x ~10s + 25s separation, far under the 16m job cap.
  limit: 12, probeCount: 32, parallel: 8, bytes: 262144, perWave: 3, waves: 2,
  pause: 1500, separate: 25000, startMs: 900, gapMs: 650, totalMs: 3600,
  minMbps: 2, margin: 1.18, wins: 3, discoverEvery: 6 * H,
  maxAdded: 6, maxDynamic: 20, maxDynamicFetch: 8,
  minRows: 2, overlap: 0.8, strikeLimit: 3, cool: 12 * H, lifetime: 14 * DAY,
  trialInterval: H / 3, recent: 4 * H, duplicate: H / 3
});
// Classification only. Never enumerate ranges or assume a non-CF address is a proxy.
export const PORTS = [443, 2053, 2083, 2087, 2096, 8443, 9443, 10443];
export const BLOCKS = [
  '173.245.48.0/20','103.21.244.0/22','103.22.200.0/22','103.31.4.0/22',
  '141.101.64.0/18','108.162.192.0/18','190.93.240.0/20','188.114.96.0/20',
  '197.234.240.0/22','198.41.128.0/17','162.158.0.0/15','104.16.0.0/13',
  '104.24.0.0/14','172.64.0.0/13','131.0.72.0/22'
];
export const ghURL = (repo, path) => 'https://raw.githubusercontent.com/' + repo + '/HEAD/' + path;
const github = (id, label, repo, path) =>
  ({ id, label, kind: 'git', repo, path, url: ghURL(repo, path), hours: 12 });
export const SEEDS = [
  {id:'wet', label:'WeTest', kind:'wet', hours:4, url:'https://www.wetest.vip/page/cloudflare/address_v4.html'},
  {id:'hub', label:'CFHub', kind:'hub', hours:2, url:'https://cfhub.1molchuan.top/api/v1/pools'},
  {id:'yes', label:'CFYes', kind:'feed', hours:6, url:'https://bestcf.tools12345.com/cfyes/ipv4.txt'},
  {id:'han', label:'vvHan', kind:'feed', hours:6, url:'https://bestcf.tools12345.com/vvhan/ipv4.txt'},
  {id:'zhi', label:'ZhiXuan', kind:'feed', hours:6, url:'https://bestcf.tools12345.com/zhixuanwang/ipv4-onlyip.txt'},
  github('jon', 'Joname', 'joname1/BestCFip', 'ipv4.txt'),
  github('lcr', 'Lancelot', 'LancelotRar/best-cf-ips', 'best-cf-ip-scanned-top100.txt'),
  github('ops', 'LuckyOps', 'luckyops/cf-pool', 'add.txt'),
  github('gle', 'GSlege', 'gslege/CloudflareIP', 'All.txt'),
  github('pool', 'CFPool', 'a57875847/cf-ip', 'cfpool.txt'),
  {...github('rev', 'CFcdn', 'qjt0409/CFcdn', 'by-region/HK.txt'), hint:'反代'},
  {...github('mix', 'Joviji', 'joviji1/cf-ip', 'ip.txt'), hint:'混合'},
  {...github('ny', 'BestIp', 'nyoungo/bestIp', 'best_ips.txt'), hint:'混合'}
];
