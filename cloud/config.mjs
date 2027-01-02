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
  // Publish up to 12 qualified entries (never pad with failures) and probe 48
  // candidates per round at 12-way parallelism. Even if every candidate hits
  // the trace/download timeouts this is only a few minutes, far under the
  // 16m job cap; the wider net matters because cloud scores predict the
  // user's Guangdong Unicom line only weakly.
  limit: 12, probeCount: 48, parallel: 12, offRangeQuota: 12, reverseQuota: 3, bytes: 262144, perWave: 3, waves: 2,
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
  {...github('gle', 'GSlege', 'gslege/CloudflareIP', 'All.txt'), hours:48},
  github('pool', 'CFPool', 'a57875847/cf-ip', 'cfpool.txt'),
  {...github('rev', 'CFcdn', 'qjt0409/CFcdn', 'by-region/HK.txt'), hint:'反代', hours:24},
  {...github('mix', 'Joviji', 'joviji1/cf-ip', 'ip.txt'), hint:'混合'},
  {...github('ny', 'BestIp', 'nyoungo/bestIp', 'best_ips.txt'), hint:'混合'}
];

// Empirical source trust from Samuel's real v2rayN results on Guangdong
// Unicom (2027-01-02): CFHub/vvHan/GSlege entries were usable, while the
// cloud-selected WeTest/CFYes/LuckyOps/Lancelot entries were almost all
// unreachable (-1) despite top cloud scores. weight shifts candidate
// priority and ranking; probeCap/publishCap bound how many slots a source
// may take. Demoted sources keep a one-entry trial slot, not a ban: their
// pools may recover, and locally validated entries from them worked before.
// CFcdn (rev) is the reverse-proxy pool: it keeps reserved probe slots for
// true off-range candidates, but its CF-range entries were all unreachable
// locally on 2027-01-02, so engine.mjs demotes rev+CF段 to trial status.
// vvHan/104.17 entries were the most usable, hence the higher weight, but
// publish caps keep any single source from owning the whole list.
export const SOURCE_TRUST = Object.freeze({
  hub:{weight:18,probeCap:10,publishCap:5},
  han:{weight:22,probeCap:10,publishCap:5},
  gle:{weight:14,probeCap:8,publishCap:4},
  rev:{weight:4,probeCap:12,publishCap:3},
  mix:{weight:5,probeCap:4,publishCap:3},
  ny:{weight:5,probeCap:4,publishCap:3},
  zhi:{weight:4,probeCap:3,publishCap:2},
  jon:{weight:3,probeCap:2,publishCap:2},
  pool:{weight:3,probeCap:2,publishCap:2},
  wet:{weight:-10,probeCap:1,publishCap:1},
  yes:{weight:-10,probeCap:1,publishCap:1},
  lcr:{weight:-10,probeCap:1,publishCap:1},
  ops:{weight:-10,probeCap:1,publishCap:1}
});
export const DEFAULT_TRUST = Object.freeze({weight:2,probeCap:2,publishCap:2});
// Weak subnet prior from the same measurements (usable entries clustered in
// 104.17/172.67/162.159). Deliberately small: a tie-breaker, not a filter.
export const SUBNET_PRIOR = Object.freeze({
  '104.17':6,'172.67':1.5,'162.159':1,'103.31':2
});
