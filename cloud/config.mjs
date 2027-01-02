// Asia-optimized CDN reverse-proxy preferred IPs only.
// Rebuilt from scratch 2027-01-02 at the user's request: no legacy sources,
// weights, feedback or CF-range entries are carried over. Candidates must be
// non-Cloudflare-range addresses from public reverse-proxy lists labelled
// (or curated) for Asia, and must prove in cloud validation that they forward
// TLS for a Cloudflare-hosted public domain with sustained download.
export const H = 3600_000, DAY = 24 * H;
export const REPO = 'dagai18/bestcf-video';
// Same publication paths as before so existing links keep working.
export const PATHS = [
  'ip/fresh.txt', 'ip/panel.txt', 'ip/video.txt', 'ip/cf.txt', 'ip/proxy.txt',
  'ip/all.txt', 'ip/unicom.txt', 'ip/proxy-stable.txt', 'domain/all.txt'
];
export const STATE = 'ip/cloud-state.json';
export const AUDIT = 'ip/cloud-audit.json';
export const FEEDBACK = 'ip/feedback.json';
// Validation target: a large immutable file on a Cloudflare-hosted public
// domain. A genuine reverse-proxy entry forwards any Cloudflare SNI, so it
// must present a valid cert for this host and deliver the file repeatedly.
// speed.cloudflare.com is avoided: it rate-limits / 403s under repeated use.
export const BENCH_HOST = 'cdnjs.cloudflare.com';
export const BENCH_PATH = '/ajax/libs/three.js/r128/three.min.js';
export const POLICY = Object.freeze({
  limit: 12,            // publish up to 12 qualified entries, never pad
  minPublish: 4,        // fewer qualified than this: keep the old list
  probeCount: 64,       // candidates validated per round
  parallel: 12,
  perWave: 3, waves: 2, // 6 sustained downloads per candidate
  pause: 1200, separate: 20000,
  minBytes: 400_000,    // bench file must arrive substantially whole
  maxBytes: 900_000,
  firstMs: 2500,        // worst first-byte across samples
  gapMs: 1200,          // worst inter-chunk gap (stall detector)
  totalMs: 4000,        // worst single-download duration
  medianMbps: 1.2,      // median sustained rate floor (runner vantage)
  worstMbps: 0.6,       // low-percentile sustained rate floor
  margin: 1.15, wins: 3, // sticky leader hysteresis
  discoverEvery: 6 * H, maxAdded: 6, maxDynamic: 20, maxDynamicFetch: 8,
  minRows: 2, overlap: 0.8, strikeLimit: 3, cool: 12 * H, lifetime: 14 * DAY,
  trialInterval: H / 3, recent: 6 * H, duplicate: H / 3,
  probeCap: 8, publishCap: 4
});
// Standard Cloudflare TLS ports only.
export const PORTS = [443, 2053, 2083, 2087, 2096, 8443, 9443, 10443];
// Cloudflare official ranges: addresses inside are CF entries, not reverse
// proxies, and are excluded from this system entirely.
export const BLOCKS = [
  '173.245.48.0/20','103.21.244.0/22','103.22.200.0/22','103.31.4.0/22',
  '141.101.64.0/18','108.162.192.0/18','190.93.240.0/20','188.114.96.0/20',
  '197.234.240.0/22','198.41.128.0/17','162.158.0.0/15','104.16.0.0/13',
  '104.24.0.0/14','172.64.0.0/13','131.0.72.0/22'
];
export const ghURL = (repo, path) => 'https://raw.githubusercontent.com/' + repo + '/HEAD/' + path;
const git = (id, label, repo, path, region, hours = 96) =>
  ({ id, label, kind: 'git', repo, path, url: ghURL(repo, path), region, hours });
const feed = (id, label, url, region, hours = 48) =>
  ({ id, label, kind: 'feed', url, region, hours });

// Seed pool: public Asia reverse-proxy lists. `region` is the source-level
// label; per-line region tags override it, and lines explicitly labelled
// outside Asia are dropped. Mixed lists (region null) only contribute lines
// with an explicit Asia tag. Generic curated Asia/Unicom lists use 'AS'.
export const SEEDS = [
  feed('tc-hk', '天诚HK', 'https://bestcf.pages.dev/tiancheng/hk.txt', 'HK'),
  feed('tc-jp', '天诚JP', 'https://bestcf.pages.dev/tiancheng/jp.txt', 'JP'),
  feed('tc-kr', '天诚KR', 'https://bestcf.pages.dev/tiancheng/kr.txt', 'KR'),
  feed('tc-sg', '天诚SG', 'https://bestcf.pages.dev/tiancheng/sg.txt', 'SG'),
  feed('tc-tw', '天诚TW', 'https://bestcf.pages.dev/tiancheng/tw.txt', 'TW'),
  feed('tc2', '天诚2', 'https://bestcf.pages.dev/tiancheng2/all.txt', null),
  feed('s5-hk', 'S5HK', 'https://bestcf.pages.dev/s5gy/hk.txt', 'HK'),
  feed('s5-jp', 'S5JP', 'https://bestcf.pages.dev/s5gy/jp.txt', 'JP'),
  feed('s5-sg', 'S5SG', 'https://bestcf.pages.dev/s5gy/sg.txt', 'SG'),
  feed('lzj', '辣子鸡', 'https://bestcf.pages.dev/lzj/all.txt', null),
  feed('cm', 'CM反代', 'https://bestcf.pages.dev/cmliu/all.txt', null),
  feed('mia', 'Mia反代', 'https://bestcf.tools12345.com/xinyitang3/ipv4.txt', null),
  feed('mjz', 'MJZ联通', 'https://cf.junzhen.qzz.io/best_ips.txt', null),
  feed('ipdb', 'IPDB反代', 'https://ipdb.api.030101.xyz/?type=bestproxy&country=true', null, 24),
  git('bury', 'burylove亚洲', 'burylove-baby/cf-ips', 'asia.txt', null),
  git('dudu-hk', 'duduskyingHK', 'duduskying/bestcf-IP', 'hk.txt', 'HK'),
  git('dudu-jp', 'duduskyingJP', 'duduskying/bestcf-IP', 'jp.txt', 'JP'),
  git('dudu-sg', 'duduskyingSG', 'duduskying/bestcf-IP', 'sg.txt', 'SG'),
  git('dudu-tw', 'duduskyingTW', 'duduskying/bestcf-IP', 'tw.txt', 'TW'),
  git('ww-hk', '万物HK', 'wanwushequ/ProxyIP', 'HK.txt', 'HK'),
  git('ww-jp', '万物JP', 'wanwushequ/ProxyIP', 'JP.txt', 'JP'),
  git('ww-sg', '万物SG', 'wanwushequ/ProxyIP', 'SG.txt', 'SG'),
  git('ww-kr', '万物KR', 'wanwushequ/ProxyIP', 'KR.txt', 'KR'),
  git('ww-tw', '万物TW', 'wanwushequ/ProxyIP', 'TW.txt', 'TW'),
  git('cfcdn-hk', 'CFcdnHK', 'qjt0409/CFcdn', 'by-region/HK.txt', 'HK'),
  git('cfcdn-jp', 'CFcdnJP', 'qjt0409/CFcdn', 'by-region/JP.txt', 'JP'),
  git('qq-hk', '千启HK', 'qianqikang900-lang/proxyip', 'proxyip-HK.txt', 'HK'),
  git('qq-sg', '千启SG', 'qianqikang900-lang/proxyip', 'proxyip-SG.txt', 'SG'),
  git('rx-jp', 'RXJP', 'rxsweet/scan-proxyip', 'proxy-scaner/proxy_list/proxyList_JP.txt', 'JP', 336),
  git('rx-sg', 'RXSG', 'rxsweet/scan-proxyip', 'proxy-scaner/proxy_list/proxyList_SG.txt', 'SG', 336),
  git('lz', 'LZ联通', 'love-ztm/cfip', 'ubest_ips.txt', null),
  git('guard', 'GuardSkill', 'GuardSkill/CFOpt', 'proxyip-best.txt', null),
  git('cdngogo', 'Cdngogo', 'cdngogo/CFIP', 'best_ips.txt', null),
  git('bigshark', 'Bigshark', 'bigshark1024/cfip', 'best_ips.txt', null),
  git('romaluo', 'Romaluo', 'Romaluo/cf-ip', 'IP.txt', null),
  git('wwuyi', 'Wwuyi', 'Wwuyi123/CF-Proxyip', 'ips_with_country/allowed_ips_with_country.txt', null),
  git('sdf', '地区精选', 'sdfiuhwieuh/cf-node-selector', 'out/regions_best.txt', null),
  git('chris', 'chris反代', 'chris202010/yxym', 'proxyip.txt', null),
  git('aryn', 'NiREvil每日池', 'arynsr/proxyip-daily', 'proxy-ips.txt', null),
  git('cb', 'CB反代', 'CB-X2-Jun/cf-proxyip-lists', 'proxyip.txt', null, 1440),
  git('farel', 'Farel实测', 'FarelRA/proxyip-tracker', 'result/tested-ips.csv', null),
  git('xgonce', 'xgonce实测', 'xgonce/Cloudflare_IP', 'result.csv', null),
  git('emilia', 'Emilia验证', 'papapapapdelesia/Emilia', 'Data/alive.txt', null),
  git('apac', 'APAC反代', 'weduolijia/-CF-IP', 'raw.all', null, 1440),
  git('emilia-cc', 'Emilia分国', 'papapapapdelesia/Emilia', 'Data/Country-ALIVE.txt', null, 336),
  git('sanzang', 'sanzang混合', 'sanzang-tango/best-cf-ip', 'best-cf-ipv4.txt', null, 96)
];
// Region prior for a Guangdong Unicom line: HK/TW/JP routes are usually the
// shortest, KR/SG next, generic Asia-labelled pools last. A prior, not a
// filter; sustained-download validation decides who publishes.
// Core Asia first, nearby regions next. Far regions (US/Europe/...) may
// enter only on sustained-download merit: engine.mjs holds them to higher
// median/worst-rate floors plus multi-round stability, because US
// residential pools measured ~1 Mbps on the user's line historically while
// cloud peak speed looked fine. A generic "Asia/Unicom" label without a
// specific region is not evidence enough to publish.
export const REGION_WEIGHT = Object.freeze({
  HK: 10, TW: 10, JP: 9, MO: 9, KR: 8, SG: 8,
  MY: 7, PH: 6, ID: 6, VN: 6, TH: 6, IN: 5,
  RU: 5, KZ: 5, AU: 4, NZ: 3,
  US: 2, CA: 2, DE: 1, NL: 1, GB: 1, FR: 1, ES: 1, IT: 1, PL: 1, SE: 1,
  CH: 1, AT: 1, BE: 1, DK: 1, FI: 1, NO: 1, IE: 1, PT: 1, CZ: 1, HU: 1,
  RO: 1, BG: 1, HR: 1, SK: 1, SI: 1, LT: 1, LV: 1, EE: 1, GR: 1, TR: 1,
  UA: 1, ZA: 0, MX: 0, AR: 0, CL: 0, CO: 0, PE: 0, BR: 0
});
export const CORE_ASIA = Object.freeze(['HK', 'TW', 'JP', 'MO', 'KR', 'SG', 'MY', 'PH', 'ID', 'VN', 'TH', 'IN']);
export const NEARBY = Object.freeze(['RU', 'KZ', 'AU', 'NZ']);
export const ASIA_REGIONS = Object.freeze(Object.keys(REGION_WEIGHT));
