import { SEEDS, H, POLICY as P, ASIA_REGIONS } from './config.mjs';
import { api, cause, cf, check, endpoint, hash, pool, read, safeURL, sleep } from './net.mjs';
import { discover, gitSource, linked, robots } from './discovery.mjs';

export const fresh = (at, now, hours) =>
  Number.isFinite(at) && at > 0 && at <= now + 300000 && now - at <= hours * H;

const REGION_PATTERNS = [
  ['HK', /香港|港岛|hong\s?kong|(?:^|[\s#|,/-])hk(?:$|[\s#|,/-])|hkg/i],
  ['TW', /台湾|台灣|宝岛|taiwan|(?:^|[\s#|,/-])tw(?:$|[\s#|,/-])|tpe/i],
  ['JP', /日本|东京|大阪|japan|tokyo|osaka|(?:^|[\s#|,/-])jp(?:$|[\s#|,/-])|nrt|kix/i],
  ['KR', /韩国|韓國|首尔|korea|seoul|(?:^|[\s#|,/-])kr(?:$|[\s#|,/-])|icn/i],
  ['SG', /新加坡|坡县|singapore|(?:^|[\s#|,/-])sg(?:$|[\s#|,/-])|sin/i],
  ['MO', /澳门|澳門|macau|macao|(?:^|[\s#|,/-])mo(?:$|[\s#|,/-])/i],
  ['MY', /马来西亚|馬來西亞|吉隆坡|malaysia|(?:^|[\s#|,/-])my(?:$|[\s#|,/-])|kul/i],
  ['PH', /菲律宾|菲律賓|马尼拉|philippines|manila|(?:^|[\s#|,/-])ph(?:$|[\s#|,/-])|mnl/i],
  ['ID', /印度尼西亚|印尼|雅加达|indonesia|jakarta|(?:^|[\s#|,/-])id(?:$|[\s#|,/-])|cgk/i],
  ['VN', /越南|胡志明|河内|vietnam|(?:^|[\s#|,/-])vn(?:$|[\s#|,/-])|sgn|han/i],
  ['TH', /泰国|泰國|曼谷|thailand|bangkok|(?:^|[\s#|,/-])th(?:$|[\s#|,/-])|bkk/i],
  ['IN', /印度|孟买|india|mumbai|(?:^|[\s#|,/-])in(?:$|[\s#|,/-])|bom|del/i],
  ['RU', /俄罗斯|俄羅斯|远东|海参崴|符拉迪沃斯托克|哈巴罗夫斯克|russia|vladivostok|khabarovsk|(?:^|[\s#|,/-])ru(?:$|[\s#|,/-])|vvo/i],
  ['KZ', /哈萨克斯坦|阿拉木图|kazakhstan|almaty|(?:^|[\s#|,/-])kz(?:$|[\s#|,/-])|ala/i],
  ['AU', /澳大利亚|澳洲|悉尼|australia|sydney|(?:^|[\s#|,/-])au(?:$|[\s#|,/-])|syd/i],
  ['NZ', /新西兰|新西蘭|奥克兰|new zealand|auckland|(?:^|[\s#|,/-])nz(?:$|[\s#|,/-])|akl/i]
];
// Far-region labels are recognised (not dropped) so those entries can earn
// a place on sustained-download merit under stricter floors in engine.mjs.
const FAR_PATTERNS = [
  ['US', /美国|美國|united states|(?:^|[\s#|,/-])(?:us|usa)(?:$|[\s#|,/-])/i],
  ['CA', /加拿大|canada|(?:^|[\s#|,/-])ca(?:$|[\s#|,/-])/i],
  ['DE', /德国|德國|germany|(?:^|[\s#|,/-])de(?:$|[\s#|,/-])/i],
  ['NL', /荷兰|荷蘭|netherlands|(?:^|[\s#|,/-])nl(?:$|[\s#|,/-])/i],
  ['GB', /英国|英國|united kingdom|(?:^|[\s#|,/-])(?:gb|uk)(?:$|[\s#|,/-])/i],
  ['FR', /法国|法國|france|(?:^|[\s#|,/-])fr(?:$|[\s#|,/-])/i],
  ['BR', /巴西|brazil|(?:^|[\s#|,/-])br(?:$|[\s#|,/-])/i]
];
const FAR_CODES = ['ES','IT','PL','SE','CH','AT','BE','DK','FI','NO','IE','PT','CZ','HU','RO','BG','HR','SK','SI','LT','LV','EE','GR','TR','UA','ZA','MX','AR','CL','CO','PE'];
export function regionOf(label, fallback) {
  for (const [region, pattern] of FAR_PATTERNS)
    if (pattern.test(label)) return region;
  const code = label.match(/(?:#|,|\|)\s*([A-Z]{2})(?=$|[\s#|,/-])/);
  if (code && FAR_CODES.includes(code[1].toUpperCase())) return code[1].toUpperCase();
  for (const [region, pattern] of REGION_PATTERNS)
    if (pattern.test(label)) return region;
  return fallback ?? null;
}
function stampOf(text, now) {
  let stamp = 0;
  for (const m of text.matchAll(/(20\d\d)[-\/](\d\d)[-\/](\d\d)[ _T](\d\d):(\d\d)(?::(\d\d))?/g)) {
    const t = Date.parse(`${m[1]}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:${m[6] ?? '00'}+08:00`);
    if (Number.isFinite(t)) stamp = Math.max(stamp, t);
  }
  for (const m of text.matchAll(/\|\s*(\d\d)-(\d\d) (\d\d):(\d\d)\s*\|/g)) {
    const year = new Date(now + 8 * H).getUTCFullYear();
    const parse = y => Date.parse(`${y}-${m[1]}-${m[2]}T${m[3]}:${m[4]}:00+08:00`);
    const t = parse(year) > now + 300000 ? parse(year - 1) : parse(year);
    if (Number.isFinite(t)) stamp = Math.max(stamp, t);
  }
  return stamp;
}
// Parse one public list. Only non-Cloudflare-range endpoints on standard TLS
// ports with an Asia region (per-line tag or source-level label) survive.
export function parseSource(s, text, modified, now) {
  check(!/<(?:html|script|body|!doctype)\b/i.test(text), 'format');
  const textStamp = stampOf(text, now);
  const stamp = Math.max(textStamp, Number.isFinite(modified) ? modified : 0);
  // A list with a visible in-text timestamp must be fresh. A stale
  // Last-Modified header alone proves nothing (several feeds regenerate
  // content behind a fixed header), so those are policed by the unchanged-
  // fingerprint health check in sources() instead.
  check(!textStamp || fresh(textStamp, now, s.hours), 'stale');
  const rows = new Map();
  let processed = 0, matched = 0;
  // Some feeds (weduolijia APAC raw.all) are comma-separated entries on one
  // line: ip:port#CC#51ms,ip:port#CC#52ms,... Split those into entries.
  const expanded = text.replace(/^\uFEFF/, '').trim().split(/\r?\n/).flatMap(raw => {
    const hits = [...raw.matchAll(/(?:\d{1,3}\.){3}\d{1,3}:\d{1,5}#[A-Za-z]{2}(?:#[^,]*)?/g)];
    return hits.length > 1 ? hits.map(h => h[0]) : [raw];
  });
  for (const raw of expanded) {
    const line = raw.trim();
    if (!line || line.length > 400 || line.startsWith('#')) continue;
    if (/^(?:ip|address|地址)[,，]/i.test(line)) continue;
    processed++;
    const m = /^((?:\d{1,3}\.){3}\d{1,3})(?::(\d{1,5}))?(?=$|[,\s#，|])/.exec(line);
    if (!m) continue;
    matched++;
    const port = m[2] ?? line.slice(m[1].length).match(/^,\s*(\d{2,5})(?=,|$)/)?.[1] ?? 443;
    const key = m[1] + ':' + port;
    if (!endpoint(key) || cf(m[1])) continue; // CF-range = not a reverse proxy
    const region = regionOf(line.slice(m[0].length), s.region);
    if (!region || !ASIA_REGIONS.includes(region)) continue;
    const unicom = /联通|unicom/i.test(line) || /联通/.test(s.label);
    const prev = rows.get(key);
    if (!prev || prev.region === 'AS' && region !== 'AS')
      rows.set(key, { key, region, unicom, at: stamp || now });
    if (rows.size >= 2000) break;
  }
  check(processed === 0 || matched >= processed * 0.4, 'format');
  check(rows.size >= P.minRows, 'few');
  return { rows, stamp: stamp || now };
}
export async function loadSource(s, now, get = read) {
  let url = s.url, modified;
  if (s.kind === 'git') {
    const path = '/repos/' + s.repo + '/commits?per_page=1&path=' + encodeURIComponent(s.path);
    const commit = (await api(path, get))[0];
    check(/^[a-f0-9]{40}$/.test(commit?.sha), 'commit');
    modified = Date.parse(commit.commit.committer.date);
    check(fresh(modified, now, s.hours), 'stale');
    url = url.replace('/HEAD/', '/' + commit.sha + '/');
  }
  if (s.kind === 'web') await robots(safeURL(url), get);
  const res = await get(url);
  return parseSource(s, res.text, modified ?? res.modified, now);
}
function family(s) {
  if (s.repo) return 'gh/' + s.repo.split('/')[0].toLowerCase();
  const parts = new URL(s.url).hostname.split('.');
  return parts.slice(-2).join('.');
}
export function mirror(a, b) {
  const ips = rows => new Set([...rows.keys()].map(k => k.split(':')[0]));
  const left = ips(a), right = ips(b);
  let n = 0;
  for (const key of left) if (right.has(key)) n++;
  return n >= P.minRows && n >= P.overlap * Math.min(left.size, right.size);
}
function restore(x) {
  if (!x || typeof x.url !== 'string') return;
  const s = x.kind === 'git' ? gitSource(x.repo, x.path) : linked(x.url);
  if (s && s.url === x.url && s.id === x.id) return s;
}
function trim(state, now) {
  state.dynamic = (state.dynamic ?? []).map(restore).filter(Boolean).filter(x => {
    const h = state.health[x.id];
    return !h || now - (h.lastOK || h.added) < P.lifetime;
  });
  const live = new Set([...SEEDS, ...state.dynamic].map(x => x.id));
  for (const id of Object.keys(state.health)) if (!live.has(id)) delete state.health[id];
}
// Load every seed plus a rotating slice of auto-discovered sources. New
// sources sit in trial until they load cleanly twice; failing or unchanged
// sources accrue strikes and are cooled down / disabled. Mirror lists are
// rejected so one pool cannot masquerade as multi-source consensus.
export async function sources(state, now, { find = discover, load = loadSource, delay = sleep } = {}) {
  state.health ??= {};
  trim(state, now);
  let discovery = { skipped: true };
  const due = !state.searchAt || now - state.searchAt >= P.discoverEvery;
  if (due) {
    state.searchAt = now;
    state.cursor = (state.cursor ?? 0) + 1;
    try {
      const r = await find(now, state.cursor - 1, read, [...SEEDS, ...state.dynamic]);
      discovery = { ...r.events, added: 0 };
      for (const item of r.found) {
        const x = restore(item);
        if (!x || [...SEEDS, ...state.dynamic].some(y => y.url === x.url)) continue;
        if (state.dynamic.length >= P.maxDynamic) {
          const rank = s => {
            const h = state.health[s.id];
            return (h?.fails ?? 0) * 1000 + (h?.stage === 'active' ? 0 : 100) +
              (now - (h?.added ?? now)) / (24 * H);
          };
          state.dynamic.sort((a, b) => rank(b) - rank(a));
          if (rank(state.dynamic[0]) < 100 && discovery.added) break;
          state.dynamic.shift();
        }
        state.dynamic.push(x);
        discovery.added++;
      }
      trim(state, now);
    } catch (e) { discovery = { error: cause(e) }; }
  }
  const initial = new Set(SEEDS.map(x => x.id));
  const available = state.dynamic.filter(x => (state.health[x.id]?.retry ?? 0) <= now);
  available.sort((a, b) => (state.health[a.id]?.checked ?? 0) - (state.health[b.id]?.checked ?? 0));
  const all = [...SEEDS, ...state.dynamic];
  const selected = new Set(available.slice(0, P.maxDynamicFetch).map(x => x.id));
  const stats = [], todo = [];
  for (const s of all) {
    const h = state.health[s.id] ??= { added: now, stage: initial.has(s.id) ? 'active' : 'trial', passes: 0, fails: 0 };
    if (h.retry > now || (!initial.has(s.id) && !selected.has(s.id)))
      stats.push({ id: s.id, status: h.retry > now ? 'cooldown' : 'rotation' });
    else todo.push(s);
  }
  todo.sort((a, b) => Number(state.health[b.id].stage === 'active') - Number(state.health[a.id].stage === 'active'));
  const pending = new Map();
  const result = await pool(todo, 4, async (s, i) => {
    const host = new URL(s.url).hostname, previous = pending.get(host);
    let unlock;
    pending.set(host, new Promise(resolve => { unlock = resolve; }));
    try {
      if (previous) { await previous; await delay(450); }
      else if (i) await delay(250 + (i % 4) * 130);
      const { rows, stamp } = await load(s, now);
      return { s, rows, stamp };
    } catch (e) { return { s, error: cause(e) }; }
    finally { unlock(); }
  });
  const active = [], seen = [], candidates = new Map();
  for (const { s, rows, stamp, error } of result) {
    const h = state.health[s.id], group = family(s);
    const copy = rows && seen.find(other => mirror(rows, other.rows));
    if (rows) {
      const fingerprint = hash([...rows.keys()].sort().join(','));
      if (h.fingerprint !== fingerprint) { h.fingerprint = fingerprint; h.changed = now; }
    }
    const status = copy ? 'mirror' : error || (now - h.changed > 72 * H ? 'unchanged' : null);
    h.checked = now;
    if (status) {
      if (status === 'http429') h.retry = now + 2 * H;
      else {
        h.fails++;
        h.passes = 0;
        if (h.fails >= P.strikeLimit) {
          h.stage = 'disabled';
          h.retry = now + P.cool * Math.min(8, 2 ** (h.fails - P.strikeLimit));
        }
      }
      stats.push({ id: s.id, status, copyOf: copy?.id, stage: h.stage, count: rows?.size ?? 0 });
      continue;
    }
    if (h.stage === 'disabled') h.stage = 'trial';
    if (!h.passes || now - h.lastOK >= P.trialInterval) { h.passes++; h.lastOK = now; }
    h.fails = 0;
    h.retry = 0;
    if (h.passes >= 2) h.stage = 'active';
    stats.push({ id: s.id, status: h.stage, count: rows.size, updated: stamp });
    seen.push({ id: s.id, rows });
    if (h.stage !== 'active') continue;
    active.push(s.id);
    for (const row of rows.values()) {
      if (!candidates.has(row.key)) candidates.set(row.key, []);
      candidates.get(row.key).push({ ...row, id: s.id, label: s.label, group, expiry: row.at + s.hours * H });
    }
  }
  return { candidates, active, stats, discovery };
}
// Only attribute probe failures to a source when other pools are working.
export function accountForFailures(state, data, tests, now) {
  if (Object.values(tests).filter(t => t.ok).length < 2) return;
  const tested = new Map();
  for (const [key, t] of Object.entries(tests)) {
    for (const id of new Set((data.candidates.get(key) ?? []).map(x => x.id))) {
      const group = tested.get(id) ?? { passed: 0, total: 0 };
      group.total++;
      if (t.ok) group.passed++;
      tested.set(id, group);
    }
  }
  for (const [id, group] of tested) {
    const h = state.health?.[id];
    if (!h) continue;
    if (group.passed) { h.dry = 0; h.misses = 0; continue; }
    h.dry = (h.dry ?? 0) + 1;
    h.misses = (h.misses ?? 0) + group.total;
    if (h.dry >= 3 && h.misses >= 6) {
      h.stage = 'disabled'; h.passes = 0; h.retry = now + P.cool; h.dry = 0; h.misses = 0;
      const row = data.stats.find(x => x.id === id);
      if (row) row.status = 'probe-cooldown';
    }
  }
}
