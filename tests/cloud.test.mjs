import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { SEEDS, POLICY as P, PATHS, ASIA_REGIONS } from '../cloud/config.mjs';
import { parseSource, regionOf, mirror } from '../cloud/sources.mjs';
import { segment, metrics, probe } from '../cloud/probe.mjs';
import { round, rank, line, validTest, fileFeedback } from '../cloud/engine.mjs';
import { run, verify } from '../cloud/run.mjs';
import { cf, endpoint } from '../cloud/net.mjs';

const NOW = Date.parse('2027-01-02T08:30:00Z');
const feed = (region = null, hours = 48) => ({ id: 't', label: 'Test', kind: 'feed', url: 'https://example.com/x.txt', region, hours });

test('seeds are Asia reverse-proxy sources only', () => {
  assert.ok(SEEDS.length >= 20);
  for (const s of SEEDS) {
    assert.ok(s.region === null || ASIA_REGIONS.includes(s.region), s.id);
    assert.ok(!/wetest|cfhub|cfyes|vvhan|zhixuan|gd-unicom/i.test(s.url), s.id);
  }
});

test('parser keeps Asia non-CF endpoints, drops CF range and non-Asia', () => {
  const text = [
    '45.78.45.157:443#天诚 | HK | 45.78.45.157:443',
    '104.17.156.117:443#HK',
    '82.139.194.116:8443#DE',
    '54.46.29.202:8004#HK',
    '8.212.12.98#HK',
    '193.123.166.233#JP',
    '1.2.3.4:443#no region here'
  ].join('\n');
  const { rows } = parseSource(feed(), text, NOW, NOW);
  assert.deepEqual([...rows.keys()].sort(), ['193.123.166.233:443', '45.78.45.157:443', '8.212.12.98:443', '82.139.194.116:8443']);
  assert.equal(rows.get('45.78.45.157:443').region, 'HK');
  assert.equal(rows.get('193.123.166.233:443').region, 'JP');
});

test('parser uses source region fallback and rejects stale stamped lists', () => {
  const { rows } = parseSource(feed('SG'), '89.34.227.117:443\n38.55.198.63:443', NOW, NOW);
  assert.equal(rows.size, 2);
  assert.equal(rows.get('89.34.227.117:443').region, 'SG');
  const stale = '45.78.45.157:443#HK | 10-15 02:33 | x\n47.86.176.143:443#HK';
  assert.throws(() => parseSource(feed(), stale, undefined, NOW), /stale/);
});

test('regionOf prioritizes explicit tags and drops non-Asia', () => {
  assert.equal(regionOf('#港岛茶记 | HK', null), 'HK');
  assert.equal(regionOf('#韩国 KR', null), 'KR');
  assert.equal(regionOf('#US', 'HK'), 'US');
  assert.equal(regionOf('#亚洲联通', null), null);
  assert.equal(regionOf('#AU', null), 'AU');
  assert.equal(regionOf('#俄罗斯远东', null), 'RU');
  assert.equal(regionOf('#MY', null), 'MY');
  assert.equal(regionOf('#nothing', null), null);
});

const goodSample = [200, 50, 800, 603_000];
test('segment requires cf-ray, whole file, bounded first/gap/total', () => {
  const base = {
    headers: { 'cf-ray': 'x-HKG', 'content-type': 'application/javascript' },
    body: Buffer.alloc(603_000, 97), first: 200, gap: 50, total: 800
  };
  assert.deepEqual(segment(base), goodSample);
  assert.throws(() => segment({ ...base, headers: { 'content-type': 'application/javascript' } }), /content/);
  assert.throws(() => segment({ ...base, body: Buffer.alloc(1000) }), /length/);
  assert.throws(() => segment({ ...base, first: 9999 }), /first/);
});

test('metrics ranks worst-sample sustained rate first and enforces floors', () => {
  const steady = metrics(Array(6).fill(goodSample));
  const bursty = metrics([[100, 10, 400, 603_000], ...Array(5).fill([900, 400, 3000, 603_000])]);
  assert.ok(steady.score > bursty.score);
  assert.ok(steady.medianMbps > 5);
  assert.throws(() => metrics(Array(6).fill([200, 50, 3900, 400_000])), /sustain/);
  assert.equal(validTest({ ok: true, score: steady.score, samples: Array(6).fill(goodSample) }), true);
  assert.equal(validTest({ ok: true, score: 1, samples: Array(6).fill(goodSample) }), false);
});

test('probe validates through cdnjs SNI and records failures', async () => {
  const send = async ({ ip, host }) => {
    assert.equal(host, 'cdnjs.cloudflare.com');
    if (ip === '9.9.9.9') throw Object.assign(new Error('timeout'), { reason: 'timeout' });
    return {
      headers: { 'cf-ray': 'x', 'content-type': 'application/javascript; charset=utf-8' },
      body: Buffer.alloc(603_000, 97), first: 180, gap: 40, total: 750
    };
  };
  const out = await probe(['45.78.45.157:443', '9.9.9.9:443'], { send, wait: async () => {} });
  assert.equal(out['45.78.45.157:443'].ok, true);
  assert.equal(out['9.9.9.9:443'].ok, false);
});

function fakeData(entries) {
  const candidates = new Map();
  for (const [key, region, sourceId] of entries) {
    candidates.set(key, [{
      key, region, unicom: true, at: NOW, id: sourceId,
      label: sourceId, group: 'g/' + sourceId, expiry: NOW + 48 * 3600_000
    }]);
  }
  return {
    candidates, active: [...new Set(entries.map(e => e[2]))],
    stats: [...new Set(entries.map(e => e[2]))].map(id => ({ id, status: 'active', count: 5 })),
    discovery: { skipped: true }
  };
}
const okTest = () => metrics(Array(6).fill(goodSample));

test('round publishes only qualified Asia reverse entries with remarks', async () => {
  const entries = [
    ['45.78.45.157:443', 'HK', 'a'], ['47.86.176.143:443', 'HK', 'b'],
    ['54.248.15.203:443', 'JP', 'c'], ['89.34.227.117:443', 'SG', 'd'],
    ['140.235.39.162:443', 'TW', 'e'], ['3.38.190.222:443', 'KR', 'f']
  ];
  const state = { version: 2 };
  const { body, audit } = await round({
    now: NOW, old: '104.17.156.117:443#old\n', state,
    collect: async () => fakeData(entries),
    measure: async keys => Object.fromEntries(keys.map(k => [k, okTest()]))
  });
  assert.equal(audit.mode, 'published');
  assert.equal(audit.entries.length, 6);
  for (const l of body.trim().split('\n')) {
    assert.match(l, /#反代-亚洲-(HK|TW|JP|MO|KR|SG|MY|PH|ID|VN|TH|IN|RU|KZ|AU|NZ)-/);
    assert.equal(cf(l.split(':')[0]), false);
  }
  assert.ok(!body.includes('104.17.156.117'));
});

test('round holds old list when fewer than minPublish qualify', async () => {
  const entries = [['45.78.45.157:443', 'HK', 'a'], ['47.86.176.143:443', 'HK', 'b']];
  const { body, audit } = await round({
    now: NOW, old: '104.17.156.117:443#old\n', state: { version: 2 },
    collect: async () => fakeData(entries),
    measure: async keys => Object.fromEntries(keys.map(k => [k, okTest()]))
  });
  assert.equal(body, null);
  assert.equal(audit.mode, 'held');
});

test('rank is sticky: challenger needs margin and repeated wins', () => {
  const mk = (key, score) => ({
    key, score, vote: 0, region: 'HK', unicom: false,
    groups: ['g'], source: 's', sourceId: 's'
  });
  const state = {};
  const q = [mk('45.1.1.1:443', 100), mk('47.2.2.2:443', 80)];
  // previous leader is the weaker entry; one round is not enough to flip
  let chosen = rank(structuredClone(q), ['47.2.2.2:443'], state, NOW);
  assert.equal(chosen[0].key, '47.2.2.2:443');
  chosen = rank(structuredClone(q), ['47.2.2.2:443'], state, NOW + 3600_000);
  chosen = rank(structuredClone(q), ['47.2.2.2:443'], state, NOW + 2 * 3600_000);
  assert.equal(chosen[0].key, '45.1.1.1:443');
});

test('line remark format', () => {
  assert.equal(
    line({ key: '45.78.45.157:443', region: 'HK', source: '天诚HK' }),
    '45.78.45.157:443#反代-亚洲-HK-天诚HK-45.78.45.157');
});

test('fileFeedback starts clean and applies new verdicts', () => {
  const state = {};
  assert.equal(fileFeedback('{"entries":[]}', state, NOW), 0);
  const doc = JSON.stringify({ entries: [{ key: '45.78.45.157:443', verdict: 'good', until: NOW + 86400000 }] });
  assert.equal(fileFeedback(doc, state, NOW), 1);
  assert.equal(state.votes['45.78.45.157:443'].verdict, 'good');
});

test('mirror detection', () => {
  const rows = ks => new Map(ks.map(k => [k, {}]));
  assert.equal(mirror(rows(['1.1.1.1:443', '2.2.2.2:443']), rows(['1.1.1.1:8443', '2.2.2.2:443'])), true);
  assert.equal(mirror(rows(['1.1.1.1:443']), rows(['3.3.3.3:443'])), false);
});

test('run resets legacy state and publishes to all paths', async () => {
  const root = mkdtempSync(join(tmpdir(), 'asia-reverse-'));
  mkdirSync(join(root, 'ip'), { recursive: true });
  mkdirSync(join(root, 'domain'), { recursive: true });
  writeFileSync(join(root, 'ip/cloud-state.json'),
    JSON.stringify({ version: 1, votes: { '104.17.156.117:443': { verdict: 'good', until: NOW + 999999 } } }));
  writeFileSync(join(root, 'ip/feedback.json'), '{"entries":[]}');
  for (const p of PATHS) {
    mkdirSync(join(root, p, '..'), { recursive: true });
    writeFileSync(join(root, p), '104.17.156.117:443#old\n');
  }
  const entries = [
    ['45.78.45.157:443', 'HK', 'a'], ['47.86.176.143:443', 'HK', 'b'],
    ['54.248.15.203:443', 'JP', 'c'], ['89.34.227.117:443', 'SG', 'd'],
    ['140.235.39.162:443', 'TW', 'e']
  ];
  const audit = await run(root, {
    now: NOW,
    collect: async () => fakeData(entries),
    measure: async keys => Object.fromEntries(keys.map(k => [k, okTest()]))
  });
  assert.equal(audit.mode, 'published');
  const state = JSON.parse(readFileSync(join(root, 'ip/cloud-state.json'), 'utf8'));
  assert.equal(state.version, 2);
  assert.equal(state.votes['104.17.156.117:443'], undefined);
  for (const p of PATHS) {
    const body = readFileSync(join(root, p), 'utf8');
    assert.match(body, /反代-亚洲/);
    assert.ok(!body.includes('104.17.156.117'));
  }
  assert.equal(verify(root), 'published');
  assert.ok(existsSync(join(root, 'ip/cloud-audit.json')));
});

test('endpoint port filter', () => {
  assert.ok(endpoint('45.78.45.157:8443'));
  assert.equal(endpoint('45.78.45.157:8004'), undefined);
  assert.equal(endpoint('10.0.0.1:443'), undefined);
});

test('parser handles comma-separated APAC feed and Emilia CSV', () => {
  const apac = '45.78.45.157:443#HK#42ms,54.248.15.203:443#JP#58ms,188.255.156.202:443#US#180ms,104.17.1.1:443#HK#30ms';
  const a = parseSource(feed(), apac, NOW, NOW);
  assert.deepEqual([...a.rows.keys()].sort(), ['188.255.156.202:443', '45.78.45.157:443', '54.248.15.203:443']);
  const csv = '45.78.45.157,443,HK,Some ISP\n54.248.15.203,8443,JP,Other ISP\n1.2.3.4,9999,HK,Bad Port';
  const b = parseSource(feed(), csv, NOW, NOW);
  assert.deepEqual([...b.rows.keys()].sort(), ['45.78.45.157:443', '54.248.15.203:8443']);
});


test('far-region entries need sustained floors and two good rounds', async () => {
  const entries = [
    ['45.78.45.157:443', 'HK', 'a'], ['47.86.176.143:443', 'HK', 'b'],
    ['54.248.15.203:443', 'JP', 'c'], ['89.34.227.117:443', 'SG', 'd'],
    ['188.255.156.202:443', 'US', 'e']
  ];
  const state = { version: 2 };
  const collect = async () => fakeData(entries);
  const measure = async keys => Object.fromEntries(keys.map(k => [k, okTest()]));
  const first = await round({ now: NOW, old: '', state, collect, measure });
  assert.ok(!first.body.includes('188.255.156.202'), 'US held back in round 1');
  const second = await round({ now: NOW + 3600_000, old: first.body, state, collect, measure });
  assert.ok(second.body.includes('188.255.156.202'), 'US admitted after two sustained rounds');
  assert.match(second.body, /反代-远区-US/);
});
