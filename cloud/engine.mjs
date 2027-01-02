import { POLICY as P, DAY, H, REGION_WEIGHT, CORE_ASIA, NEARBY } from './config.mjs';
import { check, endpoint, cf, hash } from './net.mjs';
import { metrics, probe } from './probe.mjs';
import { sources, accountForFailures } from './sources.mjs';

export function oldKeys(text = '') {
  return [...new Set(text.split(/\r?\n/).map(x => x.split('#')[0].trim()).filter(endpoint))].slice(0, P.limit);
}
// Playback feedback from the workflow_dispatch input:
// "IP:port loadSeconds stalls" for an entry on the current list.
export function feedback(input, state, previous, now) {
  state.votes ??= {};
  for (const [k, v] of Object.entries(state.votes)) if (v.until <= now) delete state.votes[k];
  if (!input.trim()) return;
  const parts = input.trim().split(/\s+/), [key, load, stalls] = parts;
  check(parts.length === 3 && previous.includes(key) && endpoint(key) &&
    /^\d{1,3}(?:\.\d{1,2})?$/.test(load) && /^\d{1,3}$/.test(stalls), 'feedback');
  const verdict = +stalls > 0 || +load >= 10 ? 'avoid' : +load <= 4 ? 'good' : 'slow';
  state.votes[key] = { verdict, until: now + (verdict === 'good' ? 7 : 3) * DAY };
}
// Maintainer-written feedback file (ip/feedback.json), applied when its
// content changes. Starts empty in this rebuild; no legacy verdicts.
export function fileFeedback(text, state, now) {
  state.votes ??= {};
  if (!text?.trim()) return 0;
  const digest = hash(text);
  if (state.feedbackHash === digest) return 0;
  state.feedbackHash = digest;
  let doc;
  try { doc = JSON.parse(text); } catch { return 0; }
  const entries = Array.isArray(doc) ? doc : doc?.entries;
  if (!Array.isArray(entries)) return 0;
  let applied = 0;
  for (const e of entries.slice(0, 64)) {
    if (!e || !endpoint(e.key) || !['good', 'slow', 'avoid'].includes(e.verdict) ||
      !Number.isFinite(e.until) || e.until <= now) continue;
    state.votes[e.key] = { verdict: e.verdict, until: Math.min(e.until, now + 7 * DAY) };
    applied++;
  }
  return applied;
}
const prefix = key => key.split('.').slice(0, 3).join('.');
const ipv4 = key => key.split(':')[0];
function summarize(key, rows) {
  const groups = [...new Set(rows.map(r => r.group))];
  // Best region evidence wins; a Unicom-labelled row is a plus for this line.
  const best = [...rows].sort((a, b) =>
    (REGION_WEIGHT[b.region] ?? 0) - (REGION_WEIGHT[a.region] ?? 0) ||
    Number(b.unicom) - Number(a.unicom) || a.id.localeCompare(b.id))[0];
  return {
    key, groups, region: best.region, unicom: rows.some(r => r.unicom),
    source: best.label, sourceId: best.id,
    sourceIds: [...new Set(rows.map(r => r.id))]
  };
}
function prepare(data, state, previous, now) {
  const poolMap = new Map(data.candidates);
  const live = new Set(data.stats.filter(x => ['active', 'rotation'].includes(x.status)).map(x => x.id));
  for (const [key, rec] of Object.entries(state.recent ?? {})) {
    if (poolMap.has(key) || now - rec.seen >= P.recent) continue;
    const evidence = rec.rows.filter(r => live.has(r.id) && r.expiry >= now);
    if (evidence.length) poolMap.set(key, evidence);
    else if (state.votes[key]?.verdict === 'good' && rec.rows.length) poolMap.set(key, rec.rows);
  }
  const catalog = new Map();
  for (const [key, rows] of poolMap) {
    if (!endpoint(key) || cf(ipv4(key)) || state.votes[key]?.verdict === 'avoid') continue;
    const valid = rows.filter(r => r.expiry >= now || state.votes[key]?.verdict === 'good');
    if (valid.length) catalog.set(key, summarize(key, valid));
  }
  const choice = [], picked = new Set(), prefixes = new Set(), used = new Map(), usedGroup = new Map();
  function push(key) {
    const item = catalog.get(key);
    if (!item || picked.has(ipv4(key)) || prefixes.has(prefix(key)) ||
      choice.length >= P.probeCount) return;
    choice.push(key);
    picked.add(ipv4(key)); prefixes.add(prefix(key));
    used.set(item.sourceId, (used.get(item.sourceId) ?? 0) + 1);
    for (const g of item.groups) usedGroup.set(g, (usedGroup.get(g) ?? 0) + 1);
  }
  // Retest the incumbent leader, the sticky challenger and user-verified
  // good entries; everything else rotates through exploration.
  push(previous[0]);
  push(state.race?.key);
  for (const k of Object.keys(state.votes)) if (state.votes[k].verdict === 'good') push(k);
  const roundNo = Math.floor(now / (H / 2));
  const bin = [];
  for (const a of catalog.values()) {
    const last = state.history[a.key]?.at ?? 0;
    const runs = state.history[a.key]?.runs;
    const priority = (REGION_WEIGHT[a.region] ?? 0) + (a.unicom ? 4 : 0) +
      Math.min(3, a.groups.length - 1) * 3 +
      (typeof runs?.at(-1) === 'number' ? 3 : runs?.length ? -10 : 0) +
      (runs?.at(-2) === null ? -5 : 0) +
      Math.min(4, (now - last) / H) +
      parseInt(hash(roundNo + a.key).slice(0, 6), 16) / 0x1000000 * 1.5;
    bin.push({ ...a, priority });
  }
  bin.sort((a, b) => b.priority - a.priority);
  function take(relax = false) {
    let idx = -1, best = -Infinity;
    for (let i = 0; i < bin.length; i++) {
      const item = bin[i];
      if (picked.has(ipv4(item.key)) || prefixes.has(prefix(item.key))) continue;
      if (!relax && (used.get(item.sourceId) ?? 0) >= P.probeCap) continue;
      const value = item.priority - (used.get(item.sourceId) ?? 0) * 1.2 -
        Math.max(0, ...item.groups.map(g => usedGroup.get(g) ?? 0)) * 0.5;
      if (value > best) { idx = i; best = value; }
    }
    if (idx < 0) return false;
    push(bin.splice(idx, 1)[0].key);
    return true;
  }
  while (choice.length < P.probeCount && take()) {}
  while (choice.length < P.probeCount && take(true)) {}
  return { catalog, choice };
}
export function rank(qualified, previous, state, now) {
  const rankScore = x => x.score + (REGION_WEIGHT[x.region] ?? 0) * 0.6 + (x.unicom ? 2 : 0);
  qualified.sort((a, b) => b.vote - a.vote || rankScore(b) - rankScore(a) || a.key.localeCompare(b.key));
  const current = qualified.find(x => x.key === previous[0]);
  const leader = qualified[0];
  let top = leader;
  const last = state.race;
  delete state.race;
  if (current && leader.key !== current.key && leader.vote === current.vote) {
    top = current;
    const better = x => x.key !== current.key && x.vote === current.vote &&
      rankScore(x) >= rankScore(current) * P.margin;
    const contender = qualified.find(x => x.key === last?.key && better(x)) ?? qualified.find(better);
    if (contender) {
      const same = last?.key === contender.key && last.against === current.key && now - last.at <= 2 * H;
      const advance = !same || now - last.at >= P.trialInterval;
      const wins = same ? last.wins + Number(advance) : 1;
      if (wins >= P.wins) top = contender;
      else state.race = { key: contender.key, against: current.key, wins, at: advance ? now : last.at };
    }
  }
  if (!top) return [];
  const chosen = [top];
  const free = x => !chosen.some(y => ipv4(y.key) === ipv4(x.key) || prefix(y.key) === prefix(x.key));
  // User-verified good entries that pass validation are always retained.
  for (const x of qualified.filter(x => x.vote === 1)) {
    if (chosen.length >= P.limit) break;
    if (free(x)) chosen.push(x);
  }
  const value = x => rankScore(x) + 10 * x.vote + (previous.includes(x.key) ? 4 : 0) +
    Math.min(3, x.groups.length - 1) * 3;
  const byValue = (a, b) => value(b) - value(a) || a.key.localeCompare(b.key);
  const perSource = new Map();
  for (const x of chosen) perSource.set(x.sourceId, (perSource.get(x.sourceId) ?? 0) + 1);
  while (chosen.length < P.limit) {
    const groups = new Set(chosen.flatMap(x => x.groups));
    const next = qualified.filter(x => free(x) &&
      (perSource.get(x.sourceId) ?? 0) < P.publishCap)
      .sort((a, b) => value(b) + (b.groups.some(g => !groups.has(g)) ? 3 : 0) -
        (value(a) + (a.groups.some(g => !groups.has(g)) ? 3 : 0)))[0];
    if (!next) break;
    chosen.push(next);
    perSource.set(next.sourceId, (perSource.get(next.sourceId) ?? 0) + 1);
  }
  while (chosen.length < P.limit) {
    const next = qualified.filter(free).sort(byValue)[0];
    if (!next) break;
    chosen.push(next);
  }
  return chosen;
}
export function line(x) {
  const scope = CORE_ASIA.includes(x.region) ? '亚洲' : NEARBY.includes(x.region) ? '周边' : '远区';
  return x.key + '#反代-' + scope + '-' + x.region + '-' + x.source + '-' + ipv4(x.key);
}
function evaluate(c, test, state, now) {
  const h = state.history[c.key] ??= { runs: [] };
  h.at = now;
  h.runs = [...h.runs, test?.ok ? test.score : null].slice(-10);
  if (!test?.ok) return;
  const ok = h.runs.filter(x => x !== null);
  // Far-region entries must prove sustained bandwidth, not a cloud peak:
  // higher median/worst floors and at least two successful rounds. US
  // residential pools historically collapsed to ~1 Mbps on the user's line.
  const far = !CORE_ASIA.includes(c.region) && !NEARBY.includes(c.region);
  if (far && !(test.medianMbps >= 4 && test.worstMbps >= 3 && ok.length >= 2)) return;
  const stable = ok.reduce((a, b) => a + b, 0) / ok.length;
  const reliability = (ok.length + 2) / (h.runs.length + 2);
  const score = +((0.63 * test.score + 0.37 * stable) * reliability +
    Math.min(3, c.groups.length - 1) * 3 + (c.unicom ? 2 : 0) +
    Math.min(ok.length - 1, 5)).toFixed(2);
  const flag = state.votes[c.key]?.verdict;
  return { ...c, score, vote: flag === 'good' ? 1 : flag === 'slow' ? -1 : 0 };
}
export function validTest(t) {
  if (!t?.ok || !Array.isArray(t.samples) || t.samples.length !== P.perWave * P.waves) return false;
  if (!t.samples.every(s => Array.isArray(s) && s.length === 4 && s.every(Number.isSafeInteger) &&
    s[0] >= 0 && s[0] <= P.firstMs && s[1] >= 0 && s[1] <= P.gapMs &&
    s[2] >= Math.max(1, s[0], s[1]) && s[2] <= P.totalMs &&
    s[3] >= P.minBytes && s[3] <= P.maxBytes)) return false;
  try { return metrics(t.samples).score === t.score; } catch { return false; }
}
export async function round({ now, old = '', input = '', fileInput = '', state = {}, collect = sources, measure = probe }) {
  const previous = oldKeys(old);
  state.history ??= {};
  const applied = fileFeedback(fileInput, state, now);
  feedback(input, state, previous, now);
  for (const [key, h] of Object.entries(state.history)) if (now - h.at > 2 * DAY) delete state.history[key];
  const data = await collect(state, now);
  const { choice, catalog } = prepare(data, state, previous, now);
  const tests = await measure(choice);
  const qualified = [];
  const checked = Object.fromEntries(choice.map(key => [key, catalog.get(key)]));
  for (const key of choice) {
    if (!validTest(tests[key])) tests[key] = { ok: false, reason: tests[key]?.reason ?? 'invalid', completed: tests[key]?.completed };
    const item = evaluate(catalog.get(key), tests[key], state, now);
    if (item) qualified.push(item);
  }
  accountForFailures(state, data, tests, now);
  const chosen = rank(qualified, previous, state, now);
  const publish = chosen.length >= P.minPublish;
  const entries = publish ? chosen : [];
  const recent = {};
  if (!publish) delete state.race;
  const retain = publish ? entries.map(x => x.key) : previous;
  for (const key of [...retain, state.race?.key, ...Object.keys(state.votes)].filter(Boolean)) {
    if (data.candidates.has(key)) recent[key] = { seen: now, rows: data.candidates.get(key) };
    else if (state.recent?.[key] && now - state.recent[key].seen < P.recent) recent[key] = state.recent[key];
  }
  state.recent = recent;
  state.lastRun = now;
  state.lastMode = publish ? 'published' : 'held';
  if (publish) state.lastPublished = now;
  const audit = {
    at: now, mode: state.lastMode, lastPublished: state.lastPublished ?? null,
    discovery: data.discovery, sources: data.stats, pool: data.candidates.size,
    checked, tests, qualified, entries, race: state.race,
    previousCount: previous.length, feedbackApplied: applied
  };
  return { state, audit, body: publish ? entries.map(line).join('\n') + '\n' : null };
}
