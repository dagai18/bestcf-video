import { POLICY as P, BENCH_HOST, BENCH_PATH } from './config.mjs';
import { endpoint, check, request, cause, pool, sleep } from './net.mjs';

// One sustained-download sample through the candidate entry. The candidate
// must forward TLS for a Cloudflare-hosted public domain (valid cert for the
// SNI, cf-ray present) and deliver the whole bench file. This proves it
// forwards into Cloudflare; it cannot prove the user's Worker or his
// Guangdong Unicom route, which only his playback can judge.
export function segment(r) {
  check(r.headers['cf-ray'] && /javascript/i.test(r.headers['content-type'] ?? '') &&
    !r.headers['cf-mitigated'] && !/^\s*<(?:!doctype|html|script)/i.test(r.body.toString('ascii', 0, 80)), 'content');
  check(r.body.length >= P.minBytes && r.body.length <= P.maxBytes, 'length');
  check(r.first >= 0 && r.first <= P.firstMs, 'first');
  check(r.gap >= 0 && r.gap <= P.gapMs, 'gap');
  check(r.total > 0 && r.total >= r.first && r.total <= P.totalMs, 'duration');
  return [Math.ceil(r.first), Math.ceil(r.gap), Math.ceil(r.total), r.body.length];
}
const mbps = s => s[3] * 8 / (1000 * s[2]);
// Higher is better. Low-percentile (worst-sample) sustained rate dominates,
// then median rate, then stall gap and first byte. Latency alone never wins:
// the user's complaint was slow opening despite low measured delay.
export function metrics(samples) {
  check(samples.length === P.waves * P.perWave, 'incomplete');
  const rates = samples.map(mbps).sort((a, b) => a - b);
  const worstRate = rates[0], medianRate = (rates[2] + rates[3]) / 2;
  check(medianRate >= P.medianMbps, 'sustain');
  check(worstRate >= P.worstMbps, 'sustain-worst');
  const gap = Math.max(...samples.map(s => s[1]));
  const first = Math.max(...samples.map(s => s[0]));
  const cap = x => Math.min(1, x / 8); // above ~8 Mbps runner-side, no extra credit
  const score = +(100 * (0.45 * cap(worstRate) + 0.30 * cap(medianRate) +
    0.15 * (1 - gap / P.gapMs) + 0.10 * (1 - first / P.firstMs))).toFixed(2);
  return {
    ok: true, score,
    worstMbps: +worstRate.toFixed(2), medianMbps: +medianRate.toFixed(2),
    gapMs: gap, firstMs: first, samples
  };
}
export async function probe(keys, { send = request, wait = sleep } = {}) {
  const records = keys.map(key => ({ key, samples: [] }));
  for (let wave = 0; wave < P.waves; wave++) {
    const live = records.filter(x => !x.reason);
    if (!live.length) break;
    if (wave) await wait(P.separate);
    await pool(live, P.parallel, async rec => {
      try {
        const target = endpoint(rec.key);
        check(target, 'target');
        for (let i = 0; i < P.perWave; i++) {
          if (i) await wait(P.pause);
          rec.samples.push(segment(await send({
            ...target, host: BENCH_HOST, path: BENCH_PATH,
            limit: P.maxBytes, timeout: P.totalMs + 2000
          })));
        }
      } catch (e) { rec.reason = 'down-' + cause(e); }
    });
  }
  return Object.fromEntries(records.map(r => {
    if (r.reason) return [r.key, { ok: false, reason: r.reason, completed: r.samples.length }];
    try { return [r.key, metrics(r.samples)]; }
    catch (e) { return [r.key, { ok: false, reason: 'down-' + cause(e), completed: r.samples.length }]; }
  }));
}
