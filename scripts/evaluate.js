// Measures the checker on public data. Usage:
//   node scripts/evaluate.js <SMSSpamCollection> <tranco.csv> <openphish.txt> [--rdap N]
// Writes results/evaluation.json. Nothing here is hand-labelled by us.
const fs = require('node:fs');
const path = require('node:path');
const c = require('../src/core.js');

const [smsPath, trancoPath, feedPath, smishPath] = process.argv.filter((a) => !a.startsWith('--')).slice(2);
const rdapN = Number((process.argv.find((a) => a.startsWith('--rdap=')) || '--rdap=0').split('=')[1]);
if (!smsPath || !trancoPath || !feedPath) {
  console.error('usage: node scripts/evaluate.js <SMSSpamCollection> <tranco.csv> <openphish.txt> [--rdap=N]');
  process.exit(1);
}

const pct = (a, b) => (b ? Math.round((1000 * a) / b) / 10 : 0);

function smsEval() {
  // UCI SMS Spam Collection: 5,574 real SMS, each labelled ham or spam by its authors
  const rows = fs.readFileSync(smsPath, 'utf8').split(/\r?\n/).filter(Boolean).map((l) => {
    const i = l.indexOf('\t');
    return { label: l.slice(0, i), text: l.slice(i + 1) };
  });
  let tp = 0, fp = 0, fn = 0, tn = 0;
  for (const r of rows) {
    const f = c.extract(r.text);
    const v = c.verdict(r.text, f.urls.map((u) => c.urlSignals(u)));
    const flagged = v.level !== 'no_red_flags';
    if (r.label === 'spam') flagged ? tp++ : fn++; else flagged ? fp++ : tn++;
  }
  return { messages: rows.length, spam: tp + fn, ham: fp + tn, flagged_spam: tp, missed_spam: fn, false_alarms: fp,
    precision: pct(tp, tp + fp), recall: pct(tp, tp + fn), false_alarm_rate: pct(fp, fp + tn) };
}

function smishEval() {
  // Mishra & Soni (2022) SMS phishing dataset, Mendeley Data 10.17632/f45bkkt8pr.1: ham, spam and smishing
  if (!smishPath) return null;
  const rows = parseCsv(fs.readFileSync(smishPath, 'utf8'));
  const head = rows.shift().map((h) => h.trim().toUpperCase());
  const li = head.indexOf('LABEL'), ti = head.indexOf('TEXT');
  const by = {};
  // rules were tuned only on even rows; odd rows are held out and reported as "held_out"
  rows.forEach((r, i) => {
    if (r.length <= ti) return;
    const label = r[li].trim().toLowerCase() + (i % 2 ? '_held_out' : '_tuning');
    const f = c.extract(r[ti]);
    const v = c.verdict(r[ti], f.urls.map((u) => c.urlSignals(u)));
    by[label] = by[label] || { total: 0, flagged: 0, scam: 0 };
    by[label].total++;
    if (v.level !== 'no_red_flags') by[label].flagged++;
    if (v.level === 'scam') by[label].scam++;
    if (v.level !== 'no_red_flags' && v.scamType) {
      by[label].types = by[label].types || {};
      by[label].types[v.scamType] = (by[label].types[v.scamType] || 0) + 1;
    }
  });
  for (const k of Object.keys(by)) by[k].flagged_rate = pct(by[k].flagged, by[k].total);
  return by;
}

function parseCsv(text) {
  const out = []; let row = [], cell = '', q = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (q) { if (ch === '"') { if (text[i + 1] === '"') { cell += '"'; i++; } else q = false; } else cell += ch; }
    else if (ch === '"') q = true;
    else if (ch === ',') { row.push(cell); cell = ''; }
    else if (ch === '\n' || ch === '\r') { if (ch === '\r' && text[i + 1] === '\n') i++; row.push(cell); out.push(row); row = []; cell = ''; }
    else cell += ch;
  }
  if (cell || row.length) { row.push(cell); out.push(row); }
  return out;
}

function benignEval() {
  // Tranco top sites: popular, real domains that should never be flagged
  const hosts = fs.readFileSync(trancoPath, 'utf8').split(/\r?\n/).filter(Boolean).map((l) => l.split(',')[1]).filter(Boolean);
  const flagged = [];
  for (const h of hosts) {
    const s = c.urlSignals(`https://${h}/`);
    if (s.score >= 4) flagged.push({ host: h, score: s.score, reasons: s.reasons });
  }
  return { sites: hosts.length, flagged_risky: flagged.length, false_alarm_rate: pct(flagged.length, hosts.length), examples: flagged.slice(0, 15) };
}

function phishEval() {
  // live OpenPhish URLs, scored WITHOUT the feed: how many would we catch before any list knows them?
  const urls = fs.readFileSync(feedPath, 'utf8').split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
  let risky = 0, any = 0;
  const reasonCount = {};
  const scored = urls.map((u) => {
    const s = c.urlSignals(u);
    if (s.score >= 4) risky++;
    if (s.score > 0) any++;
    for (const r of s.reasons) { const k = r.replace(/"[^"]+"/, '"<brand>"').replace(/\.[a-z]+ ending/, '.<tld> ending'); reasonCount[k] = (reasonCount[k] || 0) + 1; }
    return s;
  });
  return { urls: urls.length, risky_without_feed: risky, risky_rate: pct(risky, urls.length), any_signal_rate: pct(any, urls.length),
    top_reasons: Object.entries(reasonCount).sort((a, b) => b[1] - a[1]).slice(0, 8), scored };
}

async function rdapEval(scored, n) {
  // registration age of the phishing domains, straight from each registry's RDAP server (free, no key)
  // skip free hosting platforms: their own domains are old, the scam lives on a subdomain
  const servers = c.rdapServers(await (await fetch('https://data.iana.org/rdap/dns.json')).json());
  const hosted = (s) => s.reasons.some((r) => r.includes('free site builder'));
  const domains = [...new Set(scored.filter((s) => !hosted(s)).map((s) => s.domain).filter((d) => d && !/^\d/.test(d)))].slice(0, n);
  const ages = [];
  for (const d of domains) {
    const url = c.rdapUrl(servers, d);
    if (!url) continue;
    try {
      const r = await fetch(url, { headers: { accept: 'application/rdap+json' } });
      if (r.ok) { const a = c.domainAgeDays(await r.json()); if (a != null) ages.push({ domain: d, days: a }); }
    } catch { /* unreachable registry: skip */ }
    await new Promise((res) => setTimeout(res, 1000));
  }
  ages.sort((a, b) => a.days - b.days);
  const under = (x) => ages.filter((a) => a.days < x).length;
  return { domains_tried: domains.length, with_age: ages.length, median_days: ages.length ? ages[Math.floor(ages.length / 2)].days : null,
    under_30_days: under(30), under_180_days: under(180), share_under_180: pct(under(180), ages.length) };
}

(async () => {
  const sms = smsEval();
  const smishing = smishEval();
  const benign = benignEval();
  const phish = phishEval();
  const rdap = rdapN ? await rdapEval(phish.scored, rdapN) : null;
  delete phish.scored;
  const out = { run_at: new Date().toISOString(), feed_file: path.basename(feedPath), sms, smishing, benign, phish, rdap };
  fs.mkdirSync(path.join(__dirname, '..', 'results'), { recursive: true });
  fs.writeFileSync(path.join(__dirname, '..', 'results', 'evaluation.json'), JSON.stringify(out, null, 2) + '\n');
  console.log(JSON.stringify({ sms, smishing, benign: { ...benign, examples: benign.examples.length }, phish, rdap }, null, 2));
})();
