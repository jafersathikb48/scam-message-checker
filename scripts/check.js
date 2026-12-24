// Checks one message from the command line, the same way the n8n workflow does.
//   node scripts/check.js "Your parcel is on hold, pay Rs 25 at http://..."
//   echo "message" | node scripts/check.js
const c = require('../src/core.js');

async function get(url, json) {
  const r = await fetch(url, { headers: json ? { accept: 'application/rdap+json' } : {}, signal: AbortSignal.timeout(10000) });
  if (!r.ok) throw new Error(`${url}: ${r.status}`);
  return json ? r.json() : r.text();
}

async function main() {
  let text = process.argv.slice(2).join(' ');
  if (!text && !process.stdin.isTTY) text = require('node:fs').readFileSync(0, 'utf8');
  if (!text.trim()) { console.error('usage: node scripts/check.js "<message>"'); process.exit(1); }

  let feed = new Set();
  try { feed = c.parseFeed(await get('https://openphish.com/feed.txt')); } catch (e) { console.error('phishing feed unavailable, continuing without it'); }
  const found = c.extract(text);
  const links = found.urls.slice(0, 10).map((u) => c.urlSignals(u, feed));

  const linkInfo = {};
  const domains = [...new Set(links.map((l) => l.domain).filter((d) => d && !/^\d/.test(d)))].slice(0, 5);
  if (domains.length) {
    try {
      const servers = c.rdapServers(await get('https://data.iana.org/rdap/dns.json', true));
      for (const d of domains) {
        const url = c.rdapUrl(servers, d);
        if (url) try { linkInfo[d] = { ageDays: c.domainAgeDays(await get(url, true)) }; } catch { /* registry did not answer */ }
      }
    } catch { /* no ages this time */ }
  }

  const v = c.verdict(text, links, linkInfo);
  console.log(`\n${v.title.toUpperCase()}${v.scamType ? `  (${v.scamType})` : ''}\n`);
  for (const r of v.reasons) console.log(`  - ${r}`);
  for (const l of v.links) console.log(`  link ${l.host}${l.ageDays != null ? `, ${l.ageDays} days old` : ''}${l.reasons.length ? `: ${l.reasons.join('; ')}` : ': no warning signs'}`);
  console.log('');
  for (const a of v.advice) console.log(`  * ${a}`);
  process.exitCode = v.level === 'scam' ? 2 : v.level === 'suspicious' ? 1 : 0;
}

main();
