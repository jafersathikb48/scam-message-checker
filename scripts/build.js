// Builds workflow/scam-message-checker.json from workflow/template.json, pasting src/core.js into both Code nodes.
// Run after any change to core.js: node scripts/build.js
const fs = require('node:fs');
const path = require('node:path');

const root = path.join(__dirname, '..');
const core = fs.readFileSync(path.join(root, 'src', 'core.js'), 'utf8')
  .replace(/\nif \(typeof module !== 'undefined'\) \{[\s\S]*?\n\}\n?$/, '\n');

const glue = `
// ---- n8n glue: everything above is src/core.js ----
const input = $input.first().json;
const text = String(input.body?.message ?? input.message ?? input.Message ?? '').slice(0, 5000);
// the feed (refreshed every 15 minutes) and IANA's RDAP list (daily) are kept in the
// workflow's static data, so a busy form does not download them for every message
const cache = $getWorkflowStaticData('global');
const now = Date.now();
if (!cache.feed || now - (cache.feedAt || 0) > 15 * 60 * 1000) {
  try { cache.feed = await this.helpers.httpRequest({ url: 'https://openphish.com/feed.txt', timeout: 10000 }); cache.feedAt = now; } catch (e) { /* feed down: keep the last copy */ }
}
const feed = parseFeed(cache.feed || '');

const found = extract(text);
const links = found.urls.slice(0, 10).map((u) => urlSignals(u, feed));
const linkInfo = {};
if (!cache.rdap || now - (cache.rdapAt || 0) > 24 * 3600 * 1000) {
  try { cache.rdap = await this.helpers.httpRequest({ url: 'https://data.iana.org/rdap/dns.json', json: true, timeout: 8000 }); cache.rdapAt = now; } catch (e) { /* no ages this time */ }
}
const servers = rdapServers(cache.rdap);
for (const d of [...new Set(links.map((l) => l.domain).filter((d) => d && !/^\\d/.test(d)))].slice(0, 5)) {
  const url = rdapUrl(servers, d);
  if (!url) continue;
  try {
    const r = await this.helpers.httpRequest({ url, json: true, timeout: 8000, headers: { accept: 'application/rdap+json' } });
    linkInfo[d] = { ageDays: domainAgeDays(r) };
  } catch (e) { /* registry did not answer: skip age */ }
}
const v = verdict(text, links, linkInfo);
return [{ json: { verdict: v.level, title: v.title, scam_type: v.scamType, reasons: v.reasons, links: v.links, found, advice: v.advice, html: renderHtml(v, found), feed_size: feed.size } }];
`;

const wf = JSON.parse(fs.readFileSync(path.join(root, 'workflow', 'template.json'), 'utf8'));
for (const node of wf.nodes.filter((n) => n.type === 'n8n-nodes-base.code')) node.parameters.jsCode = core.trimEnd() + '\n' + glue;
fs.writeFileSync(path.join(root, 'workflow', 'scam-message-checker.json'), JSON.stringify(wf, null, 2) + '\n');
console.log('wrote workflow/scam-message-checker.json');
