const test = require('node:test');
const assert = require('node:assert/strict');
const c = require('../src/core.js');

test('pulls links, phone numbers and UPI IDs out of a message', () => {
  const f = c.extract('Pay Rs 25 at https://indiapost-redeliver.top/track now or call +91 98765 43210. UPI: refund.desk@ybl, mail help@indiapost.gov.in');
  assert.deepEqual(f.urls, ['https://indiapost-redeliver.top/track']);
  assert.deepEqual(f.phones, ['9876543210']);
  assert.deepEqual(f.upi, ['refund.desk@ybl']);
  assert.deepEqual(f.emails, ['help@indiapost.gov.in']);
});

test('finds bare domains without http', () => {
  assert.deepEqual(c.extract('Update KYC at sbi-yono-kyc.in/login today').urls, ['sbi-yono-kyc.in/login']);
});

test('does not treat file names or amounts as links', () => {
  assert.deepEqual(c.extract('see photo.jpg and pay 1.50 lakh').urls, []);
});

test('reads the registrable domain for Indian suffixes', () => {
  assert.equal(c.baseDomain('www.onlinesbi.sbi.co.in'), 'sbi.co.in');
  assert.equal(c.baseDomain('a.b.example.com'), 'example.com');
});

test('flags a brand name on a domain the brand does not own', () => {
  const s = c.urlSignals('https://sbi-reward-points.xyz/claim');
  assert.ok(s.reasons.some((r) => r.includes('"sbi"')));
  assert.ok(s.score >= 7);
});

test('leaves the real brand site alone', () => {
  assert.equal(c.urlSignals('https://www.onlinesbi.sbi/').score, 0);
  assert.equal(c.urlSignals('https://www.amazon.in/gp/your-account').score, 0);
});

test('a link on the phishing feed is a hard hit', () => {
  const feed = c.parseFeed('https://bad.example.net/login\n');
  assert.ok(c.urlSignals('http://bad.example.net/login', feed).score >= 10);
  assert.ok(c.urlSignals('https://bad.example.net/other', feed).score >= 10);
});

test('works out domain age from RDAP', () => {
  const now = Date.parse('2026-12-24T00:00:00Z');
  assert.equal(c.domainAgeDays({ events: [{ eventAction: 'registration', eventDate: '2026-12-20T00:00:00Z' }] }, now), 4);
  assert.equal(c.domainAgeDays({ events: [] }, now), null);
});

test('"digital arrest" call script is called a scam', () => {
  const msg = 'This is CBI Mumbai. A drugs parcel in your name was seized and an FIR is registered. You are under digital arrest. Stay on the video call and do not tell family. Transfer your savings to the RBI verification account.';
  const v = c.verdict(msg, []);
  assert.equal(v.level, 'scam');
  assert.equal(v.scamType, 'digital_arrest');
});

test('task-job scam is called a scam', () => {
  const v = c.verdict('Part time job! Like YouTube videos and earn Rs 3000 daily. Join our Telegram group for prepaid task, no experience needed.', []);
  assert.equal(v.level, 'scam');
  assert.equal(v.scamType, 'task_job');
});

test('a fake parcel SMS with a new look-alike link is a scam', () => {
  const msg = 'India Post: your parcel is on hold because the address is incomplete. Update within 24 hours: https://indiapost.in-redelivery.top/u';
  const f = c.extract(msg);
  const links = f.urls.map((u) => c.urlSignals(u));
  const v = c.verdict(msg, links, { 'in-redelivery.top': { ageDays: 3 } });
  assert.equal(v.level, 'scam');
  assert.ok(v.links[0].reasons.some((r) => r.includes('3 days')));
});

test('an ordinary message raises no flags', () => {
  const v = c.verdict('Hi Amma, reached Coimbatore. Will call after class, the bus was late today.', []);
  assert.equal(v.level, 'no_red_flags');
});

test('a real bank OTP alert is not a scam', () => {
  const v = c.verdict('482913 is your OTP for txn of Rs 1,250.00 at AMAZON on HDFC Bank card ending 4421. Valid for 10 mins. Do not share with anyone.', []);
  assert.notEqual(v.level, 'scam');
});

test('the result page escapes message content', () => {
  const v = c.verdict('<script>alert(1)</script> won a lottery, claim your prize now', [c.urlSignals('http://x.top/<b>')]);
  const html = c.renderHtml(v, { phones: [], upi: [] });
  assert.ok(!html.includes('<script>'));
});

test('reads hosts the same way the browser does', () => {
  assert.equal(c.hostOf('https://WWW.Example.co.in:8443/a?b=1'), 'example.co.in');
  assert.equal(c.hostOf('http://user:pw@evil.top/x'), 'evil.top');
  assert.equal(c.hostOf('sbi-kyc.in/login'), 'sbi-kyc.in');
  assert.equal(c.hostOf('not a url'), '');
});

test('does not report the age of a free hosting platform as the page age', () => {
  const l = c.urlSignals('https://abc123.blogspot.com/x');
  const v = c.verdict('see this', [l], { 'blogspot.com': { ageDays: 9640 } });
  assert.equal(v.links[0].ageDays, undefined);
});

test('reads common Hinglish scam messages', () => {
  const cases = [
    ['Aapka SBI khata aaj band ho jayega. Turant KYC update karein: sbi-kyc-help.top', 'kyc_block'],
    ['Aapka bijli connection aaj raat 9:30 baje kat jayega. Turant bijli officer ko call karein 9123456780', 'bill_disconnect'],
    ['Ghar baithe roz Rs 3000 kamaye, bas YouTube videos like karo. Telegram group join karo', 'task_job'],
    ['Main CBI se bol raha hoon. Aapke naam par parcel mein drugs mile hain, aap digital arrest mein ho. Kisi ko mat batana', 'digital_arrest'],
  ];
  for (const [msg, type] of cases) {
    const f = c.extract(msg);
    const v = c.verdict(msg, f.urls.map((u) => c.urlSignals(u)));
    assert.notEqual(v.level, 'no_red_flags', msg);
    assert.equal(v.scamType, type, msg);
  }
});

test('ordinary Hinglish chat raises no flags', () => {
  const v = c.verdict('Bhai kal college jaldi aana, lab record submit karna hai. Ghar se nikalte waqt call karna', []);
  assert.equal(v.level, 'no_red_flags');
});
