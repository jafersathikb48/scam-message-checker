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

// one realistic message per scam type, worded like the examples in I4C, RBI and DoT advisories
const SAMPLES = {
  digital_arrest: 'Mumbai Police Cyber Cell: an FIR is registered against your Aadhaar for money laundering. You are under digital arrest. Join the Skype video call now and do not tell anyone.',
  kyc_block: 'Dear customer, your SBI YONO account will be blocked today as your PAN is not updated. Update KYC immediately.',
  parcel: 'India Post: your parcel is on hold due to an incomplete address. Pay the redelivery fee of Rs 25 within 24 hours.',
  bill_disconnect: 'Dear consumer, your electricity connection will be disconnected tonight at 9:30 pm because your previous month bill was not updated. Contact electricity officer 9876501234.',
  task_job: 'Part time job! Earn Rs 2000 daily by rating hotels on Google Maps. Join our Telegram group for the prepaid task. No experience needed.',
  investment: 'Join our VIP stock tips WhatsApp group. Guaranteed returns of 30% per month with institutional account IPO allotment.',
  prize: 'Congratulations! You have won Rs 25,00,000 in the KBC lucky draw. To claim your prize, pay the processing fee.',
  refund_upi: 'Sir I sent Rs 5000 to you by mistake. Please enter your UPI PIN to receive the refund request I sent.',
  loan: 'Pre-approved instant loan of Rs 5 lakh without CIBIL check. Pay the processing fee to release the amount.',
  sextortion: 'Your private video will go viral on YouTube and be shared with your contacts. Pay Rs 20000 to delete it.',
  remote_access: 'Your bank account has a problem. Install AnyDesk and share the code so our executive can fix it.',
};

for (const [type, msg] of Object.entries(SAMPLES)) {
  test(`spots the ${type} scam`, () => {
    const v = c.verdict(msg, []);
    assert.notEqual(v.level, 'no_red_flags');
    assert.ok(v.scamType === type || c.textSignals(msg).types.some((t) => t.id === type), `${type}: got ${v.scamType}`);
  });
}

test('every scam type has a sample message', () => {
  assert.deepEqual(Object.keys(SAMPLES).sort(), c.PATTERNS.map((p) => p.id).sort());
});

test('advice matches the scam type', () => {
  assert.deepEqual(Object.keys(c.TIPS).sort(), c.PATTERNS.map((p) => p.id).sort());
  const v = c.verdict(SAMPLES.refund_upi, []);
  assert.ok(v.advice.some((a) => a.includes('UPI PIN')));
  assert.ok(!v.advice.some((a) => a.includes('video call')));
});

test('knows the common free site builders', () => {
  for (const u of ['https://misty-tweak-646487.framer.app/', 'https://abc.webflow.io/', 'https://x.s3.us-east-2.amazonaws.com/a.html', 'https://kyc-help.notion.site/']) {
    assert.ok(c.urlSignals(u).reasons.some((r) => r.includes('free site builder')), u);
  }
  assert.ok(!c.urlSignals('https://www.framer.com/').reasons.some((r) => r.includes('free site builder')));
});
