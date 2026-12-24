// Scam Message Checker core: everything the n8n Code nodes run lives here, so the same code is unit-tested
// and shipped. scripts/build.js inlines this file into the workflow JSON.

const SHORTENERS = new Set([
  'bit.ly', 'tinyurl.com', 't.co', 'cutt.ly', 'is.gd', 'rb.gy', 'shorturl.at', 'tiny.cc',
  'ow.ly', 'rebrand.ly', 'shorte.st', 'goo.su', 'v.gd', 's.id', 'qr.ae', 'surl.li', 'bit.do',
]);

// TLDs that show up far more in phishing feeds than in normal Indian traffic
const RISKY_TLDS = new Set([
  'top', 'xyz', 'icu', 'cfd', 'sbs', 'click', 'buzz', 'rest', 'monster', 'cyou', 'shop',
  'live', 'online', 'site', 'store', 'vip', 'lol', 'mom', 'quest', 'bond', 'support', 'help',
]);

// brands scammers copy in India, with the domains they really use
const BRANDS = {
  sbi: ['sbi.co.in', 'onlinesbi.sbi', 'sbi.bank.in'],
  hdfc: ['hdfcbank.com', 'hdfc.bank.in'],
  icici: ['icicibank.com', 'icici.bank.in'],
  axis: ['axisbank.com', 'axis.bank.in'],
  kotak: ['kotak.com', 'kotak.bank.in'],
  paytm: ['paytm.com'],
  phonepe: ['phonepe.com'],
  gpay: ['pay.google.com', 'google.com'],
  indiapost: ['indiapost.gov.in'],
  incometax: ['incometax.gov.in'],
  epfo: ['epfindia.gov.in'],
  aadhaar: ['uidai.gov.in'],
  uidai: ['uidai.gov.in'],
  parivahan: ['parivahan.gov.in'],
  echallan: ['echallan.parivahan.gov.in', 'parivahan.gov.in'],
  fastag: ['ihmcl.co.in', 'npci.org.in'],
  amazon: ['amazon.in', 'amazon.com'],
  flipkart: ['flipkart.com'],
  bluedart: ['bluedart.com'],
  delhivery: ['delhivery.com'],
  tneb: ['tnebltd.gov.in', 'tangedco.gov.in', 'tnpdcl.gov.in'],
  bescom: ['bescom.co.in'],
  irctc: ['irctc.co.in'],
  whatsapp: ['whatsapp.com'],
  netflix: ['netflix.com'],
};

// free site builders and file hosts: anyone can publish on them in minutes, and their own
// domain age says nothing about the page
const FREE_HOSTS = /(^|\.)(blogspot\.com|weebly\.com|godaddysites\.com|wixsite\.com|wix\.com|web\.app|firebaseapp\.com|pages\.dev|workers\.dev|r2\.dev|vercel\.app|netlify\.app|github\.io|glitch\.me|ngrok(-free)?\.(app|io|dev)|trycloudflare\.com|amazonaws\.com|framer\.(app|website)|webflow\.io|wordpress\.com|sites\.google\.com|notion\.site|carrd\.co|mystrikingly\.com|square\.site|canva\.site|my\.canva\.site|replit\.app|repl\.co|onrender\.com|herokuapp\.com|jimdosite\.com|ipfs\.[a-z.]+|dweb\.link|000webhostapp\.com|yolasite\.com|site123\.me|webnode\.page|tilda\.ws|typedream\.app|translate\.goog|cpanel\.site|temp\.domains)$/;

// infrastructure domains the brands themselves run
const OWNED = new Set(['amazonaws', 'amazonvideo', 'amazontrust', 'media-amazon', 'amazon-adsystem', 'ssl-images-amazon', 'amazonpay', 'primevideo', 'amazonalexa', 'aboutamazon', 'amazonsilk',
  'whatsapp', 'netflix', 'nflxvideo', 'nflximg', 'flipkart', 'flixcart', 'paytm', 'paytmbank', 'phonepe', 'irctc', 'hdfcbank', 'icicibank', 'axisbank', 'onlinesbi', 'sbicard', 'kotak']);

// Scam types that India's cybercrime advisories (I4C, RBI, DoT) warn about most.
// Each signal is a regex over the lower-cased message; weight is how strongly it points to that scam.
const PATTERNS = [
  {
    id: 'digital_arrest', label: '"Digital arrest" / fake police or CBI call', signals: [
      [/digital (arrest|custody)/, 4], [/\b(cbi|ncb|ed|enforcement directorate|narcotics|customs|cyber cell|crime branch|mumbai police|trai)\b/, 2],
      [/(arrest|warrant|fir|case) (has been |is )?(registered|filed|issued)|money laundering|drug(s)? (parcel|package)/, 3],
      [/(video call|skype|stay on (the )?call|do not (tell|inform) (anyone|family))/, 3],
      [/(giraftar|giraftaar|arrest) (kar|ho) (liya|lenge|jaoge|sakte)|aapke naam (par|pe|se) (parcel|case|fir|warrant)/, 3], [/(verify|safe|rbi|secure) account.*(transfer|deposit)|transfer.*(verification|safe custody)/, 3],
    ],
  },
  {
    id: 'kyc_block', label: 'Bank / KYC / PAN block threat', signals: [
      [/\b(kyc|pan|aadhaar|aadhar)\b.*\b(update|expire|expired|pending|block|suspend|verify|link)/, 3],
      [/(account|card|yono|net ?banking|sim).{0,30}(will be |has been |is )?(blocked|suspended|deactivated|closed|frozen)/, 3],
      [/(reward points?|credit points?).{0,40}(expire|redeem|claim)/, 3],
      [/(khata|account|sim|card).{0,20}(band|block|bandh) (ho jayega|ho jaega|hoga|kar diya|kar denge)/, 3], [/(kyc|pan|aadhaar|aadhar).{0,20}(update|link|verify) (karein|karen|karo|kare|kijiye)/, 3], [/\b(today|within 24 ?h(ours|rs)?|immediately|tonight)\b/, 1],
      [/(unusual|suspicious|unauthori[sz]ed) (activity|transaction|log ?in|sign-?in|access)/, 3], [/(id|account|password|card).{0,30}(due to expire|will expire|expires? today|has expired|suspension)/, 3],
      [/(log ?in|sign ?in|confirm|verify|review|update).{0,40}(secure link|link below|this link|following link|via the link)/, 2],
    ],
  },
  {
    id: 'parcel', label: 'Fake parcel, courier or customs fee', signals: [
      [/(parcel|package|shipment|courier|consignment).{0,40}(held|on hold|pending|returned|undeliver|address (is )?(incomplete|incorrect|wrong))/, 4],
      [/(india ?post|bluedart|delhivery|fedex|dhl|dtdc|speed ?post|usps|royal mail|evri|hermes)/, 1], [/(customs|redelivery|re-delivery|address update) (fee|charge|duty)/, 3],
      [/(tried|unable|failed|could not|couldn't).{0,30}deliver/, 3], [/(re-?schedule|re-?deliver|redelivery)/, 2],
    ],
  },
  {
    id: 'bill_disconnect', label: 'Electricity / gas bill disconnection', signals: [
      [/(electricity|power|light|current|eb|gas) (connection|supply|bill).{0,40}(disconnect|cut|suspend)/, 4],
      [/(last|previous) month.{0,20}bill.{0,20}(not|was not) (updated|paid)/, 3],
      [/(bijli|light|current).{0,15}(connection|bill|supply).{0,25}(kat|kaat|band|bandh) (jayega|jaega|diya|denge)/, 4], [/(contact|call).{0,30}(electricity|eb) officer/, 3],
    ],
  },
  {
    id: 'task_job', label: 'Part-time job / task / "like and earn" scam', signals: [
      [/(part[ -]?time|work from home|wfh|home based) (job|work|income|opportunit)/, 3], [/(earn|salary|income|daily).{0,25}(₹|rs\.?|inr)\s?\d{3,}/, 2],
      [/(like|subscribe|rate|review).{0,30}(videos?|hotels?|products?|youtube|google maps).{0,40}(earn|pay|commission)/, 4],
      [/(prepaid|merchant) task|telegram (group|task)|recharge (task|to unlock)|vip (task|level)/, 4],
      [/ghar (baithe|se|par) .{0,25}(kamaye|kamayein|kamao|kamaiye|paise|earning|income)/, 3], [/no (experience|investment) (needed|required)/, 1],
    ],
  },
  {
    id: 'investment', label: 'Stock-tips / crypto / "guaranteed returns" scam', signals: [
      [/(guaranteed|assured|fixed|100%) (returns?|profit)/, 4], [/(\d{2,4}\s?%|double).{0,25}(return|profit).{0,25}(day|week|month)/, 3],
      [/(stock|share|ipo|trading|forex|crypto|bitcoin|usdt).{0,40}(tips?|group|vip|signals?|institutional account|allot)/, 3],
      [/(sebi registered|insider|block deal|otc).{0,40}(join|whatsapp|telegram)/, 2],
    ],
  },
  {
    id: 'prize', label: 'Lottery / prize / free gift', signals: [
      [/(\bwon\b|winner|selected|lucky draw|lottery|jackpot|kbc|kaun banega crorepati|awarded|bonus caller prize)/, 3], [/(claim|collect|receive).{0,40}(prize|reward|gift|cash|amount|award|bonus)/, 3],
      [/(guaranteed|free).{0,20}(prize|cash|award|gift card|holiday|voucher)/, 2],
      [/(aapne|aap ne|apne).{0,30}(jeeta|jeete|jita|jeet liya)|inaam|lottery (lagi|nikli)/, 3],
      [/(processing|registration|gst|tax|delivery) (fee|charge).{0,30}(pay|deposit|send)/, 2],
    ],
  },
  {
    id: 'refund_upi', label: 'Fake refund, UPI collect request or "sent by mistake"', signals: [
      [/(sent|transferred|paid) (to you )?by mistake|wrong(ly)? (sent|transfer)|galti se (bhej|transfer|aa gaye|aaya)/, 4], [/(enter|share|tell).{0,20}(upi )?pin.{0,30}(receive|get|refund|credit)/, 5],
      [/(refund|cashback).{0,40}(approve|accept|scan|qr|collect request)/, 3], [/scan (this |the )?qr.{0,30}(receive|get|refund)/, 4],
      [/(tax|emergency|government|income tax|it) refund|entitled to.{0,40}refund|refund.{0,30}(is ready|ready to be claimed|claim|pending)/, 4],
    ],
  },
  {
    id: 'loan', label: 'Instant loan app / pre-approved loan', signals: [
      [/(pre-?approved|instant|without (cibil|documents?)).{0,30}loan/, 3], [/loan.{0,80}(processing fee|insurance fee|file charge|gst charge)/, 3], [/without (cibil|credit score|documents?)/, 1],
      [/(download|install).{0,30}(apk|app).{0,40}loan/, 3], [/loans? for any purpose|even (if|with) (you have )?bad credit|loan.{0,25}(approved|sanctioned) (for you|instantly)/, 3],
    ],
  },
  {
    id: 'sextortion', label: 'Sextortion / leaked video threat', signals: [
      [/(your|nude|private|intimate|obscene) (video|photos?|pics?).{0,60}(viral|leak|upload|share|youtube)/, 5], [/(delete|remove) (it|the video).{0,30}(pay|money|₹|rs)/, 4],
    ],
  },
  {
    id: 'remote_access', label: 'Asks you to install a screen-sharing or unknown app', signals: [
      [/\b(anydesk|teamviewer|quick ?support|rustdesk|airdroid)\b/, 4], [/\.apk\b|install (this|the) (app|apk)|download (this|the) apk/, 4],
    ],
  },
];

// pressure and payment cues that add weight on top of a scam type
const CUES = [
  [/\b(urgent|urgently|immediately|final (notice|warning)|last (date|chance|warning)|within \d+ ?(min|minutes|hours?|hrs))\b/, 1, 'creates urgency'],
  [/\b(otp|one time password|cvv|upi pin|atm pin|mpin)\b/, 2, 'asks for an OTP, PIN or CVV'],
  [/\b(turant|jaldi se|abhi turant|aaj raat tak|24 ghante)\b/, 1, 'creates urgency'],
  [/(kisi ko|ghar par|family ko) (mat|na) (batana|batayein|bataye|bataen)/, 2, 'tells you to keep it secret'],
  [/(do not|don't) (share|tell|inform).{0,30}(anyone|family|bank|police)/, 2, 'tells you to keep it secret'],
  [/(pay|send|transfer|deposit).{0,30}(₹|rs\.?|inr)\s?\d/, 1, 'asks you to pay money'],
  [/(call|dial|ring).{0,25}\b(09\d{8,9}|087\d{7,8}|0870|0871|1900\d+|140\d{7})/, 2, 'asks you to call a premium-rate or promo number'],
  [/(send|share|reply with|text).{0,25}(your )?(name|address|age|bank details|account number|personal details)/, 2, 'asks for your personal details'],
];

const URL_RE = /\b((?:https?:\/{1,2}|www\.)[^\s<>"'()]+|(?:[a-z0-9-]+\.)+(?:[a-z]{2,24})(?:\/[^\s<>"'()]*)?)/gi;
const UPI_RE = /\b[a-z0-9._-]{2,256}@(?:ok)?(?:axl|ybl|ibl|paytm|upi|apl|sbi|hdfcbank|icici|axisbank|kotak|freecharge|yapl|ptyes|ptsbi|pthdfc|ptaxis|waicici|wahdfcbank|airtel|jio|fbl|idfcbank|rbl|indus|federal|barodampay|unionbank|kbl|pnb|cnrb|boi|dbs|abfspay|ikwik)\b/gi;
const PHONE_RE = /(?:\+?91[\s-]?)?(?<!\d)[6-9]\d{4}[\s-]?\d{5}(?!\d)/g;
const EMAIL_RE = /\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}\b/gi;

const FILE_EXT = /\.(?:jpg|jpeg|png|gif|pdf|doc|docx|xls|xlsx|txt|mp4|mp3|zip)$/i;

function uniq(list) { return [...new Set(list)]; }

function extract(text) {
  const t = String(text || '');
  const upi = uniq((t.match(UPI_RE) || []).map((s) => s.toLowerCase()));
  const emails = uniq((t.match(EMAIL_RE) || []).map((s) => s.toLowerCase())).filter((e) => !upi.includes(e));
  const withoutMail = t.replace(EMAIL_RE, ' ').replace(UPI_RE, ' ');
  const urls = uniq((withoutMail.match(URL_RE) || [])
    .map((u) => u.replace(/[.,;:!?)\]]+$/, ''))
    .filter((u) => /[a-z]/i.test(u.split('.').pop()) && !/^\d+(\.\d+)+$/.test(u) && !FILE_EXT.test(u.split('?')[0]) || /^https?:/i.test(u)));
  const phones = uniq((t.match(PHONE_RE) || []).map((p) => p.replace(/\D/g, '').slice(-10)));
  return { urls, phones, upi, emails };
}

function hostOf(url) {
  let u = String(url).trim();
  u = u.replace(/^(https?):\/(?!\/)/i, '$1://');
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(u)) u = 'http://' + u;
  // parsed by hand: n8n's Code sandbox has no URL class
  const m = /^[a-z][a-z0-9+.-]*:\/\/(?:[^@/?#]*@)?(\[[^\]]+\]|[^:/?#]+)/i.exec(u);
  if (!m) return '';
  const h = m[1].toLowerCase().replace(/\.$/, '').replace(/^www\./, '');
  return /^[a-z0-9.-]+$/.test(h) && h.includes('.') ? h : '';
}

// registrable domain, good enough for Indian and common suffixes
const TWO_PART = new Set(['co.in', 'gov.in', 'org.in', 'net.in', 'ac.in', 'edu.in', 'res.in', 'nic.in', 'bank.in', 'firm.in', 'gen.in', 'ind.in', 'co.uk', 'com.au', 'com.br', 'co.za']);
function baseDomain(host) {
  const p = host.split('.').filter(Boolean);
  if (p.length <= 2) return p.join('.');
  const last2 = p.slice(-2).join('.');
  // co.jp, com.mx, org.uk and similar: second level is generic and the ending is a country code
  const generic = /^(com|co|org|net|gov|ac|edu|ne|or|go)$/.test(p[p.length - 2]) && p[p.length - 1].length === 2;
  return TWO_PART.has(last2) || generic ? p.slice(-3).join('.') : last2;
}

function isOfficial(host, domains) {
  return domains.some((d) => host === d || host.endsWith('.' + d));
}

// one URL on its own: no network, so it can run on every link at once
function urlSignals(url, feed) {
  const host = hostOf(url);
  const out = { url, host, domain: host ? baseDomain(host) : '', score: 0, reasons: [] };
  if (!host) return out;
  const add = (w, r) => { out.score += w; out.reasons.push(r); };
  const norm = String(url).replace(/^https?:\/\//i, '').replace(/^www\./i, '').replace(/\/+$/, '').toLowerCase();
  if (feed && (feed.has(norm) || feed.has(host))) add(10, 'listed on a live phishing feed (OpenPhish)');
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) add(4, 'link points to a bare IP address');
  if (host.startsWith('xn--') || host.includes('.xn--')) add(3, 'uses look-alike (punycode) letters');
  if (SHORTENERS.has(host)) add(2, 'hides the real address behind a link shortener');
  const tld = host.split('.').pop();
  if (RISKY_TLDS.has(tld)) add(2, `uses the .${tld} ending, common in scam links`);
  if (/^(?:[^.]+\.){4,}/.test(host)) add(1, 'unusually many subdomains');
  if (/@/.test(String(url).split('?')[0].replace(/^https?:\/\//i, ''))) add(3, 'hides the real site after an @ sign');
  // brand names count only as a whole word or the start or end of one ("sbi-kyc", "onlinesbi"),
  // so "forbes" does not match "bescom"; a brand's own name on any country ending (amazon.de) is fine
  const label = out.domain.split('.')[0];
  const words = host.split(/[.-]/).filter(Boolean);
  for (const [brand, domains] of Object.entries(BRANDS)) {
    // short names like sbi must be a whole word or end one (onlinesbi), so sbis.ru is not a hit
    const named = words.some((w) => w === brand || w.endsWith(brand) || (brand.length > 3 && w.startsWith(brand)));
    const own = isOfficial(host, domains) || label === brand || OWNED.has(label) || host.split('.').pop() === brand;
    if (named && !own) { add(5, `uses the name "${brand}" but is not its official site`); break; }
  }
  if (/(kyc|verify|update|secure|login|reward|refund|claim|redeliver|challan|blocked)/.test(host)) add(2, 'site name itself says "verify", "kyc", "reward" or similar');
  if (/\.(apk)(\?|$)/i.test(url)) add(5, 'downloads an Android app (.apk) directly');
  const pathPart = String(url).replace(/^[a-z]+:\/\/[^/]+/i, '').toLowerCase();
  const brandSite = Object.values(BRANDS).some((d) => isOfficial(host, d));
  if (!brandSite && /(log-?in|sign-?in|verify|verification|account|update|secure|wallet|auth|kyc|otp|banking|password|unlock)/.test(pathPart)) add(2, 'the link asks you to log in, verify or update something');
  if (FREE_HOSTS.test(host)) add(1, 'hosted on a free site builder or file host');
  return out;
}

// RDAP servers per TLD, from IANA's bootstrap file (https://data.iana.org/rdap/dns.json)
function rdapServers(bootstrap) {
  const m = {};
  for (const [tlds, urls] of (bootstrap && bootstrap.services) || []) {
    const u = urls.find((x) => x.startsWith('https://')) || urls[0];
    for (const t of tlds) m[t.toLowerCase()] = u.endsWith('/') ? u : u + '/';
  }
  return m;
}
function rdapUrl(servers, domain) {
  const base = servers[domain.split('.').pop()];
  return base ? base + 'domain/' + domain : null;
}

// domain age from an RDAP reply (rdap.org); young domains are a strong scam signal
function domainAgeDays(rdap, now = Date.now()) {
  const ev = (rdap && rdap.events) || [];
  const reg = ev.find((e) => /registration/i.test(e.eventAction || ''));
  if (!reg || !reg.eventDate) return null;
  const d = Date.parse(reg.eventDate);
  return Number.isFinite(d) ? Math.floor((now - d) / 86400000) : null;
}

function ageSignal(days) {
  if (days == null) return null;
  if (days < 30) return [5, `domain registered only ${days} day${days === 1 ? '' : 's'} ago`];
  if (days < 180) return [3, `domain is new (about ${Math.round(days / 30)} months old)`];
  return null;
}

// scammers swap letters for digits to dodge filters ("w0n", "FL1PKART"); read those as letters
function unLeet(t) {
  return t.replace(/[a-z0-9]*[a-z][a-z0-9]*/g, (w) => (/[a-z]/.test(w) && /\d/.test(w) && !/^\d+[a-z]{1,3}$/.test(w)
    ? w.replace(/0/g, 'o').replace(/1/g, 'i').replace(/3/g, 'e').replace(/5/g, 's').replace(/7/g, 't').replace(/@/g, 'a') : w));
}

function textSignals(text) {
  const t = unLeet(String(text || '').toLowerCase().replace(/\s+/g, ' '));
  const types = [];
  for (const p of PATTERNS) {
    let s = 0;
    for (const [re, w] of p.signals) if (re.test(t)) s += w;
    if (s >= 3) types.push({ id: p.id, label: p.label, score: s });
  }
  types.sort((a, b) => b.score - a.score);
  const cues = CUES.filter(([re]) => re.test(t)).map(([, w, why]) => ({ w, why }));
  return { types, cues };
}

const REPORT = [
  'Do not click the link, call back, pay, or share any OTP, PIN or card details.',
  'Money already lost? Call 1930 (National Cyber Crime Helpline) right away, then file at cybercrime.gov.in.',
  'Report the SMS, call or WhatsApp number on Sanchar Saathi "Chakshu" (sancharsaathi.gov.in), or forward the SMS to 1909 to block it.',
];

// one line per scam type on what the real organisation would actually do
const TIPS = {
  digital_arrest: 'Real police, CBI or courts never "arrest" anyone on a video call or ask you to move money to "verify" it. Hang up.',
  kyc_block: 'Banks do not block accounts over SMS links. Update KYC only in your bank\'s own app or at a branch.',
  parcel: 'India Post and couriers do not collect redelivery fees through links. Check tracking on the courier\'s own website.',
  bill_disconnect: 'Electricity boards send notices through their own app or bill, not from personal numbers. Pay only on the board\'s official site.',
  task_job: 'Real jobs never ask you to pay or "recharge" to unlock tasks. Anything that pays you first and then asks for deposits is a scam.',
  investment: 'Check any adviser on SEBI\'s register (sebi.gov.in). Guaranteed returns are a warning sign on their own.',
  prize: 'You cannot win a lottery you never entered, and real prizes never ask for a fee first.',
  refund_upi: 'You never need a UPI PIN or a QR scan to receive money, only to send it.',
  loan: 'Use only lenders listed by RBI. Genuine loans never ask for a fee before the money is paid out.',
  sextortion: 'Do not pay; payment brings more demands. Report at cybercrime.gov.in and block the account.',
  remote_access: 'Never install AnyDesk, TeamViewer or an APK because a caller asks. Banks never need access to your phone.',
};

// combine text and link evidence into one verdict
function verdict(text, links, linkInfo = {}) {
  const { types, cues } = textSignals(text);
  const reasons = [];
  let score = 0;
  if (types[0]) { score += Math.min(types[0].score, 8); reasons.push(`reads like a known scam: ${types[0].label}`); }
  if (types[1]) { score += 2; reasons.push(`also matches: ${types[1].label}`); }
  for (const c of cues) { score += c.w; reasons.push(c.why); }
  let worstLink = 0;
  const linkReports = links.map((l) => {
    const r = { ...l, reasons: [...l.reasons] };
    // a free host's own age (blogspot.com is decades old) says nothing about the page on it
    const hosted = l.reasons.some((x) => x.includes('free site builder'));
    const info = hosted ? {} : linkInfo[l.domain] || {};
    const age = ageSignal(info.ageDays);
    if (age) { r.score += age[0]; r.reasons.push(age[1]); }
    if (info.ageDays != null) r.ageDays = info.ageDays;
    worstLink = Math.max(worstLink, r.score);
    return r;
  });
  if (worstLink) { score += Math.min(worstLink, 10); reasons.push('contains a risky link'); }
  const level = score >= 7 ? 'scam' : score >= 4 ? 'suspicious' : 'no_red_flags';
  const title = { scam: 'Likely a scam', suspicious: 'Suspicious, be careful', no_red_flags: 'No common scam signs found' }[level];
  return { level, title, score, scamType: types[0] ? types[0].id : null, reasons, links: linkReports, advice: level === 'no_red_flags' ? [REPORT[0].replace('Do not', 'Still, never')] : [...REPORT, ...(types[0] ? [TIPS[types[0].id]] : [])] };
}

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

function renderHtml(v, found) {
  // inline styles only: n8n's form page resets lists and drops <style> blocks
  const colour = { scam: '#b91c1c', suspicious: '#b45309', no_red_flags: '#15803d' }[v.level];
  const h3 = (t) => `<h3 style="font-size:15px;margin:18px 0 6px;color:#1f2937">${t}</h3>`;
  const ul = (items) => `<ul style="list-style:disc;padding-left:20px;margin:0">${items.map((x) => `<li style="margin:4px 0;line-height:1.45">${x}</li>`).join('')}</ul>`;
  const esc = (a) => a.map(escapeHtml);
  const links = v.links.length ? h3('Links checked') + ul(v.links.map((l) => `<code style="background:#f3f4f6;padding:1px 4px;border-radius:4px">${escapeHtml(l.host || l.url)}</code>`
    + (l.ageDays != null ? ` · ${l.ageDays} days old` : '') + (l.reasons.length ? `: ${escapeHtml(l.reasons.join('; '))}` : ': no warning signs'))) : '';
  const ids = [...found.phones.map((p) => `phone ${p}`), ...found.upi.map((u) => `UPI ${u}`)];
  return `<div style="font-family:Open Sans,system-ui,sans-serif;max-width:560px;margin:24px auto;padding:24px 28px;background:#fff;border:1px solid #dbdfe7;border-radius:8px;color:#374151;font-size:14px;text-align:left">`
    + `<h2 style="color:${colour};margin:0 0 4px;font-size:22px">${escapeHtml(v.title)}</h2>`
    + (v.reasons.length ? h3('Why') + ul(esc(v.reasons)) : '')
    + links
    + (ids.length ? h3('Numbers and UPI IDs in the message') + `<p style="margin:0">${escapeHtml(ids.join(', '))}. Report them on Chakshu if this is a scam.</p>` : '')
    + h3('What to do') + ul(esc(v.advice)) + '</div>';
}

function parseFeed(text) {
  const set = new Set();
  for (const line of String(text || '').split(/\r?\n/)) {
    const u = line.trim();
    if (!u || u.startsWith('#')) continue;
    const norm = u.replace(/^https?:\/\//i, '').replace(/^www\./i, '').replace(/\/+$/, '').toLowerCase();
    set.add(norm);
    const h = hostOf(u);
    if (h) set.add(h);
  }
  return set;
}

if (typeof module !== 'undefined') {
  module.exports = { TIPS, rdapServers, rdapUrl, unLeet, extract, hostOf, baseDomain, urlSignals, domainAgeDays, ageSignal, textSignals, verdict, renderHtml, parseFeed, PATTERNS, BRANDS };
}
