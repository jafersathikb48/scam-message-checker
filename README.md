# Scam Message Checker

[![test](https://github.com/jafersathikb48/scam-message-checker/actions/workflows/test.yml/badge.svg)](https://github.com/jafersathikb48/scam-message-checker/actions/workflows/test.yml) [![License: MIT](https://img.shields.io/badge/License-MIT-yellow?style=flat-square)](LICENSE) ![n8n](https://img.shields.io/badge/n8n-2.x-EA4B71?style=flat-square&logo=n8n&logoColor=white) ![Node.js](https://img.shields.io/badge/Node.js-20%2B-339933?style=flat-square&logo=node.js&logoColor=white) ![No API keys](https://img.shields.io/badge/API%20keys-none-2ea44f?style=flat-square)

An n8n workflow that tells you whether a message is a scam. Paste an SMS, WhatsApp or email message and it checks it in a few seconds:

- every link is checked against a live phishing feed
- each website's age is looked up with its registry
- the text is matched against the scam types India's cybercrime advisories warn about most

The reply says what it found, why, and where to report it.

Indians lost ₹22,845 crore to cyber fraud in 2024, three times the 2023 figure ([Home Ministry reply in Parliament, July 2025](https://scroll.in/latest/1084796/indians-lost-rs-22845-crore-to-cyber-fraud-in-2024-a-206-rise-from-previous-year-centre)). Most of them started with one message: a fake "digital arrest" call, a KYC or PAN block threat, an India Post parcel fee, an electricity disconnection notice or a part-time "like and earn" job. It is meant for the moment someone gets one of those and isn't sure. It needs no account, no API key and no paid service.

<img src="docs/result.png" alt="Scam Message Checker flagging a fake India Post message whose link is on the OpenPhish feed and was registered 2 days ago">

## How it works

The workflow has two ways in:

- a public n8n form, `/form/check-message`, for people
- a webhook API, `POST /webhook/check`, for a Telegram or WhatsApp bot

Both run the same checker:

1. **Extract.** It pulls out links (including bare domains like `sbi-kyc.in/login` and the `http:/` typo scammers use), Indian mobile numbers, UPI IDs and email addresses.
2. **Check links.** Each link is compared with the [OpenPhish](https://openphish.com) community feed, which is fetched fresh on every run. It also looks for these warning signs:
   - brand look-alikes (an "sbi", "hdfc", "indiapost" or "parivahan" site that isn't the real domain)
   - risky endings such as `.top` and `.xyz`
   - bare IPs and punycode letters
   - link shorteners
   - `@` tricks
   - `.apk` downloads
   - login or "verify" paths
3. **Check domain age.** It asks each domain's own registry over RDAP, using [IANA's bootstrap list](https://data.iana.org/rdap/dns.json) to find it. A site registered days ago is a strong signal. Ages of free hosting platforms are skipped, because blogspot.com being decades old says nothing about the page on it.
4. **Read the text.** It matches eleven scam types from I4C, RBI and DoT advisories:
   - digital arrest
   - KYC block
   - parcel fee
   - bill disconnection
   - task job
   - investment tips
   - prize
   - fake refund or UPI collect request
   - loan app
   - sextortion
   - screen-sharing apps

   It also weighs pressure cues: urgency, OTP or PIN requests, "don't tell anyone", and premium-rate numbers. Digit-for-letter spellings such as `FL1PKART` and `w0n` are read as letters first.
5. **Reply.** The verdict is "Likely a scam", "Suspicious" or "No common scam signs found", with the reasons. It also gives the steps that matter in India:
   - call 1930 if money is already gone
   - report at cybercrime.gov.in
   - report the number on Sanchar Saathi "Chakshu"

```mermaid
flowchart LR
  F[n8n form] --> C
  W[Webhook API] --> C2
  subgraph C[Code node: check message]
    direction TB
    X[Extract links, numbers, UPI IDs] --> L[Link signals + OpenPhish feed] --> A[RDAP domain age] --> T[Scam-type rules] --> V[Verdict]
  end
  C --> R[Form result page]
  C2[Same Code node] --> J[JSON reply]
```

All the logic lives in [`src/core.js`](src/core.js) and is unit-tested. `scripts/build.js` pastes that file into both Code nodes of `workflow/scam-message-checker.json`, so the workflow you import runs exactly the tested code. CI also checks that the committed workflow matches the current core.

```text
src/core.js                 extraction, link and text signals, verdict, result page
workflow/template.json      n8n nodes and wiring (Code nodes left empty)
workflow/scam-message-checker.json        built workflow, ready to import
scripts/build.js            fills the Code nodes from src/core.js
scripts/evaluate.js         measures the checker on public data
scripts/fetch-data.sh       downloads that data
results/evaluation.json     latest evaluation output
test/core.test.js           node:test suite
```

## Results

Everything below comes from public data, measured with `scripts/evaluate.js` on 24 Dec 2026. The full output is in [`results/evaluation.json`](results/evaluation.json). Nothing was labelled by me.

**False alarms (the number that matters most for a tool people trust):**

| Data | Size | Flagged | Rate |
|---|---|---|---|
| Normal SMS, [UCI SMS Spam Collection](https://archive.ics.uci.edu/dataset/228/sms+spam+collection) | 4,827 | 0 | 0% |
| Normal SMS, [Mishra & Soni smishing dataset](https://doi.org/10.17632/f45bkkt8pr.1) | 4,844 | 0 | 0% |
| Popular real websites, [Tranco](https://tranco-list.eu) top 5,000 | 5,000 | 0 | 0% |

**What the text rules catch on their own (no link lookups):**

| Data | Size | Flagged |
|---|---|---|
| Smishing messages, held-out half, never used for tuning | 331 | 97 (29.3%) |
| Smishing messages, tuning half | 307 | 114 (37.1%) |
| Spam in the UCI set | 747 | 127 (17.0%) |

Most of these datasets are older UK and US texts (premium-rate quiz lines, "you have won £1,000"). The rules are built for current Indian scams, so these catch rates are a floor rather than the real figure. I tuned the rules only on even-numbered rows and report the odd rows separately, so the held-out number isn't inflated. Marketing spam (2 of 489 flagged) is meant to pass, because it is annoying but not fraud.

**Live phishing links (OpenPhish, 300 URLs, 24 Dec 2026):**

- A message carrying any of these links is flagged, because the feed is checked on every run.
- Without the feed, 68.7% of the URLs still show at least one warning sign. 62% of them sit on free hosts such as S3, Blogspot and GoDaddy Sites.
- Domain age: 49 of the phishing domains not on free hosts returned a registration date. Their median age was **23 days**, 25 of them were under 30 days old, and 61% were under six months.

That age figure is why the RDAP step is there. Feeds lag behind new domains, but a scam site almost always looks brand new.

<img src="docs/form.png" alt="The Scam Message Checker n8n form" width="520">

## Running it

You need [n8n](https://docs.n8n.io/hosting/) 2.x, either self-hosted or n8n Cloud.

1. In n8n, open **Workflows → Import from file** and choose [`workflow/scam-message-checker.json`](workflow/scam-message-checker.json).
2. Publish the workflow.
3. Open `https://<your-n8n>/form/check-message` and paste a message.

To try it locally with Node 20 or newer (n8n itself needs Node 22 or 24):

```bash
npx n8n import:workflow --input=workflow/scam-message-checker.json
npx n8n start
# then open http://localhost:5678/form/check-message
```

The API takes JSON and returns the verdict:

```bash
curl -X POST http://localhost:5678/webhook/check \
  -H "content-type: application/json" \
  -d '{"message":"You are under digital arrest. Stay on the video call and do not tell your family."}'
```

```json
{ "verdict": "scam", "scam_type": "digital_arrest",
  "reasons": ["reads like a known scam: \"Digital arrest\" / fake police or CBI call", "tells you to keep it secret"], ... }
```

To make it a Telegram bot, add a Telegram Trigger in front of the API branch with your own bot token, and send `$json.title` and `$json.reasons` back with a Telegram node.

## Tests

```bash
npm test            # 16 unit tests on the core
npm run build       # rebuild workflow/scam-message-checker.json after changing src/core.js
npm run data        # download the evaluation data into data/
npm run evaluate    # reproduce results/evaluation.json
```

The tests cover:

- extraction, including bare domains, file names that look like links, and hosts with ports or user info
- Indian domain suffixes
- brand look-alikes against real brand sites
- feed hits and RDAP age parsing
- the free-host age rule
- verdicts on a digital-arrest script, a task-job message, a fake parcel SMS, a normal message and a real bank OTP alert
- HTML escaping on the result page

## Limitations

- It is a rule-based first check, not a guarantee. A clean result means none of the common signs were found, and the page says so.
- The text rules are English. Scams written fully in Hindi, Tamil or other Indian languages, or in Hinglish, are only caught through their links, numbers and UPI IDs.
- OpenPhish's free feed is a sample of what is being reported. A brand-new scam domain may not be on it yet, which is what the domain-age check is for.
- Some registries (.in among them) don't always return a registration date over RDAP. Those links are judged without an age.
- Numbers and UPI IDs are pulled out for reporting but not checked against a fraud list, because there is no open one. Chakshu is where to report them.
- Messages are processed in memory and not stored, but n8n keeps its own execution log unless you turn that off in the workflow settings.

## License

[MIT](LICENSE). Made by [Jafer Sathik B](https://github.com/jafersathikb48).
