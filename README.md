# Scam Message Checker

[![CI](https://img.shields.io/github/actions/workflow/status/jafersathikb48/scam-message-checker/test.yml?branch=main&style=flat-square&label=CI)](https://github.com/jafersathikb48/scam-message-checker/actions/workflows/test.yml) [![License: MIT](https://img.shields.io/badge/License-MIT-yellow?style=flat-square)](LICENSE) ![n8n](https://img.shields.io/badge/n8n-2.x-EA4B71?style=flat-square&logo=n8n&logoColor=white) ![JavaScript](https://img.shields.io/badge/JavaScript-Node.js%2020%2B-F7DF1E?style=flat-square&logo=javascript&logoColor=black) ![No API keys](https://img.shields.io/badge/API%20keys-none-2ea44f?style=flat-square)

An n8n workflow that tells you whether an SMS, WhatsApp or email message is a scam. It is built around the scams that hit people in India.

Indians lost ₹22,845 crore to cyber fraud in 2024, three times the 2023 figure ([Home Ministry reply in Parliament, July 2025](https://scroll.in/latest/1084796/indians-lost-rs-22845-crore-to-cyber-fraud-in-2024-a-206-rise-from-previous-year-centre)). A lot of it starts with a single message, for example:

- a fake "digital arrest" call
- a KYC or PAN block threat
- an India Post redelivery fee
- an electricity disconnection notice
- a part-time "like and earn" job

I wanted something a parent or a friend could paste a message into and get a clear answer in a few seconds, without an account, an app or an API key.

You paste the message into an n8n form. The workflow does three checks:

- matches every link against a live phishing feed
- asks each domain's registry how old it is
- matches the text against the scam types that India's cybercrime advisories warn about

The answer comes back with the reasons and the right place to report it.

| Result | Form |
|---|---|
| <img src="docs/result.png" alt="Result page flagging a fake India Post message whose link is on the OpenPhish feed and was registered 19 days ago"> | <img src="docs/form.png" alt="The n8n form where a message is pasted"> |

## Data

Nothing here is labelled by me. Every check and every number below comes from public sources:

- **[OpenPhish](https://openphish.com) community feed.** Live phishing URLs, refreshed every few hours. The workflow downloads it on its own and caches it for 15 minutes.
- **RDAP.** The registries' own lookup service, which gives each domain's registration date. [IANA's bootstrap file](https://data.iana.org/rdap/dns.json) says which registry answers for each ending.
- **[UCI SMS Spam Collection](https://archive.ics.uci.edu/dataset/228/sms+spam+collection).** 5,574 real SMS, each labelled ham or spam (CC BY 4.0).
- **[Mishra & Soni SMS phishing dataset](https://doi.org/10.17632/f45bkkt8pr.1).** 5,971 messages labelled ham, spam or smishing, collected from screenshots posted online (CC BY 4.0).
- **[Tranco](https://tranco-list.eu) top 5,000 sites.** Popular, real domains that should never be flagged.

The scam types and the advice follow public advisories from I4C ([cybercrime.gov.in](https://cybercrime.gov.in)), RBI and the Department of Telecommunications ([Sanchar Saathi](https://sancharsaathi.gov.in)).

## What it does

The checker runs four steps on each message.

**1. Extract.** It pulls out:
- links, including bare domains like `sbi-kyc.in/login` and the `http:/` typo scammers use
- Indian mobile numbers
- UPI IDs
- email addresses

**2. Check the links.** Each link is looked up on the OpenPhish feed. It is also checked for:
- brand look-alikes, such as an "sbi", "hdfc", "indiapost" or "parivahan" site that isn't the real domain
- risky endings such as `.top` and `.xyz`
- bare IPs and punycode letters
- link shorteners and `@` tricks
- `.apk` downloads and login or "verify" paths
- free site builders such as Framer, Webflow and S3

**3. Check the domain's age.** RDAP returns the registration date of each domain. When the page sits on a free host, the host's own age is skipped, because blogspot.com being decades old says nothing about the page on it.

**4. Read the text.** It matches eleven scam types, in English and in common Hinglish phrasing:
- digital arrest
- KYC or account block
- parcel fee
- electricity disconnection
- task job
- stock or crypto tips
- prize
- fake refund or UPI collect request
- loan app
- sextortion
- screen-sharing apps

It also weighs pressure cues: urgency, OTP or PIN requests, "don't tell anyone", and premium-rate numbers. Digit-for-letter spellings like `FL1PKART` and `w0n` are read as letters first.

The verdict is **Likely a scam**, **Suspicious** or **No common scam signs found**, with the reasons. It also gives the three steps that matter in India:
- call 1930 if money is already gone
- report at cybercrime.gov.in
- report the number on Chakshu

Last comes one line on what the real organisation would actually do. For example, banks don't block accounts over SMS links, and you never need a UPI PIN to receive money.

There are three ways to use it:
- **Form:** `/form/check-message` in n8n, for people.
- **API:** `POST /webhook/check`, which returns JSON for a Telegram or WhatsApp bot.
- **Command line:** `npm run check -- "<message>"`, without n8n.

Stack: n8n 2.x (Form Trigger, Webhook, Code and Respond to Webhook nodes), JavaScript on Node.js 20+, OpenPhish, RDAP, `node:test` and GitHub Actions. There are no npm dependencies.

## Results

These numbers come from [`results/evaluation.json`](results/evaluation.json), measured with `npm run evaluate` on 24 Dec 2026.

**False alarms.** For a tool people are meant to trust, this matters most.

| Data | Size | Flagged |
|---|---|---|
| Normal SMS, UCI collection | 4,827 | **0** |
| Normal SMS, Mishra & Soni | 4,844 | **0** |
| Tranco top 5,000 websites | 5,000 | **0** |

**Scam texts caught from the wording alone, with no link lookups:**

| Data | Size | Flagged |
|---|---|---|
| Smishing, held-out half (never used for tuning) | 331 | 97 (29.3%) |
| Smishing, tuning half | 307 | 114 (37.1%) |
| Spam, UCI collection | 747 | 127 (17.0%) |

I tuned the rules only on the even rows of the smishing set, so the held-out figure isn't inflated. Most messages in both datasets are older UK and US texts, such as premium-rate quiz lines and "you have won £1,000". These rules target current Indian scams, so treat the catch rate as a floor. The 489 marketing messages in the Mishra & Soni set are meant to pass, and only 4 were flagged.

**Live phishing links (300 OpenPhish URLs):**

- Any message carrying a feed link is flagged, because the feed is checked on every run.
- Without the feed, 74.7% of the URLs still show at least one warning sign.
- 70% of the URLs sit on free hosts and site builders, such as S3, Framer, Webflow and Blogspot.
- Registration dates came back for 41 of the phishing domains that weren't on free hosts. **58.5% were under six months old** and 12 were under 30 days. On the 23 Dec feed it was 61%, with a median of 23 days.

Feeds lag behind brand-new domains, but most scam sites are young. That's why the age check is there.

## How it fits together

```mermaid
flowchart LR
  F[n8n form] --> C1
  W[Webhook API] --> C2
  subgraph core[Code node, src/core.js]
    direction TB
    X[Extract links, numbers, UPI IDs] --> L[Link signals + OpenPhish feed] --> A[RDAP domain age] --> T[Scam-type rules] --> V[Verdict and advice]
  end
  C1[Check message] -.-> core
  C2[Check message API] -.-> core
  C1 --> R[Result page]
  C2 --> J[JSON reply]
```

All the logic lives in `src/core.js` and is unit-tested. `scripts/build.js` pastes that file into both Code nodes of the workflow, so the workflow you import runs exactly the tested code. CI checks that the committed workflow matches the current core.

```text
src/core.js                          extraction, link and text signals, verdict, result page
workflow/template.json               n8n nodes and wiring (Code nodes left empty)
workflow/scam-message-checker.json   built workflow, ready to import
scripts/build.js                     fills the Code nodes from src/core.js
scripts/check.js                     command line checker
scripts/evaluate.js                  measures the checker on the public data
scripts/fetch-data.sh                downloads that data
results/evaluation.json              latest evaluation output
test/core.test.js                    node:test suite
.github/workflows/test.yml           tests on Node 20, 22 and 24
```

## Running it

**In n8n** (self-hosted 2.x or n8n Cloud):

1. Open **Workflows → Import from file** and choose [`workflow/scam-message-checker.json`](workflow/scam-message-checker.json).
2. Publish the workflow.
3. Open `https://<your-n8n>/form/check-message` and paste a message.

**Locally** (n8n needs Node 22 or 24):

```bash
git clone https://github.com/jafersathikb48/scam-message-checker.git
cd scam-message-checker
npx n8n import:workflow --input=workflow/scam-message-checker.json
npx n8n start
# open http://localhost:5678/form/check-message
```

**API:**

```bash
curl -X POST http://localhost:5678/webhook/check \
  -H "content-type: application/json" \
  -d '{"message":"Aapka SBI khata aaj band ho jayega. Turant KYC update karein"}'
```

```json
{ "verdict": "scam", "scam_type": "kyc_block",
  "reasons": ["reads like a known scam: Bank / KYC / PAN block threat", "creates urgency"], ... }
```

**Without n8n:**

```bash
npm run check -- "Your electricity connection will be disconnected tonight. Call officer 9876501234"
```

The exit code is 2 for a likely scam, 1 for suspicious and 0 for no red flags.

To make it a Telegram bot, put a Telegram Trigger with your own bot token in front of the API branch, and send `title` and `reasons` back with a Telegram node.

**Tests and evaluation:**

```bash
npm test           # 32 tests: extraction, link signals, every scam type, Hinglish, advice, escaping
npm run build      # rebuild the workflow after changing src/core.js
npm run data       # download the evaluation data into data/
npm run evaluate   # reproduce results/evaluation.json
```

## Limitations

- It is a rule-based first check, not a guarantee. "No common scam signs found" means none were found, and the page says so.
- Text rules cover English and common Hinglish. Messages written in Hindi, Tamil or other scripts are judged only on their links, numbers and UPI IDs.
- OpenPhish's free feed is a sample of what gets reported, so a brand-new domain may not be on it yet. The age check is there for that gap.
- Some registries, including .in, don't always return a registration date over RDAP. Those links are judged without an age.
- Numbers and UPI IDs are pulled out for reporting, but they aren't checked against a fraud list, because there is no open one. Chakshu is where to report them.
- Messages aren't stored by the workflow. n8n keeps its own execution log unless you turn that off in the workflow settings.

## Data licence

The UCI SMS Spam Collection and the Mishra & Soni dataset are CC BY 4.0. They are downloaded by `scripts/fetch-data.sh` and not redistributed here. OpenPhish's community feed is free for non-commercial use, and Tranco's list is free to use. `results/evaluation.json` contains only aggregate counts.

## License

[MIT](LICENSE). Made by [Jafer Sathik B](https://github.com/jafersathikb48).
