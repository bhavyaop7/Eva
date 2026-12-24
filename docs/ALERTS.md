# Phone alerts for confirmed P1 and P2 findings

EVA can message your phone when its validator confirms a critical (P1) or high (P2) finding.
Nothing else is sent: no medium or low findings, nothing the validator could not confirm, and
each finding only once. You still read the draft and submit it yourself.

## What a message looks like

```
EVA confirmed a P1 (critical) on acme
IDOR in GET /api/invoices/{id}
Finding c-20261224-0007: draft in programs/acme/review/c-20261224-0007.md
Read and submit it yourself; EVA never submits.
```

The message holds the severity, the program, the finding's title (cut to 150 characters) and
where the draft is. It never holds a request, a response, evidence, a header or a token. The
title can name an endpoint, and the alert service you pick (ntfy, Discord or Telegram) can read
it, so pick one you trust with that.

## Set up one channel (or more)

Put the values in `.env` (never in a chat or in git), then check them:

```bash
.venv/bin/python -m eva alerts acme --test
```

**ntfy (simplest, no account).** Install the ntfy app on your phone, subscribe to a topic with a
long random name only you know (anyone who knows the name can read it), and set:

```
EVA_ALERT_NTFY_URL=https://ntfy.sh/eva-<long-random-text>
```

**Discord.** In a private server: channel settings > Integrations > Webhooks > New Webhook >
Copy Webhook URL.

```
EVA_ALERT_DISCORD_WEBHOOK=https://discord.com/api/webhooks/<id>/<token>
```

**Telegram.** Message @BotFather, send `/newbot`, copy the token. Send any message to your new
bot, then open `https://api.telegram.org/bot<token>/getUpdates` in your browser and copy
`"chat":{"id": ...}`.

```
EVA_ALERT_TELEGRAM_TOKEN=123456789:AA...
EVA_ALERT_TELEGRAM_CHAT=123456789
```

`EVA_ALERT_MAX_PER_DAY` (default 20) caps how many go out per UTC day.

## How it runs

- After every agent scan and every `eva import-findings`, and after a classic `eva hunt`, EVA
  sends alerts for confirmed P1/P2 findings that haven't gone out yet.
- In the VPS or WSL service, the scan container has no internet, so it asks the gateway, which
  holds the alert tokens like it holds your API keys. The gateway builds the message from the
  finding file itself; the scan can only say which finding.
- What was sent is recorded in `programs/<program>/.gateway/alerts.json`.
- `eva alerts <program>` lists the channels and what's waiting; `--send` sends it now.
- After changing `.env`, restart the gateway (`deploy/eva-vps.sh stop <program>` then `start`).
