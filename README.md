# BreachAlert - Personal Data Breach Monitoring Service

BreachAlert lets a person subscribe an email address to a watch list. The service
checks the address against a database of known data breaches, shows a timeline of
what was exposed, gives practical advice, and sends an alert email when a new
breach appears.

Built for the Persevex Cybersecurity internship (project: *BreachAlert*).

- **Live app:** https://breachalert-mlmh.onrender.com
- **Code:** this repository

> **Important note about the hosted demo.** The free breach data source
> (XposedOrNot) sometimes blocks requests that come from cloud servers such as
> Render. When that happens the hosted app shows
> "Breach data source blocked this server (status 403)". The same code works when
> it runs on a normal computer. See "Known limitations" and the demo video.

## What it does

| Requirement from the brief | Status |
|---|---|
| Breach data source (HIBP or similar) | XposedOrNot free API (no key needed), with the free LeakCheck public API as a backup. HIBP is used automatically if `HIBP_API_KEY` is set |
| Ad-hoc scan when an email is added | Runs right after the address is confirmed, and on demand with "Check breaches" |
| Nightly scheduled scan | APScheduler job at 02:00 re-checks every verified email |
| Caching to respect rate limits | 24-hour cache per email, plus a pause between lookups during scans |
| Verify ownership before monitoring | "Confirm your subscription" email with a one-time link |
| Breach timeline with data types | Name, year and the types of data leaked, with icons |
| Alerts when a new breach appears | Email through the Brevo API, listing only the new breaches |
| Actionable advice | Passwords -> password manager; cards/financial -> freeze credit; and more |
| Free and Family tiers | Free: 1 email, manual scans only. Family: 5 emails, automated nightly scans |
| Privacy and data retention | See "Privacy and data retention" below |
| Deployment | Render (free plan) |

## Differences from the brief (and why)

- **Redis -> SQLite cache.** The cache (key = email, expiry = 24 hours) is stored
  in the same SQLite database. The logic is the same as a Redis TTL cache, without
  running a separate server. Moving it to Redis is a small change.
- **Queue worker -> scheduled worker.** The nightly job processes emails one after
  another with a pause between lookups, which respects the API rate limit. There is
  no separate message queue.
- **SendGrid/Mailgun -> Brevo.** Brevo has a free tier and an HTTPS API. Render's
  free plan blocks SMTP ports, so an HTTPS email API is required.
- **Stripe and SMS alerts are not implemented.** The plan is chosen with the
  `PLAN` setting (`free` or `family`) instead of a payment. SMS would need a paid or
  trial provider.
- **No user accounts.** Emails are verified by link, and the plan applies to the
  whole deployment.

## How it works

1. A user adds an email on the page. The app stores it as *unverified* and sends a
   confirmation link.
2. The user opens the link. The email becomes *verified*, and an immediate scan runs.
3. "Check breaches" shows the timeline and advice (served from the 24-hour cache
   when possible).
4. Every night at 02:00 (Family plan) the scheduler re-checks all verified emails.
   Breaches not seen before trigger an alert email.

## Run it on your own computer

Requirements: Python 3.13 and a terminal.

```
python -m venv env313
.\env313\Scripts\python.exe -m pip install -r requirements.txt
.\env313\Scripts\python.exe -m uvicorn main:app --reload
```

Open http://127.0.0.1:8000. Without email settings, confirmation links and alerts
are printed in the terminal instead of being emailed.

### Settings (environment variables)

| Name | Purpose |
|---|---|
| `BREVO_API_KEY` | Brevo API key for sending email |
| `BREVO_SENDER` | Verified sender address in Brevo |
| `BASE_URL` | Public address used in confirmation links (default `http://127.0.0.1:8000`) |
| `PLAN` | `free` (default) or `family` |
| `ADMIN_KEY` | Password for the manual scan endpoint |
| `HIBP_API_KEY` | Optional. Uses Have I Been Pwned instead of XposedOrNot |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD` | Optional SMTP fallback |

Secrets are never stored in the code or in this repository. They are set as
environment variables (on Render: Environment settings).

## Endpoints

| Route | Purpose |
|---|---|
| `GET /` | Web page |
| `POST /emails` | Add an email and send the confirmation link (enforces the plan limit) |
| `GET /confirm/{token}` | Confirm ownership and run the first scan |
| `GET /check/{email}` | Breach timeline and advice for a verified email |
| `GET /plan` | Active plan and its limits |
| `POST /scan-now?key=...` | Runs the nightly scan on demand (admin key required) |
| `GET /docs` | Interactive API documentation |

## Privacy and data retention

- **What is stored:** the email address, its verification token and status, the
  names of breaches already reported (so an alert is only sent once), and a cached
  copy of the latest scan result.
- **Breach results are not kept permanently.** The cached result for an email is
  deleted after 24 hours (a cleanup job runs every hour and at startup).
- **Why emails are stored in readable form:** the service has to send mail to them.
  They are kept only for verified watch-list entries and pending confirmations.
- **Ownership check:** monitoring and lookups only work for addresses confirmed
  through the emailed link, which prevents stalking.
- **Secrets** (API keys, admin key) are only in environment variables.
- **Third parties:** the email address is sent to the breach data source (and to the
  backup source if the first one fails) to be checked, and to Brevo to send mail.

## Known limitations

- **Hosted breach lookup can be blocked.** The free data source may refuse requests
  from Render's servers (HTTP 403). The app then tries a backup source (LeakCheck).
  If both refuse, it reports this clearly. Running locally, or using a paid HIBP
  key, avoids it. The backup source lists the breach names and dates, but reports
  the leaked data types for the whole result, not for each breach.
- **Free-tier hosting.** The Render free plan sleeps when idle, so the 02:00 job may
  not run, and the SQLite file is reset when the app restarts. A persistent
  database and an always-on instance would fix both.
- **Rate limits.** The free breach source limits lookups per hour. If it is
  reached, a scan skips that email and retries on the next run.
- **Alerts on the first scan.** The first scan of an address reports all of its
  known breaches as new; later scans report only genuinely new ones.

## Project files

- `main.py` - API, scanner, cache, scheduler and alerting
- `index.html` - web page
- `requirements.txt` - Python packages
- `API_INTEGRATION.md` - how API authentication and rate limiting are handled
