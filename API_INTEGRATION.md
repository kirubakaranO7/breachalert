# API Integration Guide

This document explains how BreachAlert talks to external APIs, how it authenticates,
and how it stays within rate limits.

## 1. Breach data source

### Default: XposedOrNot (no key needed)

- **Lookup:** `GET https://api.xposedornot.com/v1/check-email/{email}`
  - `200` returns the names of breaches that contain the address.
  - `404` means the address is not in any known breach (treated as "no breaches").
- **Details:** `GET https://api.xposedornot.com/v1/breach-analytics?email={email}`
  returns the year and the data types for each breach. If this second call fails,
  the app still shows the breach names.
- **Authentication:** none. Requests carry a browser-style `User-Agent`, `Accept`,
  `Referer` and `Origin` header.
- **Isolated logic:** `fetch_breaches_xon()` in `main.py` is the only code that
  talks to this API. It returns a list of `{Name, BreachDate, DataClasses}`.

### Backup: LeakCheck public API (no key needed)

If XposedOrNot refuses or fails (for example HTTP 403 from a cloud server address),
`fetch_breaches()` automatically tries
`GET https://leakcheck.io/api/public?check={email}`. It returns the breach sources
with dates and one combined list of leaked field types (email, password, and so on).
The app maps these to the same `{Name, BreachDate, DataClasses}` shape. Unlike the
main source, the data types apply to the whole result, not to each breach. If the
backup also fails, the original error is shown.

### Optional: Have I Been Pwned (key required)

If the environment variable `HIBP_API_KEY` is set, `fetch_breaches()` uses
`https://haveibeenpwned.com/api/v3/breachedaccount/{email}` with the header
`hibp-api-key`, and a `user-agent` header, as the HIBP documentation requires. The
rest of the app (cache, scan, alerts) is unchanged, because both sources return the
same data shape.

## 2. Rate limiting strategy

The free XposedOrNot API allows only a few requests per second and a limited number
per hour, and HIBP is limited too. BreachAlert protects itself in four ways:

1. **24-hour cache.** The result for an email is stored in the `scan_cache` table.
   A second request for the same address within 24 hours is answered from the cache
   and does not call the API (the page shows "cached").
2. **Throttled scanning.** The nightly scan checks emails one after another and
   pauses between them (1.2 s for XposedOrNot, 1.6 s for HIBP). The lookup itself
   also pauses between its two calls.
3. **Graceful failure.** On `429` (rate limited) or a blocked request, the lookup
   raises a clear error. In the nightly scan, that email is skipped and logged
   (`[SCAN] address: skipped (...)`), and the scan continues with the next one. The
   email is retried on the next scan.
4. **No scan on the Free plan.** Automated scans run only on the Family plan, so
   the Free plan uses the API only when a person asks.

Status codes handled: `200` (results), `404` (no breaches), `429` (rate limited),
`403` (blocked server address, reported with a clear message), other codes
(`502` with the status shown), and network errors (`503`).

## 3. Email sending

- **Provider:** Brevo transactional email API
  (`POST https://api.brevo.com/v3/smtp/email`).
- **Authentication:** the `api-key` header with `BREVO_API_KEY`. The sender is a
  verified address, `BREVO_SENDER`.
- **Why an HTTPS API:** Render's free plan blocks outbound SMTP ports, so classic
  SMTP cannot be used there. An SMTP fallback exists for local use
  (`SMTP_HOST`, `SMTP_USER`, `SMTP_PASSWORD`).
- **Without settings:** the email text (including the confirmation link) is printed
  in the terminal, so the app is testable without any account.

## 4. Secrets

No keys or passwords appear in the code. All of them (`BREVO_API_KEY`,
`BREVO_SENDER`, `ADMIN_KEY`, `HIBP_API_KEY`, `BASE_URL`, `PLAN`) are read from
environment variables. On Render they are set in the service's Environment page.
The manual scan endpoint (`POST /scan-now`) requires the `ADMIN_KEY` as a query
parameter and returns `403` otherwise.

## 5. Data retention policy

| Data | Kept for |
|---|---|
| Email address, token, verified flag | While the address is on the watch list |
| Names of breaches already reported | While the address is on the watch list (needed so alerts are sent only once) |
| Cached breach result (`scan_cache`) | At most 24 hours. Expired rows are deleted at startup and every hour |

Breach details are not stored permanently. They are fetched again when the cache
expires. Email addresses are stored in readable form because the service must send
mail to them.
