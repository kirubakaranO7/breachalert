import os
import json
import time
import secrets
import sqlite3
import smtplib
from email.message import EmailMessage
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import quote

import httpx
from apscheduler.schedulers.background import BackgroundScheduler
from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel

app = FastAPI()

HIBP_API_KEY = os.getenv("HIBP_API_KEY")
BASE_URL = os.getenv("BASE_URL", "http://127.0.0.1:8000")
DB_FILE = "breachalert.db"
CACHE_HOURS = 24
SMTP_HOST = os.getenv("SMTP_HOST")
SMTP_PORT = int(os.getenv("SMTP_PORT", "465"))
SMTP_USER = os.getenv("SMTP_USER")
SMTP_PASSWORD = os.getenv("SMTP_PASSWORD")
MAIL_FROM = os.getenv("MAIL_FROM", SMTP_USER)
HIBP_DELAY_SECONDS = 1.6  # pause between real API calls (rate limit)
XON_DELAY_SECONDS = 1.2   # XposedOrNot free API allows about 1 request per second

# Subscription tiers (PLAN env var): "free" = 1 email, manual scans only;
# "family" = 5 emails, automated daily scans.
PLAN = os.getenv("PLAN", "free").strip().lower()
PLAN_LIMITS = {"free": 1, "family": 5}

SAMPLE_BREACHES = [
    {"Name": "ExampleSite", "BreachDate": "2019-05-01",
     "DataClasses": ["Email addresses", "Passwords"]},
    {"Name": "DemoShop", "BreachDate": "2021-08-12",
     "DataClasses": ["Email addresses", "Phone numbers", "Credit cards"]},
]


def get_db():
    conn = sqlite3.connect(DB_FILE)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with get_db() as conn:
        conn.execute("""CREATE TABLE IF NOT EXISTS monitored_emails (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT UNIQUE NOT NULL,
            token TEXT NOT NULL,
            verified INTEGER NOT NULL DEFAULT 0)""")
        conn.execute("""CREATE TABLE IF NOT EXISTS scan_cache (
            email TEXT PRIMARY KEY,
            result TEXT NOT NULL,
            scanned_at TEXT NOT NULL)""")
        conn.execute("""CREATE TABLE IF NOT EXISTS seen_breaches (
            email TEXT NOT NULL,
            breach_name TEXT NOT NULL,
            PRIMARY KEY (email, breach_name))""")


init_db()


def purge_old_cache():
    """Privacy: delete cached breach results older than the retention window."""
    cutoff = (datetime.now(timezone.utc) - timedelta(hours=CACHE_HOURS)).isoformat()
    with get_db() as conn:
        cur = conn.execute("DELETE FROM scan_cache WHERE scanned_at < ?", (cutoff,))
    if cur.rowcount:
        print(f"[PRIVACY] Purged {cur.rowcount} expired cached result(s)")


purge_old_cache()


class EmailIn(BaseModel):
    email: str


def send_email_brevo(to, subject, body):
    """Send through Brevo's HTTPS API (works on hosts that block SMTP ports)."""
    api_key = os.getenv("BREVO_API_KEY")
    sender = os.getenv("BREVO_SENDER")
    payload = {
        "sender": {"name": "BreachAlert", "email": sender},
        "to": [{"email": to}],
        "subject": subject,
        "textContent": body,
    }
    r = httpx.post("https://api.brevo.com/v3/smtp/email", json=payload, timeout=20,
                   headers={"api-key": api_key, "accept": "application/json",
                            "content-type": "application/json"})
    if r.status_code not in (200, 201):
        raise RuntimeError(f"Brevo error {r.status_code}: {r.text[:200]}")


def send_email(to, subject, body):
    """Send a real email: Brevo API first, then SMTP, otherwise print in the terminal."""
    if os.getenv("BREVO_API_KEY") and os.getenv("BREVO_SENDER"):
        send_email_brevo(to, subject, body)
        print(f"[EMAIL] sent to {to} via Brevo: {subject}")
        return True

    host = os.getenv("SMTP_HOST")
    user = os.getenv("SMTP_USER")
    password = os.getenv("SMTP_PASSWORD")
    port = int(os.getenv("SMTP_PORT", "465"))
    if not (host and user and password):
        print(f"\n[EMAIL to {to}] {subject}\n{body}\n")
        return False
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = os.getenv("MAIL_FROM") or user
    msg["To"] = to
    msg.set_content(body)
    if port == 465:
        with smtplib.SMTP_SSL(host, port, timeout=20) as server:
            server.login(user, password)
            server.send_message(msg)
    else:
        with smtplib.SMTP(host, port, timeout=20) as server:
            server.starttls()
            server.login(user, password)
            server.send_message(msg)
    print(f"[EMAIL] sent to {to}: {subject}")
    return True


def send_confirmation_email(email, token):
    link = f"{BASE_URL}/confirm/{token}"
    subject = "BreachAlert: please confirm your email"
    body = (f"Hello,\n\nSomeone (hopefully you) asked BreachAlert to monitor {email} "
            f"for data breaches.\nConfirm by opening this link:\n{link}\n\n"
            "If this was not you, ignore this email and nothing will happen.")
    try:
        send_email(email, subject, body)
    except Exception as e:
        # Do not break the page if email fails; show the link in the terminal instead.
        print(f"[EMAIL] could not send to {email}: {e}")
        print(f"[EMAIL to {email}] Confirm your subscription: {link}")


def send_alert_email(email, new_breaches):
    names = ", ".join(b["Name"] for b in new_breaches)
    subject = f"BreachAlert: {len(new_breaches)} new breach(es) found"
    body = f"Your email {email} appeared in: {names}.\nChange your password on those sites."
    send_email(email, subject, body)


def get_advice(breaches):
    leaked = set()
    for b in breaches:
        leaked.update(c.lower() for c in b["DataClasses"])

    def has(*words):
        return any(w in c for c in leaked for w in words)

    advice = []
    if has("password"):
        advice.append("Change the password on affected sites and use a password manager so every site has a unique password.")
    if has("credit card", "payment", "bank", "financial"):
        advice.append("Contact your bank, watch your statements, and consider freezing your credit.")
    if has("phone number"):
        advice.append("Be careful with unexpected calls and texts, as they may be scams.")
    if has("email address"):
        advice.append("Watch for phishing emails and turn on two-factor authentication.")
    if has("government", "passport", "social security"):
        advice.append("Watch for identity theft and consider placing a fraud alert on your records.")
    if breaches and not advice:
        advice.append("Change your password on the affected sites, use a unique password for each site, and turn on two-factor authentication.")
    return advice


def fetch_breaches_xon(email):
    """Free XposedOrNot API (no key needed). Returns real breach data."""
    headers = {
        "user-agent": ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                       "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"),
        "accept": "application/json, text/plain, */*",
        "accept-language": "en-US,en;q=0.9",
        "referer": "https://xposedornot.com/",
        "origin": "https://xposedornot.com",
    }
    safe_email = quote(email, safe="")
    try:
        r = httpx.get(f"https://api.xposedornot.com/v1/check-email/{safe_email}",
                      headers=headers, timeout=15)
    except httpx.HTTPError:
        raise HTTPException(status_code=503, detail="Breach service unreachable, try again later")

    if r.status_code == 404:
        return "xposedornot", []          # 404 = not found in any breach
    if r.status_code == 429:
        print(f"[XON] rate limited: {r.text[:300]}")
        raise HTTPException(status_code=429, detail="Rate limited, try again later")
    if r.status_code != 200:
        print(f"[XON] unexpected status {r.status_code}: {r.text[:300]}")
        if r.status_code == 403:
            raise HTTPException(status_code=502, detail=(
                "Breach data source blocked this server (status 403). "
                "It works when the app is run locally."))
        raise HTTPException(status_code=502,
                            detail=f"Breach service error (status {r.status_code})")

    names = []
    for item in r.json().get("breaches") or []:
        if isinstance(item, list):
            names.extend(item)
        else:
            names.append(item)

    # Second call: extra details (year, type of data). If it fails we still show the names.
    details = {}
    time.sleep(XON_DELAY_SECONDS)
    try:
        r2 = httpx.get(f"https://api.xposedornot.com/v1/breach-analytics?email={safe_email}",
                       headers=headers, timeout=15)
        if r2.status_code == 200:
            exposed = r2.json().get("ExposedBreaches") or {}
            for d in exposed.get("breaches_details") or []:
                details[str(d.get("breach", "")).lower()] = d
    except Exception:
        pass

    breaches = []
    for name in names:
        d = details.get(str(name).lower(), {})
        classes = [c.strip() for c in str(d.get("xposed_data") or "").split(";") if c.strip()]
        breaches.append({
            "Name": name,
            "BreachDate": str(d.get("xposed_date") or "Unknown"),
            "DataClasses": classes,
        })
    return "xposedornot", breaches


LEAKCHECK_FIELD_NAMES = {
    "email": "Email addresses", "password": "Passwords", "username": "Usernames",
    "phone": "Phone numbers", "ip": "IP addresses", "dob": "Dates of birth",
    "name": "Names", "first_name": "Names", "last_name": "Names",
    "address": "Physical addresses", "zip": "Physical addresses",
}


def fetch_breaches_leakcheck(email):
    """Backup source: LeakCheck public API (free, no key). Lists breach sources.
    It reports the data types for the whole result, not for each breach."""
    try:
        r = httpx.get("https://leakcheck.io/api/public", params={"check": email},
                      headers={"user-agent": "Mozilla/5.0 BreachAlert"}, timeout=15)
    except httpx.HTTPError:
        raise HTTPException(status_code=503, detail="Backup breach service unreachable")
    if r.status_code == 429:
        raise HTTPException(status_code=429, detail="Rate limited, try again later")
    if r.status_code != 200:
        print(f"[LEAKCHECK] unexpected status {r.status_code}: {r.text[:200]}")
        raise HTTPException(status_code=502,
                            detail=f"Backup breach service error (status {r.status_code})")
    try:
        data = r.json()
    except ValueError:
        raise HTTPException(status_code=502, detail="Backup breach service sent an invalid reply")

    if not data.get("success", True):
        if "not found" in str(data.get("error", "")).lower():
            return "leakcheck", []
        print(f"[LEAKCHECK] error reply: {str(data)[:200]}")
        raise HTTPException(status_code=502, detail="Backup breach service error")

    classes = []
    for f in data.get("fields") or []:
        label = LEAKCHECK_FIELD_NAMES.get(str(f).lower(), str(f).replace("_", " ").capitalize())
        if label not in classes:
            classes.append(label)
    breaches = [{"Name": str(src.get("name") or "Unknown"),
                 "BreachDate": str(src.get("date") or "Unknown"),
                 "DataClasses": classes}
                for src in (data.get("sources") or []) if isinstance(src, dict)]
    return "leakcheck", breaches


def fetch_breaches(email):
    """HIBP if a paid key is set; otherwise XposedOrNot, with LeakCheck as a backup."""
    if not HIBP_API_KEY:
        try:
            return fetch_breaches_xon(email)
        except HTTPException as primary:
            print(f"[SOURCE] XposedOrNot failed ({primary.detail}); trying LeakCheck")
            try:
                return fetch_breaches_leakcheck(email)
            except HTTPException:
                raise primary

    url = f"https://haveibeenpwned.com/api/v3/breachedaccount/{email}?truncateResponse=false"
    headers = {"hibp-api-key": HIBP_API_KEY, "user-agent": "BreachAlert"}
    response = httpx.get(url, headers=headers, timeout=10)

    if response.status_code == 404:
        return "hibp", []
    if response.status_code == 429:
        raise HTTPException(status_code=429, detail="Rate limited, try again later")
    if response.status_code != 200:
        raise HTTPException(status_code=response.status_code, detail="HIBP error")

    breaches = [
        {"Name": b["Name"], "BreachDate": b["BreachDate"], "DataClasses": b["DataClasses"]}
        for b in response.json()
    ]
    return "hibp", breaches


def lookup(email, force=False):
    """Return breach results, using the 24-hour cache unless force=True."""
    now = datetime.now(timezone.utc)
    if not force:
        with get_db() as conn:
            row = conn.execute(
                "SELECT result, scanned_at FROM scan_cache WHERE email = ?", (email,)
            ).fetchone()
        if row:
            age = now - datetime.fromisoformat(row["scanned_at"])
            if age < timedelta(hours=CACHE_HOURS):
                result = json.loads(row["result"])
                result["cached"] = True
                return result

    source, breaches = fetch_breaches(email)
    result = {"email": email, "source": source, "breaches": breaches,
              "advice": get_advice(breaches), "cached": False}
    with get_db() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO scan_cache (email, result, scanned_at) VALUES (?, ?, ?)",
            (email, json.dumps(result), now.isoformat()))
    return result


def scan_all():
    """Nightly job: rescan every verified email and report NEW breaches."""
    print("\n[SCAN] Starting scan of all verified emails")
    with get_db() as conn:
        emails = [r["email"] for r in conn.execute(
            "SELECT email FROM monitored_emails WHERE verified = 1")]

    for i, email in enumerate(emails):
        try:
            result = lookup(email, force=True)
        except HTTPException as e:
            print(f"[SCAN] {email}: skipped ({e.detail})")
            continue

        with get_db() as conn:
            seen = {r["breach_name"] for r in conn.execute(
                "SELECT breach_name FROM seen_breaches WHERE email = ?", (email,))}
            new = [b for b in result["breaches"] if b["Name"] not in seen]
            for b in new:
                conn.execute(
                    "INSERT OR IGNORE INTO seen_breaches (email, breach_name) VALUES (?, ?)",
                    (email, b["Name"]))

        if new:
            names = ", ".join(b["Name"] for b in new)
            print(f"[ALERT] {email}: {len(new)} new breach(es): {names}")
            try:
                send_alert_email(email, new)
            except Exception as e:
                print(f"[ALERT] could not send email to {email}: {e}")

        if i < len(emails) - 1:
            time.sleep(HIBP_DELAY_SECONDS if HIBP_API_KEY else XON_DELAY_SECONDS)

    print("[SCAN] Done\n")
    return len(emails)


def scheduled_scan():
    """Nightly job. Automated scans are a Family-plan feature."""
    if PLAN != "family":
        print("[SCAN] Skipped: the Free plan has manual scans only.")
        return
    scan_all()


scheduler = BackgroundScheduler()
scheduler.add_job(scheduled_scan, "cron", hour=2, minute=0)
scheduler.add_job(purge_old_cache, "interval", hours=1)
scheduler.start()


@app.get("/")
def home():
    return FileResponse(Path(__file__).parent / "index.html")


@app.post("/emails")
def add_email(data: EmailIn):
    email = data.email.strip().lower()
    if "@" not in email:
        raise HTTPException(status_code=400, detail="Invalid email")
    token = secrets.token_urlsafe(24)
    with get_db() as conn:
        row = conn.execute(
            "SELECT verified FROM monitored_emails WHERE email = ?", (email,)
        ).fetchone()
        if row and row["verified"]:
            return {"message": "Email already verified"}
        if not row:
            limit = PLAN_LIMITS.get(PLAN, 1)
            count = conn.execute("SELECT COUNT(*) FROM monitored_emails").fetchone()[0]
            if count >= limit:
                msg = f"The {PLAN.capitalize()} plan allows {limit} email(s)."
                if PLAN == "free":
                    msg += " Upgrade to the Family plan to monitor up to 5."
                raise HTTPException(status_code=403, detail=msg)
        if row:
            conn.execute("UPDATE monitored_emails SET token = ? WHERE email = ?",
                         (token, email))
        else:
            conn.execute("INSERT INTO monitored_emails (email, token) VALUES (?, ?)",
                         (email, token))
    send_confirmation_email(email, token)
    return {"message": "Confirmation email sent. Please check your inbox."}


@app.get("/confirm/{token}")
def confirm(token: str):
    with get_db() as conn:
        cur = conn.execute(
            "UPDATE monitored_emails SET verified = 1 WHERE token = ?", (token,))
        row = conn.execute(
            "SELECT email FROM monitored_emails WHERE token = ?", (token,)).fetchone()
    if cur.rowcount == 0 or not row:
        raise HTTPException(status_code=404, detail="Invalid or expired link")

    # Ad-hoc scan: check the address immediately after it is confirmed.
    message = "Email confirmed. Monitoring is now active."
    try:
        result = lookup(row["email"], force=True)
        message += f" First scan found {len(result['breaches'])} breach(es)."
    except Exception:
        message += " The first scan could not run right now; it will retry on the next scan."
    return {"message": message}


@app.get("/plan")
def plan_info():
    return {"plan": PLAN, "email_limit": PLAN_LIMITS.get(PLAN, 1),
            "automated_daily_scans": PLAN == "family"}


@app.get("/check/{email}")
def check_email(email: str):
    email = email.strip().lower()
    with get_db() as conn:
        row = conn.execute(
            "SELECT verified FROM monitored_emails WHERE email = ?", (email,)
        ).fetchone()
    if not row or not row["verified"]:
        raise HTTPException(status_code=403, detail="Email not verified")
    return lookup(email)


# TESTING ONLY: lets you run the nightly scan on demand.
# We will protect or remove this in Week 4 (security).
@app.post("/scan-now")
def scan_now(key: str = ""):
    if not key or key != os.getenv("ADMIN_KEY"): raise HTTPException(status_code=403, detail="Forbidden")
    count = scan_all()
    return {"message": f"Scanned {count} verified email(s). See the terminal."}