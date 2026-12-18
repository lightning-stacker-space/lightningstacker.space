#!/usr/bin/env python3
"""
Members-only funds dashboard for lightningstacker.space
Login by one-time email code for addresses on a members list, and/or
by Telegram for accounts that are in the community's Telegram group.
Reads config from environment variables — never hardcode secrets.

Required env vars:
  SESSION_SECRET  long random string; signs the session cookie
  MEMBERS_FILE    text file, one allowed email per line (# for comments)
  UPLOAD_TOKEN    long random string; the node pushes data.json with it
  SMTP_HOST, SMTP_USER, SMTP_PASS, MAIL_FROM   (not needed with DEV_MODE=1)

Optional env vars:
  PORT            default: 8383 (listens on 127.0.0.1; put nginx in front)
  DATA_FILE       default: /var/lib/lss-members/data.json
  SMTP_PORT       default: 465 (implicit TLS)
  SESSION_DAYS    default: 30
  TG_BOT_TOKEN, TG_BOT_NAME, PUBLIC_URL
                  set all three to offer "Log in with Telegram": the bot's
                  token, its username without @ (its login domain must be set
                  to this site with BotFather /setdomain), and this site's
                  address, e.g. https://lss.example.org. Who may log in comes
                  from one of:
  ROSTER_TOKEN    long random string; the community bot uploads the Telegram
                  ids of active members with it (PUT /roster). Once a roster
                  has arrived it alone decides.
  TG_CHAT_ID      id of a Telegram group whose members may log in (the login
                  bot must be in that group). Used only while no roster exists.
  ROSTER_FILE     default: roster.json next to DATA_FILE
  DEV_MODE        1 = print codes to the log instead of sending mail,
                  and do not mark the cookie Secure (local testing only)

Routes:
  GET  /           dashboard if logged in, else the login form
  POST /login      email -> sends a code if the email is a member
  POST /verify     email + code -> session cookie
  GET  /data.json  funds data (logged-in members only)
  PUT  /data       upload data.json (Authorization: Bearer UPLOAD_TOKEN)
  GET  /tg        Telegram login callback (signed by Telegram)
  PUT  /roster    upload {"telegram_ids": [...]} (Authorization: Bearer ROSTER_TOKEN)
  GET  /logout
"""
import hashlib
import hmac
import html
import json
import os
import secrets
import smtplib
import ssl
import time
import urllib.parse
import urllib.request
from email.message import EmailMessage
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

SECRET       = os.environ["SESSION_SECRET"].encode()
MEMBERS_FILE = Path(os.environ["MEMBERS_FILE"])
UPLOAD_TOKEN = os.environ["UPLOAD_TOKEN"]
PORT         = int(os.environ.get("PORT", 8383))
DATA_FILE    = Path(os.environ.get("DATA_FILE", "/var/lib/lss-members/data.json"))
SESSION_DAYS = int(os.environ.get("SESSION_DAYS", 30))
DEV_MODE     = os.environ.get("DEV_MODE") == "1"
HERE         = Path(__file__).resolve().parent
TG_TOKEN     = os.environ.get("TG_BOT_TOKEN", "")
TG_BOT_NAME  = os.environ.get("TG_BOT_NAME", "").lstrip("@")
TG_CHAT_ID   = os.environ.get("TG_CHAT_ID", "")
TG_API       = os.environ.get("TG_API", "https://api.telegram.org")   # override only in tests
PUBLIC_URL   = os.environ.get("PUBLIC_URL", "").rstrip("/")
ROSTER_TOKEN = os.environ.get("ROSTER_TOKEN", "")
ROSTER_FILE  = Path(os.environ.get("ROSTER_FILE", DATA_FILE.with_name("roster.json")))
TG_ENABLED   = bool(TG_TOKEN and TG_BOT_NAME and PUBLIC_URL and (TG_CHAT_ID or ROSTER_TOKEN))

TG_AUTH_MAX_AGE = 600     # accept a Telegram login signed in the last 10 minutes
TG_MEMBER_TTL   = 900     # re-ask Telegram about group membership every 15 minutes
CODE_TTL      = 600       # a code is valid for 10 minutes
CODE_TRIES    = 5         # wrong guesses before the code is dropped
SEND_INTERVAL = 60        # seconds between codes for one email
IP_LIMIT      = 20        # login/verify requests per IP per 10 minutes
MAX_UPLOAD    = 2_000_000

if len(SECRET) < 32 or len(UPLOAD_TOKEN) < 32 or (ROSTER_TOKEN and len(ROSTER_TOKEN) < 32):
    raise SystemExit("SESSION_SECRET, UPLOAD_TOKEN and ROSTER_TOKEN must be at least 32 characters")
if ROSTER_TOKEN and hmac.compare_digest(ROSTER_TOKEN, UPLOAD_TOKEN):
    raise SystemExit("ROSTER_TOKEN and UPLOAD_TOKEN must differ")

codes = {}     # email -> {"hash": bytes, "exp": float, "tries": int, "sent": float}
ip_hits = {}   # ip -> [timestamps]
tg_cache = {}  # telegram user id -> (is_member, checked_at)


def members():
    try:
        lines = MEMBERS_FILE.read_text().splitlines()
    except OSError:
        return set()
    return {l.strip().lower() for l in lines if l.strip() and not l.lstrip().startswith("#")}


def sign(msg):
    return hmac.new(SECRET, msg.encode(), hashlib.sha256).hexdigest()


def make_session(email):
    exp = int(time.time()) + SESSION_DAYS * 86400
    body = f"{email}|{exp}"
    return f"{body}|{sign(body)}"


def session_email(cookie_header):
    for part in (cookie_header or "").split(";"):
        name, _, value = part.strip().partition("=")
        if name != "lss_session":
            continue
        value = urllib.parse.unquote(value)
        body, _, mac = value.rpartition("|")
        email, _, exp = body.partition("|")
        if not hmac.compare_digest(mac, sign(body)):
            return None
        if not exp.isdigit() or int(exp) < time.time():
            return None
        # Removing someone from the members file, or their leaving the
        # Telegram group, ends their session.
        if email.startswith("tg:"):
            return email if TG_ENABLED and tg_is_member(email[3:]) else None
        return email if email in members() else None
    return None


def tg_verify(params):
    """Check Telegram's signature on login data. Returns the user id or None."""
    given = params.get("hash", "")
    fields = {k: v for k, v in params.items() if k != "hash"}
    user_id, auth_date = fields.get("id", ""), fields.get("auth_date", "")
    if not (user_id.isdigit() and auth_date.isdigit()):
        return None
    check = "\n".join(f"{k}={fields[k]}" for k in sorted(fields))
    key = hashlib.sha256(TG_TOKEN.encode()).digest()
    want = hmac.new(key, check.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(want, given):
        return None
    if abs(time.time() - int(auth_date)) > TG_AUTH_MAX_AGE:
        return None
    return user_id


def roster_ids():
    """Telegram ids from the uploaded roster, or None if none has arrived."""
    try:
        ids = json.loads(ROSTER_FILE.read_text())["telegram_ids"]
    except (OSError, ValueError, KeyError, TypeError):
        return None
    return {str(i) for i in ids} if isinstance(ids, list) else None


def tg_is_member(user_id):
    roster = roster_ids()
    if roster is not None:
        return user_id in roster
    if not TG_CHAT_ID:
        return False
    now = time.time()
    cached = tg_cache.get(user_id)
    if cached and now - cached[1] < TG_MEMBER_TTL:
        return cached[0]
    url = (f"{TG_API}/bot{TG_TOKEN}/getChatMember?"
           + urllib.parse.urlencode({"chat_id": TG_CHAT_ID, "user_id": user_id}))
    try:
        with urllib.request.urlopen(url, timeout=10) as r:
            m = json.load(r).get("result", {})
        ok = m.get("status") in ("creator", "administrator", "member") or (
            m.get("status") == "restricted" and m.get("is_member") is True)
    except Exception as e:
        # Telegram answers 400 for an account it has never seen in the group.
        # Never log the URL: it contains the bot token.
        print(f"telegram membership check for {user_id}: {type(e).__name__}", flush=True)
        if cached:            # Telegram unreachable: keep the last answer for now
            return cached[0]
        ok = False
    if len(tg_cache) > 10000:
        tg_cache.clear()
    tg_cache[user_id] = (ok, now)
    return ok


def code_hash(email, code):
    return hmac.new(SECRET, f"code|{email}|{code}".encode(), hashlib.sha256).digest()


def send_code(email):
    now = time.time()
    entry = codes.get(email)
    if entry and now - entry["sent"] < SEND_INTERVAL:
        return
    code = f"{secrets.randbelow(10**6):06d}"
    codes[email] = {"hash": code_hash(email, code), "exp": now + CODE_TTL, "tries": 0, "sent": now}
    if DEV_MODE:
        print(f"DEV_MODE code for {email}: {code}", flush=True)
        return
    msg = EmailMessage()
    msg["From"] = os.environ["MAIL_FROM"]
    msg["To"] = email
    msg["Subject"] = f"Tu código de acceso: {code}"
    msg.set_content(
        f"Tu código para ver los fondos de Lightning Stacker Space es {code}.\n"
        "Vence en 10 minutos. Si no lo pediste, ignora este correo.\n"
    )
    ctx = ssl.create_default_context()
    with smtplib.SMTP_SSL(os.environ["SMTP_HOST"], int(os.environ.get("SMTP_PORT", 465)),
                          context=ctx, timeout=20) as smtp:
        smtp.login(os.environ["SMTP_USER"], os.environ["SMTP_PASS"])
        smtp.send_message(msg)


def check_code(email, code):
    entry = codes.get(email)
    if not entry or entry["exp"] < time.time():
        codes.pop(email, None)
        return False
    entry["tries"] += 1
    ok = hmac.compare_digest(entry["hash"], code_hash(email, code))
    if ok or entry["tries"] >= CODE_TRIES:
        codes.pop(email, None)
    return ok


def ip_allowed(ip):
    now = time.time()
    hits = [t for t in ip_hits.get(ip, []) if now - t < 600]
    hits.append(now)
    ip_hits[ip] = hits
    if len(ip_hits) > 10000:
        ip_hits.clear()
    return len(hits) <= IP_LIMIT


PAGE = """<!doctype html>
<html lang="es"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Fondos · Lightning Stacker Space</title>
<style>
body{{margin:0;background:#0d0d0d;color:#e8e8e8;font:16px/1.5 'Courier New',monospace}}
main{{max-width:420px;margin:12vh auto;padding:0 16px}}
h1{{font-size:1.3rem;color:#f7931a}}
input,button{{font:inherit;width:100%;padding:10px;margin:6px 0;border-radius:6px;border:1px solid #444;background:#161616;color:#e8e8e8;box-sizing:border-box}}
button{{background:#f7931a;color:#111;border:0;font-weight:700;cursor:pointer}}
p.note{{color:#999;font-size:.9rem}}
</style></head><body><main>
<h1>Fondos de Lightning Stacker Space</h1>
{body}
</main></body></html>"""

LOGIN_FORM = """<p>Solo para miembros. Escribe tu correo y te enviamos un código.</p>
<form method="post" action="login"><input type="email" name="email" placeholder="correo" required autofocus>
<button>Enviar código</button></form>{note}{tg}"""

TG_BUTTON = """<p class="note">O entra con tu cuenta de Telegram, si estás en el grupo:</p>
<script async src="https://telegram.org/js/telegram-widget.js?22" data-telegram-login="{bot}"
 data-size="large" data-auth-url="{url}/tg" data-request-access="write"></script>"""

VERIFY_FORM = """<p>Si <b>{email}</b> está en la lista de miembros, le enviamos un código. Vence en 10 minutos.</p>
<form method="post" action="verify"><input type="hidden" name="email" value="{email}">
<input name="code" inputmode="numeric" pattern="[0-9]{{6}}" maxlength="6" placeholder="código de 6 dígitos" required autofocus autocomplete="one-time-code">
<button>Entrar</button></form>{note}<p class="note"><a href="./" style="color:#999">Usar otro correo</a></p>"""


class Handler(BaseHTTPRequestHandler):
    server_version = "lss-members"

    def log_message(self, fmt, *args):
        print(f"{self.client_ip()} {fmt % args}", flush=True)

    def client_ip(self):
        ip = self.client_address[0]
        if ip in ("127.0.0.1", "::1"):   # behind nginx on the same host
            ip = self.headers.get("X-Real-IP") or ip
        return ip

    def send(self, code, body, ctype="text/html; charset=utf-8", headers=()):
        data = body if isinstance(body, bytes) else body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def page(self, code, body, headers=()):
        self.send(code, PAGE.format(body=body), headers=headers)

    def form(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length > 4096:
            return {}
        raw = self.rfile.read(length).decode("utf-8", "replace")
        return {k: v[0].strip() for k, v in urllib.parse.parse_qs(raw).items()}

    def login_form(self, note=""):
        tg = TG_BUTTON.format(bot=html.escape(TG_BOT_NAME, quote=True), url=html.escape(PUBLIC_URL, quote=True)) if TG_ENABLED else ""
        return LOGIN_FORM.format(note=note, tg=tg)

    def set_session(self, who):
        secure = "" if DEV_MODE else " Secure;"
        cookie = (f"lss_session={urllib.parse.quote(make_session(who))}; Path=/; "
                  f"Max-Age={SESSION_DAYS * 86400}; HttpOnly;{secure} SameSite=Lax")
        self.send(303, "", headers=[("Location", "./"), ("Set-Cookie", cookie)])

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        user = session_email(self.headers.get("Cookie"))
        if path == "/logout":
            self.send(303, "", headers=[("Location", "./"),
                      ("Set-Cookie", "lss_session=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax")])
        elif path == "/data.json":
            if not user:
                return self.send(401, '{"error":"login required"}', "application/json")
            try:
                self.send(200, DATA_FILE.read_bytes(), "application/json")
            except OSError:
                self.send(503, '{"error":"no data yet"}', "application/json")
        elif path in ("/", "/index.html"):
            if user:
                self.send(200, (HERE / "members_dashboard.html").read_bytes())
            else:
                self.page(200, self.login_form())
        elif path == "/tg" and TG_ENABLED:
            if not ip_allowed(self.client_ip()):
                return self.page(429, '<p>Demasiados intentos. Espera unos minutos.</p>')
            params = {k: v[0] for k, v in urllib.parse.parse_qs(parsed.query).items()}
            user_id = tg_verify(params)
            if not user_id:
                return self.page(403, self.login_form('<p class="note">No se pudo verificar el inicio con Telegram.</p>'))
            tg_cache.pop(user_id, None)      # always ask Telegram afresh at login
            if not tg_is_member(user_id):
                return self.page(403, self.login_form('<p class="note">Esa cuenta de Telegram no está en el grupo.</p>'))
            self.set_session(f"tg:{user_id}")
        else:
            self.send(404, "not found", "text/plain")

    def do_POST(self):
        path = urllib.parse.urlparse(self.path).path
        if path not in ("/login", "/verify"):
            return self.send(404, "not found", "text/plain")
        if not ip_allowed(self.client_ip()):
            return self.page(429, '<p>Demasiados intentos. Espera unos minutos.</p>')
        f = self.form()
        email = f.get("email", "").lower()[:254]
        safe = html.escape(email, quote=True)
        if path == "/login":
            if "@" not in email or email.startswith("tg:"):
                return self.page(400, self.login_form('<p class="note">Correo no válido.</p>'))
            if email in members():
                try:
                    send_code(email)
                except Exception as e:  # do not reveal membership through an error page
                    print(f"mail error for {email}: {e!r}", flush=True)
            # Same answer whether or not the email is on the list.
            return self.page(200, VERIFY_FORM.format(email=safe, note=""))
        if not email.startswith("tg:") and email in members() and check_code(email, f.get("code", "")):
            return self.set_session(email)
        self.page(403, VERIFY_FORM.format(email=safe, note='<p class="note">Código incorrecto o vencido.</p>'))

    def do_PUT(self):
        path = urllib.parse.urlparse(self.path).path
        token = (self.headers.get("Authorization") or "").removeprefix("Bearer ").strip()
        if path == "/roster" and ROSTER_TOKEN:
            return self.put_roster(token)
        if path != "/data":
            return self.send(404, "not found", "text/plain")
        if not hmac.compare_digest(token.encode(), UPLOAD_TOKEN.encode()):
            return self.send(401, "unauthorized", "text/plain")
        length = int(self.headers.get("Content-Length") or 0)
        if not 0 < length <= MAX_UPLOAD:
            return self.send(413, "bad size", "text/plain")
        raw = self.rfile.read(length)
        try:
            data = json.loads(raw)
            assert isinstance(data.get("wallets"), list)
        except Exception:
            return self.send(400, "not valid data", "text/plain")
        DATA_FILE.parent.mkdir(parents=True, exist_ok=True)
        tmp = DATA_FILE.with_suffix(".tmp")
        tmp.write_bytes(raw)
        tmp.replace(DATA_FILE)
        self.send(200, "ok", "text/plain")


def _put_roster(self, token):
    if not hmac.compare_digest(token.encode(), ROSTER_TOKEN.encode()):
        return self.send(401, "unauthorized", "text/plain")
    length = int(self.headers.get("Content-Length") or 0)
    if not 0 < length <= 200_000:
        return self.send(413, "bad size", "text/plain")
    try:
        ids = json.loads(self.rfile.read(length))["telegram_ids"]
        assert isinstance(ids, list) and all(isinstance(i, int) and i > 0 for i in ids)
    except Exception:
        return self.send(400, "not a valid roster", "text/plain")
    ROSTER_FILE.parent.mkdir(parents=True, exist_ok=True)
    tmp = ROSTER_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps({"telegram_ids": sorted(set(ids)), "received": int(time.time())}))
    tmp.replace(ROSTER_FILE)
    self.send(200, "ok", "text/plain")


Handler.put_roster = _put_roster


if __name__ == "__main__":
    print(f"Members dashboard listening on 127.0.0.1:{PORT}" + (" (DEV_MODE)" if DEV_MODE else ""), flush=True)
    ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
