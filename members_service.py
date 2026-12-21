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
  TG_LOGIN        "app" (default): the member taps a link that opens the bot in
                  their Telegram app, presses Start and confirms; no phone
                  number is asked. This service then reads the bot's incoming
                  messages (getUpdates), so NO OTHER PROGRAM may poll the same
                  bot: use a bot that only sends, or a dedicated login bot.
                  "widget": Telegram's web login button (asks for the phone
                  number in a popup); reads no messages.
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
  POST /tg/start  begin an in-app Telegram login (shows the link and a code)
  GET  /tg/poll   the waiting page asks whether the member confirmed
  GET  /tg        Telegram web-widget login callback (signed by Telegram)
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
import threading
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

TG_LOGIN     = os.environ.get("TG_LOGIN", "app")
TG_PENDING_TTL  = 600     # an in-app login must be confirmed within 10 minutes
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
tg_pending = {}  # nonce -> {"browser": secret, "exp": float, "user": id or None, "state": str}
tg_lock = threading.Lock()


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


def tg_call(method, params):
    """Call the Bot API. Never log the URL: it contains the bot token."""
    req = urllib.request.Request(
        f"{TG_API}/bot{TG_TOKEN}/{method}", data=json.dumps(params).encode(),
        headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=params.get("timeout", 0) + 15) as r:
        return json.load(r).get("result")


def tg_say(chat_id, text, **extra):
    try:
        tg_call("sendMessage", {"chat_id": chat_id, "text": text, **extra})
    except Exception as e:
        print(f"telegram sendMessage: {type(e).__name__}", flush=True)


def login_code(nonce):
    """Short code shown both on the page and in Telegram, so the member can
    see that the confirmation belongs to the browser in front of them."""
    return f"{int(hashlib.sha256(nonce.encode()).hexdigest(), 16) % 10000:04d}"


def tg_begin(lang="es"):
    """Create a pending in-app login. Returns (nonce, browser_secret)."""
    now = time.time()
    with tg_lock:
        for k in [k for k, v in tg_pending.items() if v["exp"] < now]:
            del tg_pending[k]
        if len(tg_pending) > 5000:
            tg_pending.clear()
        nonce, browser = secrets.token_hex(16), secrets.token_hex(16)
        tg_pending[nonce] = {"browser": browser, "exp": now + TG_PENDING_TTL, "user": None, "state": "waiting", "lang": lang}
    return nonce, browser


def tg_handle_update(u):
    msg = u.get("message")
    if msg:
        chat, text = msg.get("chat", {}), msg.get("text") or ""
        # Only private chats, only our own login links; everything else
        # (including any group message) is dropped unread and unlogged.
        if chat.get("type") != "private" or not text.startswith("/start login_"):
            return
        nonce, user_id = text[len("/start login_"):].strip(), str(msg.get("from", {}).get("id", ""))
        with tg_lock:
            p = tg_pending.get(nonce)
            live = bool(p and p["exp"] > time.time() and p["state"] == "waiting")
        # The page's language if we know it, else the member's Telegram language.
        own = "en" if str(msg.get("from", {}).get("language_code", "")).startswith("en") else "es"
        t = T[p["lang"] if p else own]
        if not live:
            return tg_say(chat["id"], t["bot_expired"])
        tg_cache.pop(user_id, None)
        if not tg_is_member(user_id):
            with tg_lock:
                tg_pending.pop(nonce, None)
            return tg_say(chat["id"], t["bot_not_member"])
        with tg_lock:
            p["user"], p["state"] = user_id, "asked"
        return tg_say(
            chat["id"],
            t["bot_ask"].format(site=PUBLIC_URL.split("//")[-1], code=login_code(nonce)),
            reply_markup={"inline_keyboard": [[
                {"text": t["bot_yes"], "callback_data": f"ok:{nonce}"},
                {"text": t["bot_no"], "callback_data": f"no:{nonce}"}]]})
    cq = u.get("callback_query")
    if cq:
        verb, _, nonce = (cq.get("data") or "").partition(":")
        user_id = str(cq.get("from", {}).get("id", ""))
        with tg_lock:
            p = tg_pending.get(nonce)
            t = T[p["lang"] if p else
                  "en" if str(cq.get("from", {}).get("language_code", "")).startswith("en") else "es"]
            mine = bool(p and p["exp"] > time.time() and p["state"] == "asked" and p["user"] == user_id)
            if mine and verb == "ok":
                p["state"] = "confirmed"
            elif mine:
                tg_pending.pop(nonce, None)
        answer = (t["bot_done"] if mine and verb == "ok"
                  else t["bot_cancelled"] if mine else t["bot_expired_short"])
        try:
            tg_call("answerCallbackQuery", {"callback_query_id": cq.get("id")})
            m = cq.get("message") or {}
            if m.get("chat", {}).get("id"):
                tg_call("editMessageText", {"chat_id": m["chat"]["id"], "message_id": m["message_id"], "text": answer})
        except Exception as e:
            print(f"telegram callback reply: {type(e).__name__}", flush=True)


def tg_poll_forever():
    offset = 0
    while True:
        try:
            updates = tg_call("getUpdates", {"offset": offset, "timeout": 50,
                                             "allowed_updates": ["message", "callback_query"]}) or []
        except Exception as e:
            print(f"telegram getUpdates: {type(e).__name__}", flush=True)
            time.sleep(5)
            continue
        for u in updates:
            offset = max(offset, u.get("update_id", 0) + 1)
            try:
                tg_handle_update(u)
            except Exception as e:
                print(f"telegram update handling: {type(e).__name__}", flush=True)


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


def send_code(email, lang="es"):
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
    msg["Subject"] = T[lang]["mail_subject"].format(code=code)
    msg.set_content(T[lang]["mail_body"].format(code=code))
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


T = {
    "es": {
        "title": "Carteras · Lightning Stacker Space", "h1": "Carteras Lightning de la comunidad",
        "other_lang": "en", "other_name": "English",
        "intro": "Solo para miembros. Escribe tu correo y te enviamos un código.",
        "email_ph": "correo", "send_code": "Enviar código",
        "tg_intro": "O entra con tu cuenta de Telegram:", "tg_button": "Entrar con Telegram",
        "tg_step1": "1. Abre Telegram con este botón y presiona <b>Iniciar</b> (Start):",
        "tg_open": "Abrir Telegram", "tg_step2": "2. El bot te mostrará este código. Si coincide, acepta:",
        "tg_waiting": "Esperando tu confirmación en Telegram…", "cancel": "Cancelar",
        "tg_expired": "El enlace venció o fue rechazado. Vuelve a empezar.",
        "tg_widget_intro": "O entra con tu cuenta de Telegram, si estás en el grupo:",
        "code_sent": "Si <b>{email}</b> está en la lista de miembros, le enviamos un código. Vence en 10 minutos.",
        "code_ph": "código de 6 dígitos", "enter": "Entrar", "other_email": "Usar otro correo",
        "too_many": "Demasiados intentos. Espera unos minutos.",
        "tg_bad": "No se pudo verificar el inicio con Telegram.",
        "tg_not_member": "Esa cuenta de Telegram no está en el grupo.",
        "bad_email": "Correo no válido.", "bad_code": "Código incorrecto o vencido.",
        "mail_subject": "Tu código de acceso: {code}",
        "mail_body": "Tu código para ver los fondos de Lightning Stacker Space es {code}.\n"
                     "Vence en 10 minutos. Si no lo pediste, ignora este correo.\n",
        "bot_expired": "Este enlace ya venció. Vuelve a la página y pide uno nuevo.",
        "bot_not_member": "Tu cuenta no está en la lista de miembros, así que no puedo darte acceso.",
        "bot_ask": "¿Quieres entrar a {site}?\n\nCódigo: {code}\n\n"
                   "Acepta solo si tú abriste esa página y ves el mismo código en ella.",
        "bot_yes": "Sí, entrar", "bot_no": "No fui yo",
        "bot_done": "Listo. Vuelve al navegador.", "bot_cancelled": "Cancelado.",
        "bot_expired_short": "Este enlace ya venció.",
    },
    "en": {
        "title": "Wallets · Lightning Stacker Space", "h1": "Community Lightning wallets",
        "other_lang": "es", "other_name": "Español",
        "intro": "Members only. Enter your email and we will send you a code.",
        "email_ph": "email", "send_code": "Send code",
        "tg_intro": "Or log in with your Telegram account:", "tg_button": "Log in with Telegram",
        "tg_step1": "1. Open Telegram with this button and press <b>Start</b>:",
        "tg_open": "Open Telegram", "tg_step2": "2. The bot will show you this code. If it matches, accept:",
        "tg_waiting": "Waiting for your confirmation in Telegram…", "cancel": "Cancel",
        "tg_expired": "The link expired or was declined. Please start again.",
        "tg_widget_intro": "Or log in with your Telegram account, if you are in the group:",
        "code_sent": "If <b>{email}</b> is on the member list, we sent it a code. It expires in 10 minutes.",
        "code_ph": "6-digit code", "enter": "Log in", "other_email": "Use another email",
        "too_many": "Too many attempts. Wait a few minutes.",
        "tg_bad": "The Telegram login could not be verified.",
        "tg_not_member": "That Telegram account is not in the group.",
        "bad_email": "Not a valid email.", "bad_code": "Wrong or expired code.",
        "mail_subject": "Your access code: {code}",
        "mail_body": "Your code to view the Lightning Stacker Space funds is {code}.\n"
                     "It expires in 10 minutes. If you did not ask for it, ignore this email.\n",
        "bot_expired": "This link has expired. Go back to the page and ask for a new one.",
        "bot_not_member": "Your account is not on the member list, so I cannot give you access.",
        "bot_ask": "Do you want to log in to {site}?\n\nCode: {code}\n\n"
                   "Accept only if you opened that page yourself and it shows the same code.",
        "bot_yes": "Yes, log in", "bot_no": "It wasn't me",
        "bot_done": "Done. Go back to the browser.", "bot_cancelled": "Cancelled.",
        "bot_expired_short": "This link has expired.",
    },
}
assert T["es"].keys() == T["en"].keys()


def pick_lang(cookie_header, accept_language=""):
    """Language from the visitor's choice (cookie), else the browser, else Spanish."""
    for part in (cookie_header or "").split(";"):
        name, _, value = part.strip().partition("=")
        if name == "lss_lang" and value in T:
            return value
    return "en" if (accept_language or "").strip().lower().startswith("en") else "es"


PAGE = """<!doctype html>
<html lang="{lang}"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{t[title]}</title>
<style>
body{{margin:0;background:#0d0d0d;color:#e8e8e8;font:16px/1.5 'Courier New',monospace}}
main{{max-width:420px;margin:12vh auto;padding:0 16px}}
h1{{font-size:1.3rem;color:#f7931a}}
input,button{{font:inherit;width:100%;padding:10px;margin:6px 0;border-radius:6px;border:1px solid #444;background:#161616;color:#e8e8e8;box-sizing:border-box}}
button{{background:#f7931a;color:#111;border:0;font-weight:700;cursor:pointer}}
p.note{{color:#999;font-size:.9rem}}
p.lang{{text-align:right;font-size:.85rem;margin:0}}p.lang a{{color:#999}}
</style></head><body><main>
{toggle}<h1>{t[h1]}</h1>
{body}
</main></body></html>"""

TOGGLE = '<p class="lang"><a href="./?lang={t[other_lang]}" lang="{t[other_lang]}">{t[other_name]}</a></p>\n'

LOGIN_FORM = """<p>{t[intro]}</p>
<form method="post" action="login"><input type="email" name="email" placeholder="{t[email_ph]}" required autofocus>
<button>{t[send_code]}</button></form>{note}{tg}"""

TG_APP_BUTTON = """<p class="note">{t[tg_intro]}</p>
<form method="post" action="tg/start"><button style="background:#2aabee;color:#fff">{t[tg_button]}</button></form>"""

TG_WAIT = """<p>{t[tg_step1]}</p>
<p><a href="https://t.me/{bot}?start=login_{nonce}" target="_blank" rel="noopener"
 style="display:block;text-align:center;padding:10px;border-radius:6px;background:#2aabee;color:#fff;font-weight:700;text-decoration:none">{t[tg_open]}</a></p>
<p>{t[tg_step2]}</p>
<p style="font-size:2rem;letter-spacing:.3em;text-align:center;color:#f7931a">{code}</p>
<p class="note" id="st">{t[tg_waiting]}</p>
<p class="note"><a href="../" style="color:#999">{t[cancel]}</a></p>
<script>
var GONE = {gone_js};
(function poll(n) {{
  if (n > 300) {{ document.getElementById("st").textContent = GONE; return; }}
  fetch("poll", {{cache: "no-store", credentials: "same-origin"}}).then(r => r.json()).then(d => {{
    if (d.state === "confirmed") location.href = "../";
    else if (d.state === "gone") document.getElementById("st").textContent = GONE;
    else setTimeout(() => poll(n + 1), 2000);
  }}).catch(() => setTimeout(() => poll(n + 1), 4000));
}})(0);
</script>"""

TG_BUTTON = """<p class="note">{t[tg_widget_intro]}</p>
<script async src="https://telegram.org/js/telegram-widget.js?22" data-telegram-login="{bot}"
 data-size="large" data-auth-url="{url}/tg" data-request-access="write"></script>"""

VERIFY_FORM = """<p>{sent}</p>
<form method="post" action="verify"><input type="hidden" name="email" value="{email}">
<input name="code" inputmode="numeric" pattern="[0-9]{{6}}" maxlength="6" placeholder="{t[code_ph]}" required autofocus autocomplete="one-time-code">
<button>{t[enter]}</button></form>{note}<p class="note"><a href="./" style="color:#999">{t[other_email]}</a></p>"""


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

    def lang(self):
        return pick_lang(self.headers.get("Cookie"), self.headers.get("Accept-Language"))

    def t(self):
        return T[self.lang()]

    def page(self, code, body, headers=(), toggle=False):
        t = self.t()
        self.send(code, PAGE.format(body=body, t=t, lang=self.lang(),
                                    toggle=TOGGLE.format(t=t) if toggle else ""), headers=headers)

    def note(self, key):
        return f'<p class="note">{self.t()[key]}</p>'

    def verify_form(self, safe_email, note=""):
        t = self.t()
        return VERIFY_FORM.format(email=safe_email, note=note, t=t, sent=t["code_sent"].format(email=safe_email))

    def form(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length > 4096:
            return {}
        raw = self.rfile.read(length).decode("utf-8", "replace")
        return {k: v[0].strip() for k, v in urllib.parse.parse_qs(raw).items()}

    def login_form(self, note=""):
        if not TG_ENABLED:
            tg = ""
        elif TG_LOGIN == "widget":
            tg = TG_BUTTON.format(bot=html.escape(TG_BOT_NAME, quote=True),
                                  url=html.escape(PUBLIC_URL, quote=True), t=self.t())
        else:
            tg = TG_APP_BUTTON.format(t=self.t())
        return LOGIN_FORM.format(note=note, tg=tg, t=self.t())

    def session_cookie(self, who):
        secure = "" if DEV_MODE else " Secure;"
        return (f"lss_session={urllib.parse.quote(make_session(who))}; Path=/; "
                f"Max-Age={SESSION_DAYS * 86400}; HttpOnly;{secure} SameSite=Lax")

    def set_session(self, who):
        self.send(303, "", headers=[("Location", "./"), ("Set-Cookie", self.session_cookie(who))])

    def tg_poll(self):
        """The waiting page asks whether its login was confirmed in Telegram."""
        browser = ""
        for part in (self.headers.get("Cookie") or "").split(";"):
            name, _, value = part.strip().partition("=")
            if name == "lss_tg":
                browser = value
        user, state = None, "gone"
        with tg_lock:
            for nonce, p in list(tg_pending.items()):
                if browser and hmac.compare_digest(p["browser"], browser) and p["exp"] > time.time():
                    state = "confirmed" if p["state"] == "confirmed" else "waiting"
                    if state == "confirmed":
                        user = p["user"]
                        del tg_pending[nonce]
                    break
        headers = [("Set-Cookie", self.session_cookie(f"tg:{user}"))] if user else []
        self.send(200, json.dumps({"state": state}), "application/json", headers=headers)

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        user = session_email(self.headers.get("Cookie"))
        want = urllib.parse.parse_qs(parsed.query).get("lang", [""])[0]
        if path in ("/", "/index.html") and want in T:
            return self.send(303, "", headers=[("Location", "./"), (
                "Set-Cookie", f"lss_lang={want}; Path=/; Max-Age=31536000; SameSite=Lax")])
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
                page = (HERE / "members_dashboard.html").read_text(encoding="utf-8")
                self.send(200, page.replace('<html lang="es">', f'<html lang="{self.lang()}">', 1))
            else:
                self.page(200, self.login_form(), toggle=True)
        elif path == "/tg/poll" and TG_ENABLED and TG_LOGIN != "widget":
            self.tg_poll()
        elif path == "/tg" and TG_ENABLED and TG_LOGIN == "widget":
            if not ip_allowed(self.client_ip()):
                return self.page(429, f"<p>{self.t()['too_many']}</p>")
            params = {k: v[0] for k, v in urllib.parse.parse_qs(parsed.query).items()}
            user_id = tg_verify(params)
            if not user_id:
                return self.page(403, self.login_form(self.note("tg_bad")))
            tg_cache.pop(user_id, None)      # always ask Telegram afresh at login
            if not tg_is_member(user_id):
                return self.page(403, self.login_form(self.note("tg_not_member")))
            self.set_session(f"tg:{user_id}")
        else:
            self.send(404, "not found", "text/plain")

    def do_POST(self):
        path = urllib.parse.urlparse(self.path).path
        tg_start = path == "/tg/start" and TG_ENABLED and TG_LOGIN != "widget"
        if path not in ("/login", "/verify") and not tg_start:
            return self.send(404, "not found", "text/plain")
        if not ip_allowed(self.client_ip()):
            return self.page(429, f"<p>{self.t()['too_many']}</p>")
        if tg_start:
            nonce, browser = tg_begin(self.lang())
            secure = "" if DEV_MODE else " Secure;"
            cookie = f"lss_tg={browser}; Path=/; Max-Age={TG_PENDING_TTL}; HttpOnly;{secure} SameSite=Lax"
            body = TG_WAIT.format(bot=html.escape(TG_BOT_NAME, quote=True), nonce=nonce, code=login_code(nonce),
                                  t=self.t(), gone_js=json.dumps(self.t()["tg_expired"]))
            return self.page(200, body, headers=[("Set-Cookie", cookie)])
        f = self.form()
        email = f.get("email", "").lower()[:254]
        safe = html.escape(email, quote=True)
        if path == "/login":
            if "@" not in email or email.startswith("tg:"):
                return self.page(400, self.login_form(self.note("bad_email")))
            if email in members():
                try:
                    send_code(email, self.lang())
                except Exception as e:  # do not reveal membership through an error page
                    print(f"mail error for {email}: {e!r}", flush=True)
            # Same answer whether or not the email is on the list.
            return self.page(200, self.verify_form(safe))
        if not email.startswith("tg:") and email in members() and check_code(email, f.get("code", "")):
            return self.set_session(email)
        self.page(403, self.verify_form(safe, self.note("bad_code")))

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

    def put_roster(self, token):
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


if __name__ == "__main__":
    if TG_ENABLED and TG_LOGIN != "widget":
        threading.Thread(target=tg_poll_forever, daemon=True).start()
    print(f"Members dashboard listening on 127.0.0.1:{PORT}" + (" (DEV_MODE)" if DEV_MODE else ""), flush=True)
    ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
