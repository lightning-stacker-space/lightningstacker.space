# Members-only funds dashboard

A small page that shows the community wallets' balances and settled payments
to members only. Three pieces, all Python standard library:

| File | Runs on | Does |
|---|---|---|
| `members_service.py` + `members_dashboard.html` | the web server | login, serves the dashboard and its data to members |
| `members_publish.py` | the Lightning node | reads LNbits with read-only keys, uploads `data.json` |
| community bot (optional, separate repo) | wherever the bot runs | uploads the Telegram ids of active members |

None of these files is copied into the public web root by `deploy.yml`;
they are installed by hand, like `lnurl_service.py`.

## Who can log in

- **Email code.** Addresses listed in `MEMBERS_FILE` (one per line) get a
  six-digit code by mail, valid 10 minutes, 5 tries. Removing a line ends that
  member's session. The page answers the same for members and non-members.
- **Telegram.** The member taps a link that opens the login bot in their
  Telegram app, presses Start, and confirms a code that matches the page.
  Allowed accounts come from the roster uploaded by the community bot
  (`ROSTER_TOKEN`), or, while no roster exists, from membership of the group
  `TG_CHAT_ID`. Leaving the roster or the group ends access.

The page is available in Spanish and English; the visitor's choice is kept in
a cookie, and mails and bot messages follow it.

## What is published

Per wallet: name, balance, and for each settled payment its time, amount, fee,
memo and tag. No keys, payment hashes, invoices or preimages leave the node.
The service has no access to LNbits or the node: it only stores what the node
uploads.

## Install on the web server

```bash
sudo install -d /opt/lss-members
sudo install -m 644 members_service.py members_dashboard.html /opt/lss-members/
sudo install -m 644 members.service /etc/systemd/system/lss-members.service
sudo install -m 600 /dev/null /opt/lss-members/members.env   # then fill it in
sudo systemctl enable --now lss-members
```

`members.env` (see the comments at the top of `members_service.py` and
`.env.example` for every setting):

```dotenv
SESSION_SECRET=<openssl rand -hex 32>
UPLOAD_TOKEN=<openssl rand -hex 32>
MEMBERS_FILE=/opt/lss-members/members.txt
PUBLIC_URL=https://example.org/fondos
SMTP_HOST=...
SMTP_USER=...
SMTP_PASS=...
MAIL_FROM="Lightning Stacker Space <no-reply@example.org>"
TG_BOT_TOKEN=...
TG_BOT_NAME=...
ROSTER_TOKEN=<openssl rand -hex 32>
```

nginx, either on its own name or under a path (the service uses relative
links, so a path prefix works when nginx strips it):

```nginx
location /fondos/ {
    proxy_pass http://127.0.0.1:8383/;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
}
```

Serve it over HTTPS only: the session cookie is marked `Secure`.

### The Telegram login bot

With `TG_LOGIN=app` (the default) the service reads the bot's incoming
messages with `getUpdates`. Telegram allows only one reader per bot, so use a
bot that nothing else polls: a dedicated login bot, or one that only sends.
It acts only on its own `/start login_…` links in private chats and drops
everything else unread. `TG_LOGIN=widget` uses Telegram's web login button
instead (asks for the phone number in a popup, reads no messages, needs
`/setdomain` in BotFather).

## Install on the node

```bash
sudo install -d /opt/lss-funds
sudo install -m 644 members_publish.py /opt/lss-funds/
sudo install -m 600 /dev/null /opt/lss-funds/config.json   # then fill it in
```

```json
{"lnbits": "http://127.0.0.1:5000",
 "wallets": [{"key": "<invoice/read key of wallet 1>"}, {"key": "<… wallet 2>"}],
 "upload": {"url": "https://example.org/fondos/data", "token": "<UPLOAD_TOKEN>"}}
```

Use the wallets' **invoice/read** keys, never the admin keys. Run it from a
systemd timer, for example every 15 minutes:

```bash
python3 /opt/lss-funds/members_publish.py /opt/lss-funds/config.json /var/lib/lss-funds/data.json --upload
```

## Testing locally

`DEV_MODE=1` prints email codes to the log instead of sending mail and drops
the cookie's `Secure` flag, so the service can be tried on `http://127.0.0.1`.
Never set it on a public server.
