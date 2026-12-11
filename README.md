# RB Webhook Acceptor

Receives [Raiffeisenbank Premium API](https://developers.rb.cz/premium) webhook notifications
and turns every new account transaction into a change event for
[MultiFlexi](https://multiflexi.eu) (`multiflexi-eventor` → event rule → job).

The bank's webhook only says *"something changed on account X / currency Y"*:

```http
POST /rb-webhook-acceptor/ HTTP/1.1
Authorization: <Security token>
Content-Type: application/json

{"accountNumber":"1234567890","currencyId":"CZK"}
```

The acceptor:

1. checks the `Authorization` value against the Security token of a registered portal app
   (constant-time, the token is stored only as a SHA-256 hash),
2. stores a notification and answers `200` right away,
3. downloads the account's transactions since the last fetch (minus an overlap) through the
   Premium API with the client certificate that can read the account,
4. writes each transaction it has not seen yet (by `entryReference`) to `changes_cache`.

Step 3–4 runs right after the answer under PHP-FPM, and every minute from the
`rb-webhook-fetch.timer` (retries after rate limits, outages and with mod_php).

## Webhook 2.0

Webhook 2.0 (`ACCOUNT_MOVEMENT`) can run in parallel with the webhook above. Instead of a
static token it signs every call with HMAC-SHA256/512: `X-Signature` over the canonical JSON
body, plus `X-Signature-Timestamp` and `X-Webhook-Consumer-Id`. The body already carries the
whole movement (`movementId` = `entryReference`, amount, counterparty, status, ...).

```bash
# store the secret shown once when the webhook consumer is created
rb-webhook-acceptor secret:add <consumerId> main <secret> [expires-at]

# the bank rotates secrets every 4 months and may keep 3 active at once - just add the
# new one, deliveries signed by the old one keep working until it expires
rb-webhook-acceptor secret:list
rb-webhook-acceptor secret:remove <id>
```

Signatures are verified against every non-expired secret of the consumer, the timestamp
must be within 5 minutes and retries of one event (`meta.eventId`) are stored only once.
When a fetched transaction matches a webhook movement, the movement is added to the change
event context as `webhook`.

## Installation (Debian/Ubuntu)

```bash
apt install rb-webhook-acceptor rb-webhook-acceptor-sqlite   # or -mysql / -pgsql
```

Publish `https://<host>/rb-webhook-acceptor/` over **HTTPS** – the bank calls it from the
internet.

## Setup

```bash
# 1. portal app (X-IBM-Client-Id) – prints the Security token once
rb-webhook-acceptor app:add main <X-IBM-Client-Id>

# 2. client certificate – prints serial number, subject and writes the public PEM
rb-webhook-acceptor cert:add main /path/to/client.p12 /tmp/client.pem

# 3. accounts reachable with the certificate
rb-webhook-acceptor account:sync main
```

In the RB developer portal → **Webhook**: tick *Webhook enabled*, enter *Your URL* and the
*Security token*, upload `/tmp/client.pem` (fills *Certificate Serial Number*), *ADD TO LIST*,
*SAVE CHANGES*.

Then register the event source in MultiFlexi with `adapter_type` `rb-webhook` and
`server_url` `rb://<accountNumber>/<CURRENCY>` (as listed by `account:list`).

## Commands

| Command | Purpose |
|---|---|
| `app:add <name> <clientId>` / `app:list` / `app:rotate-token <name>` / `app:enable` / `app:disable` / `app:remove` | portal apps and their Security tokens |
| `cert:add <app> <file.p12> [pem]` / `cert:list` / `cert:pem <id>` / `cert:remove <id>` | client certificates (stored encrypted; password from `RB_CERT_PASS` or prompt) |
| `account:sync [app]` / `account:list` | accounts readable by the certificates |
| `secret:add <consumerId> <app> [secret] [expires-at]` / `secret:list` / `secret:remove <id>` | Webhook 2.0 HMAC secrets (stored encrypted) |
| `notification:list` | received webhook calls and their state |
| `fetch` | process pending notifications now |

## Change event

| `changes_cache` column | value |
|---|---|
| `evidence` | `rb-transaction` |
| `operation` | `create` |
| `externalids` | `rb:<entryReference>` |
| `document_uri` | `rb://<account>/<CUR>/<entryReference>` |
| `context` | `{accountNumber, currency, entryReference, creditDebitIndication, transaction:{…}, webhook:{…}}` (`webhook` only for Webhook 2.0 notifications) |

`multiflexi-eventor` merges `context` into the event, so event rules can map e.g.
`transaction.amount.value` or `creditDebitIndication` to job environment.

## Configuration

See [`debian/conf/.env.template`](debian/conf/.env.template). The certificate encryption key
lives in `/etc/rb-webhook-acceptor/acceptor.key` (created by the package, never rewritten –
losing it makes the stored certificates unreadable; back it up).

## Development

```bash
composer install
cp .env.example .env   # set RB_ACCEPTOR_KEY
vendor/bin/phinx migrate -c phinx-adapter.php
vendor/bin/phpunit
```

Tests need `pdo_sqlite`, `sodium` and `openssl`.

## License

MIT
