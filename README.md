# SecurePDF Telegram bot

Send the bot a PDF or a direct public PDF link. It checks the file on your server with qpdf, ClamAV and local rules for embedded content and suspicious links. A clean result cannot guarantee a PDF is safe. See the [scanner threat model](docs/pdf-threat-model.md).

## Before starting an existing bot

- Keep the same Telegram username by using a token for **that bot**. The owner can [generate a fresh token in BotFather](https://core.telegram.org/bots/features#generating-an-authentication-token). Keep it out of Git, screenshots and issue reports. Anyone with that token controls the bot.
- **Restore paid access before accepting traffic.** Credits, lifetime purchases and scan history live in `/data/securepdf.sqlite3`. A fresh volume starts empty. With the bot stopped, restore a consistent SQLite backup into the `securepdf-data` volume, writable by the container's `securepdf` user. A copy of a running database can miss writes in its WAL. Keep backups private.
- Run one instance per token. Startup removes any previous webhook, starts long polling and can resume queued jobs and pending pricing announcements. Use a separate test bot and empty volume for a trial run.

## Run with Docker Compose

Use a Linux x86-64 host with Docker Engine and the Compose plugin. The supplied ClamAV image targets AMD64. Allow at least 4 GB of RAM and room for signature updates. The bot needs outbound internet access. No domain or inbound port is required.

```sh
git clone https://github.com/MarcoWorms/securepdf-bot.git
cd securepdf-bot
install -m 600 .env.example .env
```

Open `.env` in an editor on the server. Set `TELEGRAM_BOT_TOKEN`. For a new bot, use `/newbot` in [BotFather](https://t.me/BotFather). Leave `ADMIN_USER_IDS` blank or enter comma-separated numeric Telegram user IDs for unlimited scans and access to `/stats`.

```sh
docker compose config --quiet
docker compose up -d --build
docker compose ps
docker compose logs --tail=50 bot clamav
```

ClamAV may need several minutes to load signatures. Check that it is healthy and that the bot logs show the expected username. Send `/start`, then a harmless PDF. Check `/balance` and `/plans` before inviting users. The defaults are three free scans per day and a one-time purchase of 1,000 Telegram Stars for lifetime access.

## Operations

- Compose publishes no ports. The optional web scanner binds to loopback inside the bot container. Telegram scanning works independently of public web access.
- Keep the `securepdf-data` volume across upgrades and back it up regularly. It contains private account, payment and scan records. Avoid `docker compose down -v`, which deletes the volumes.
- The bot downloads Telegram files when their scans start and removes the working files after processing. Telegram retains its own copies. The bot keeps scan metadata such as size, SHA-256 and status.
- Stop gracefully with `docker compose stop -t 180`. For a normal restart, use `docker compose up -d`.

## Tests

Use Python 3.12 with the dependencies in `requirements.txt` and the command-line tools from the [Dockerfile](Dockerfile). Tests use synthetic data and need no Telegram token.

```sh
python -m unittest discover -s tests
```
