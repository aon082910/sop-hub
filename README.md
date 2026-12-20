# SOP-Hub

Turn any workflow into a step-by-step visual guide. Record it with the Chrome extension (it grabs a screenshot for every click) or upload screenshots yourself, then edit, blur out anything private, and share it. It runs on your own hardware in one Docker container.

What you get:

- **Quick capture.** Click through a process once and the guide builds itself.
- **AI help, your choice.** Local Ollama or a cloud provider (Claude, OpenAI, or any compatible endpoint) can describe steps, write titles and rewrite text.
- **Easy sharing.** Publish a read-only link, or export to PDF, HTML or Markdown.

Image: [allornothing/sop-hub](https://hub.docker.com/r/allornothing/sop-hub) · Source: [aon082910/sop-hub](https://github.com/aon082910/sop-hub)

## Install

```bash
docker run -d --name sop-hub -p 8080:8080 \
  -e PUID=99 -e PGID=100 \
  -v /mnt/user/appdata/sop-hub:/config \
  allornothing/sop-hub:latest
```

Compose users: copy `.env.example` to `.env` and run `docker compose up -d --build`. On Unraid, the template is in [AoN-Unraid-Apps](https://github.com/aon082910/AoN-Unraid-Apps).

The image runs on amd64 (Unraid, most PCs) and, since 1.1.1, on arm64 (Raspberry Pi 4 or 5 with a 64-bit OS). On a Pi, use the same `docker run` with a local folder for `/config`, for example `-v ~/sop-hub:/config`. Docker picks the right image by itself. On Windows, run it in Docker Desktop.

| Setting | Default | What it's for |
|---|---|---|
| Port | `8080` | Web UI |
| `/config` | `/mnt/user/appdata/sop-hub` | Database and uploads |
| `AUTH_USERNAME` | `aon0829` | Username of the first account on a new install |
| `TRUSTED_PROXIES` | empty | Reverse proxies whose forwarding headers are trusted (IPs or CIDRs) |
| `CORS_ORIGINS` | empty | Extra full origins allowed to write with the session cookie |
| `AI_DEFAULT_PROVIDER` | `ollama` | `ollama`, `anthropic`, `openai` or `custom` |
| `OLLAMA_BASE_URL` | `http://ollama:11434` | Where your Ollama lives |

For cloud AI, set the matching `*_API_KEY` variable. `JWT_SECRET` is no longer used (since 1.1) and can be removed.

## First sign-in

SOP-Hub ships with no password. On a new install the first account is `aon0829` (or your
`AUTH_USERNAME`), and it has no password yet.

1. Start the container and open its log (Unraid: Docker > SOP-Hub > Logs; elsewhere `docker logs sop-hub`).
   Find the line `first login setup code XXXX-XXXX-XXXX-XXXX`.
2. From a computer on the same local network, open the web UI. The setup form opens by itself.
   Enter the username, the code and a new password (12 characters or more) twice.
3. You are signed in. The code works once. After 5 wrong codes, or a restart, the log shows a new one.

Setup is refused from outside the local network, and also through a tunnel or reverse proxy on the
same host (cloudflared makes internet traffic look local, so forwarded requests never count as local).

Self-registration is off. To let other people make their own account (each gets its own workspace),
an admin turns on **Settings > Registration**.

**Forgot the password?** On the server run:

```bash
docker exec sop-hub sop-hub reset-password            # the first account
docker exec sop-hub sop-hub reset-password someone@example.com
```

It clears the password and signs that account out everywhere (browser sessions and extension
sign-ins). Within a minute the log shows a new setup code; use it as in step 2 (the form is behind
"Set a password with a setup code"). Outside Docker: `npm run reset-password -- [name]` in `backend/`.

**Upgrading from 1.0.x:** existing accounts, workspaces and guides stay. Everyone signs in again once
(sign-in is now a cookie, not a token), by email as before. Old passwords keep working and are
re-hashed with argon2id at the next sign-in, which SOP-Hub 1.0.x cannot read: back up `/config`
before you update, in case you need to go back. If no account was an admin, the oldest one becomes admin.

## Capture extension

Load `extension/` as an unpacked extension (chrome://extensions, Developer mode). In its popup,
enter the SOP-Hub address, your username or email and password. The extension keeps a token that can
only upload captures; **Settings > Capture extension sign-ins** lists each one with its last use and
can revoke it. Extension 1.0 (before SOP-Hub 1.1) must be reloaded from this folder and signed in again.

## Behind a reverse proxy

Keep the public `Host` header (cloudflared does by default: do not set an "HTTP Host Header"
override), or every sign-in fails with 403. Set `TRUSTED_PROXIES` only to the proxy's own address,
and only if you need the real client address in the log.

## Help

[Open an issue](https://github.com/aon082910/sop-hub/issues). MIT licensed.
