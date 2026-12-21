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
| `TRUSTED_PROXIES` | empty | Reverse proxies whose forwarding headers are trusted (IPs or CIDRs). **Set it behind a tunnel or proxy**, see below |
| `CORS_ORIGINS` | empty | Extra full origins allowed to write with the session cookie |
| `SOPHUB_KEY_FILE` | `/config/totp.key` | Key file for authenticator secrets (made at first start; back it up with `/config`) |
| `OIDC_ISSUER` | empty | Single sign-on provider address (for example `https://auth.example.com`). Empty: single sign-on is off |
| `OIDC_CLIENT_ID` | empty | This app's client ID at the provider |
| `OIDC_CLIENT_SECRET` | empty | This app's client secret at the provider (sent as `client_secret_post`) |
| `OIDC_REDIRECT_URL` | empty | Full callback address registered at the provider: `https://<your SOP-Hub address>/auth/oidc/callback` |
| `OIDC_PROVIDER_2FA` | off | `on` only when the provider asks for its own second factor for this app (see below) |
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

**Second step.** Any account with a password can turn on a second step in **Settings > Second step**:
scan the QR code with an authenticator app (Aegis, 2FAS, Google Authenticator and others), enter its
code, and save the 10 backup codes shown once. After that, signing in asks for the password and then a
code from the app (or a backup code, each works once). Turning it off or making new backup codes asks
for the password and a code. The authenticator secrets are encrypted with the key in
`/config/totp.key` (`SOPHUB_KEY_FILE`): back it up with `/config`. If it is lost, sign in with a backup
code and set the app up again, or use `reset-password`, which also removes the account's second step and
single sign-on link.

**Upgrading from 1.0.x:** existing accounts, workspaces and guides stay. Everyone signs in again once
(sign-in is now a cookie, not a token), by email as before. Old passwords keep working and are
re-hashed with argon2id at the next sign-in, which SOP-Hub 1.0.x cannot read: back up `/config`
before you update, in case you need to go back. If no account was an admin, the oldest one becomes admin.

## Capture extension

Load `extension/` as an unpacked extension (chrome://extensions, Developer mode). In its popup,
enter the SOP-Hub address, your username or email and password. The extension keeps a token that can
only upload captures; **Settings > Capture extension sign-ins** lists each one with its last use and
can revoke it. With the second step on, also enter the code from the authenticator app (or a backup
code) in the popup's Code field (extension 1.2). Accounts made by single sign-on have no password, so
they cannot sign the extension in. Extension 1.0 (before SOP-Hub 1.1) must be reloaded from this folder and signed in again.

## Single sign-on (OpenID Connect)

Off by default. It turns on when `OIDC_ISSUER`, `OIDC_CLIENT_ID` and `OIDC_REDIRECT_URL` are set (plus
`OIDC_CLIENT_SECRET` for a confidential client). The sign-in page then shows **Sign in with single
sign-on**, and the log says `single sign-on is on`.

- An account is reached by the provider's `issuer|sub`, never by a matching name or email. A person
  with no SOP-Hub account is turned away, unless an admin turns on **Settings > Registration > Make a
  member account at a person's first single sign-on**; such an account is a member with its own
  workspace and no password. It is never made with a name that an account already has.
- The admin links single sign-on to the admin account by hand: turn on the second step, then in
  **Settings > Second step** enter the password and a current code and choose **Link single sign-on to
  this account**. After that the admin may sign in either way. By default SOP-Hub still asks for its own
  code after the admin's single sign-on; set `OIDC_PROVIDER_2FA=on` only if this app's client at the
  provider requires the provider's own second factor.
- Members made by single sign-on skip SOP-Hub's second step: the provider asks for its own.

Authelia client example (`configuration.yml`; the secret is the hash of a value you choose, and the same
value goes in `OIDC_CLIENT_SECRET`):

```yaml
identity_providers:
  oidc:
    clients:
      - client_id: sop-hub
        client_name: SOP-Hub
        client_secret: '$pbkdf2-sha512$...'   # authelia crypto hash generate
        authorization_policy: two_factor
        redirect_uris:
          - https://sop-hub.example.com/auth/oidc/callback
        scopes: [openid, profile, email]
        token_endpoint_auth_method: client_secret_post
```

Keep the provider reachable from the SOP-Hub container at the `OIDC_ISSUER` address, and keep its
address out of Cloudflare Access (SOP-Hub reads its discovery document and token endpoint directly).

## Behind a reverse proxy

Keep the public `Host` header (cloudflared does by default: do not set an "HTTP Host Header"
override), or every sign-in fails with 403.

**Set `TRUSTED_PROXIES` to the proxy's own address when a Cloudflare tunnel or any reverse proxy is in
front of SOP-Hub.** Since AoN Sign-In 2.1.0 (S-RATE-4), 50 failed sign-ins from one address in 15
minutes block that address for every username. Behind a proxy that is not listed, every visitor has the
proxy's address, so 50 failures by anyone block sign-in for everyone, you included, for up to 15
minutes. To find the address, sign in once through the proxy and read `client=` on the `sign-in ok`
line in the log. Leave it empty only when people reach SOP-Hub directly.

## Help

[Open an issue](https://github.com/aon082910/sop-hub/issues). MIT licensed.
