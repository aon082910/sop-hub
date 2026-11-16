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
  -e JWT_SECRET=$(openssl rand -hex 32) \
  -e PUID=99 -e PGID=100 \
  -v /mnt/user/appdata/sop-hub:/config \
  allornothing/sop-hub:latest
```

Compose users: copy `.env.example` to `.env`, set a real `JWT_SECRET`, and run `docker compose up -d --build`. On Unraid, the template is in [AoN-Unraid-Apps](https://github.com/aon082910/AoN-Unraid-Apps).

| Setting | Default | What it's for |
|---|---|---|
| Port | `8080` | Web UI |
| `/config` | `/mnt/user/appdata/sop-hub` | Database and uploads |
| `JWT_SECRET` | none, required | Signs login tokens |
| `AI_DEFAULT_PROVIDER` | `ollama` | `ollama`, `anthropic`, `openai` or `custom` |
| `OLLAMA_BASE_URL` | `http://ollama:11434` | Where your Ollama lives |

For cloud AI, set the matching `*_API_KEY` variable.

## Help

[Open an issue](https://github.com/aon082910/sop-hub/issues). MIT licensed.
