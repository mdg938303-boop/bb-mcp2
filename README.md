# Bots.Business MCP (OAuth, multi-user)

Cloudflare Worker. Users add https://YOUR-WORKER.workers.dev/mcp to Claude as a custom connector,
press Connect, and enter their own Bots.Business API key on the authorize page.

Setup: KV binding named KV (see wrangler.toml) + secret ENC_KEY (long random text).
Optional personal mode: secrets BB_API_KEY and MCP_SECRET -> /<MCP_SECRET>.
