# Bots.Business Hub

Cloudflare Worker: user registration, dashboard (several Bots.Business accounts per user),
copy commands between bots/accounts, and an OAuth MCP server for Claude at /mcp.

Setup: KV binding named KV (see wrangler.toml) + secret ENC_KEY (long random text).
Not built yet: email verification, password reset, payments.
