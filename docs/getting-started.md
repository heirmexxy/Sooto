# Getting started

Sooto runs in two ways:

- **Local:** your AI assistant starts Sooto on your own computer over stdio. Nothing is hosted, and state lives in `~/.sooto`. This is the simplest way to start.
- **Hosted:** Sooto runs as a web service your assistant connects to as a remote MCP connector. You need this if you want to issue proofs that others verify online, because verifiers fetch your issuer key and revocation list from your server.

Both need **Node 24 or newer**. To see what Sooto does before setting anything up, run `npm run demo` ([demo.md](demo.md)).

## Local

```bash
git clone https://github.com/heirmexxy/Sooto.git
cd Sooto
npm ci && npm run build
```

Then add it to your assistant.

**Claude Code**

```bash
claude mcp add sooto -- node "$(pwd)/bin/sooto.js"
```

**Claude Desktop, Cursor, VS Code or another MCP client:** add a stdio server whose command is `node` and whose argument is the full path to `bin/sooto.js`. For example, in Claude Desktop's `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "sooto": { "command": "node", "args": ["/path/to/Sooto/bin/sooto.js"] }
  }
}
```

Then talk to your assistant:

- *"Check this statement for me"* with a CSV export pasted or attached, or *"give me a link to upload my statement PDF"*.
- *"What does my cash flow look like?"*
- *"Make a proof for the University of Leeds that I held at least £15,000 for 28 days, using the CBN rate of 0.00048."*
- *"Make a proof for my landlord that my average monthly income is above ₦400,000."*
- *"Which proofs have I issued? Cancel the one for the landlord."*
- *"I got this message from 'GTBank support'. Is it a scam?"*

## Hosted

### Docker

```bash
docker compose up -d                    # uses ghcr.io/heirmexxy/sooto:latest
```

Or build from this checkout with `docker compose up -d --build`. State is kept in the `/data` volume.

### Railway, Fly or Render

The repository includes `railway.json`, `fly.toml` and `render.yaml`. Deploy with the platform's usual flow, and mount a persistent volume at `/data`.

### First run

1. Open your server's address in a browser.
2. Choose **Start with statements** and set the password your assistant will use to connect.
3. In your assistant, add a remote MCP connector at `https://YOUR-HOST/mcp` and sign in with that password.

The verify, prove and protect tools work immediately. Bank connections and identity checks are optional extras.

### Public endpoints

| Path | Who uses it |
|---|---|
| `/mcp` | Your AI assistant (OAuth-protected) |
| `/.well-known/ofp-issuer` | Verifiers: your issuer public key and the address of your revocation list |
| `/.well-known/ofp-revoked` | Verifiers: the signed list of proofs you have revoked |
| `/healthz` | Uptime checks |

## Configuration

Everything is optional. The setup page covers the basics, and environment variables override it. See [`.env.example`](../.env.example) for every setting with comments.

| Variable | What it does |
|---|---|
| `BASE_URL` | Public https URL. Also the `issuer` in every proof, so set it to the address verifiers will use. |
| `PORT`, `BIND_HOST` | Where to listen. Default `8080` on all interfaces. |
| `DATA_DIR` | Where the small state file lives. Default `./data` hosted, `~/.sooto` local. |
| `ADMIN_PASSWORD_HASH` | Password for connecting an assistant. Make one with `npm run hash-password`. |
| `DOJAH_APP_ID`, `DOJAH_SECRET_KEY` | BVN/NIN checks through Dojah. `DOJAH_BASE_URL=https://sandbox.dojah.io` for testing. |
| `PREMBLY_APP_ID`, `PREMBLY_API_KEY` | BVN/NIN checks through Prembly. |
| `SOOTO_ID_PROVIDER` | `dojah` or `prembly`, when both are configured. |
| `EB_APP_ID`, `EB_PRIVATE_KEY` | Optional European bank connections through Enable Banking. |
| `TLS_CERT_PATH`, `TLS_KEY_PATH` | Terminate TLS in the process instead of behind a proxy. |

## What is stored

| Data | Where | For how long |
|---|---|---|
| Statements and transactions | Memory only | 24 hours, or until restart |
| Verified identity | Names only, never the BVN/NIN | Until `forget_identity` |
| Issued proofs | Id, type, verifier, purpose, dates and revocation time. No figures | Until the proof expires |
| Issuer signing key | The data directory | Kept, so proofs stay verifiable |
| Assistant sign-in tokens | The data directory | Until they expire |

## Development

```bash
npm test            # node:test suites
npm run typecheck   # TypeScript, no emit
npm run demo        # end-to-end OFP demo
npm run dev         # hosted server with file watching, reads .env
```

The code runs directly as TypeScript on Node 24 (type stripping), so there is no build step during development. `npm run build` only compiles the `dist/lib` used by the published `bin/sooto.js`.
