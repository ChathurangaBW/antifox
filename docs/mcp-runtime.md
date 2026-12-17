# MCP stdio runtime

The seeded stdio MCP servers (`browser`, `filesystem`, `github`) need a Node.js
runtime and their npm packages installed in the worker image. The base
`universal` image does not include them.

## Build

`deploy/worker/Dockerfile.mcp-runtime` derives from the deployed universal
image and installs Node.js, the three MCP servers and Chromium:

```bash
podman build --format docker -t localhost/antifox-worker-web:universal-mcp \
  -f deploy/worker/Dockerfile.mcp-runtime deploy/worker
```

## Server entries

Use the installed binaries, not `npx` (the worker egress allowlist does not
include the npm registry, so `npx` would hang until timeout):

| Server | Command | Args |
|---|---|---|
| browser | `/usr/local/bin/playwright-mcp` | `--headless` |
| filesystem | `/usr/local/bin/mcp-server-filesystem` | `<data dir>/fs-sandbox` |
| github | `/usr/local/bin/mcp-server-github` | (token via `env`) |

Each stdio server runs inside the filesystem isolation boundary
(bubblewrap when usable, otherwise Landlock) with a private workspace under
the data directory.

## Fresh installs and upgrades

`db.seedBuiltins` seeds `browser`, `filesystem` and `github` with the installed
binary paths above, so a fresh database and the `universal-mcp` image match the
live deployment with no manual SQL. `filesystem` is seeded with the portable
`/tmp/antifox-fs` sentinel and `server.Manager` moves it to
`<data dir>/fs-sandbox` on startup. On upgrade, any built-in row that still
has the legacy `npx` seed command and package (`@playwright/mcp`,
`@modelcontextprotocol/server-filesystem`, `@modelcontextprotocol/server-github`)
is rewritten in place to the installed binary while preserving extra flags,
custom sandbox paths, environment variables and the enabled flag. Custom rows
or rows pointing `npx` at another package are left untouched.
