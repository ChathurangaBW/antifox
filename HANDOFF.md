# Handoff / resume development

Updated: 2026-12-14.

## Current state

### Candidate acceptance checklist (local only)

- [x] Structured and prefixed JSON privacy, live broadcast and replay:
  `TestActivityJSONPrivacy`, `TestPrefixedActivityPrivacy`, `TestActivityPrivacy`.
- [x] Disposable PostgreSQL: write masking, dry run, rollback on second-table
  failure and no changes on a repeated apply (`TestRedactActivityHistory`).
- [x] Browser fixture: populated counts, stale warning, recovery, late success
  and late failure. Counts refer to inferred steps, not process launches.
- [x] Documented retention and access policy; no automated deletion.
- [x] Offline signed fixture checks (`bash scripts/test-verify-artifact.sh`).
- [x] Search preferences: no bulk rewrite of existing agent opt-outs.
  `TestSearchOptOutOnUpgrade` requires `ANTIFOX_OPT_OUT_TEST_DSN` pointing
  at an empty disposable `antifox_optout_fixture` database.
- [x] Offline regression: `TestDuckDuckGoHTTP202IsNotSearchSuccess` requires
  a rate-limit error and zero results even when the 202 body resembles a hit.
- [x] All six nodes run `localhost/antifox-worker-web:tools-net-universal`
  (the full tool set plus pwntools; impacket and seclists are present). All 46
  declared catalog checks (`bin:`, `dir:`, `pyx:`) resolve inside each
  container after the 2026-12-14 redeploy. Recipes:
  `deploy/worker/Dockerfile.fulltools` and `Dockerfile.universal`; both are
  local derived images.
- [ ] Direct UI verification still needs an administrator: the fresh
  database has not completed `/setup`.
- [x] Local SearXNG service is running; it was wired at `434fa18`. Workers reach it
  at `169.254.1.2:8080` through an `EGRESS_ALLOW` rule; portal, web, windows and
  re returned HTTP 200, and the provider probe returned three real results.
- [ ] **Live search unsuccessful:** `web`, `windows`, `re` and the disposable
  container resolved the hostname and received HTTP 202. That establishes
  reachability only. The Settings search test reported rate limiting. An earlier
  host query returning three results does not establish worker success.
  Require a successful application response with usable results. No search
  result evidence was recorded for `recon` or `reporting`. The local `ddgs`
  provider now retries HTTP 202/429 up to three attempts with capped
  exponential backoff (`TestDuckDuckGoRetriesRateLimit`,
  `TestDuckDuckGoHTTP202IsNotSearchSuccess`,
  `TestDuckDuckGoDoesNotRetryOtherErrors`). The retry is in the current
  deployment (`2428052`), but a
  host probe still received HTTP 202 after all three attempts (1.6 s). It does
  not overcome persistent rate limiting. The Settings-page test was not run:
  the fresh database has no administrator yet.
- [x] Custom Tools dashboard fix deployed at `bd87b95`. Isolated browser checks
  covered missing, unverified and resolved entries, instance totals, filtering
  and an unassigned profile. The reported live installation issue remains:
  the UI now names the executable, but absent tools are not provisioned.

### Clean redeploy from the released repository — 2026-12-14

- GitHub release `v2.1.37` was published from `b03dee2` (release workflow
  `49304549624`, success). `SHA256SUMS` is signed with the release-authority key;
  `scripts/verify-release.sh` verifies the signature and all five package
  checksums. The release has 12 assets. Releases kept: `v2.1.37`, `v2.1.36`,
  `v2.1.35`, `v2.1.33`, `v2.1.32`; the `v2.1.31` release was retired and its Git
  tag preserved.
- The local runtime, portal state, PostgreSQL cluster, containers, named
  volumes, credentials and SearXNG state were wiped, then rebuilt from the clean
  `b03dee2` tree. Live portal binary `portal-b03dee2`, SHA-256
  `2c1f7e2aa499da41420441e9051ab9b2bc8772adea9eb59f93005cb960e6c2d6`,
  `vcs.modified=false`.
- Six non-superuser login roles (`antifox_portal`, `antifox_web`,
  `antifox_recon`, `antifox_windows`, `antifox_re`, `antifox_reporting`) were
  recreated with fresh passwords; each owns its database and objects. `PUBLIC`
  CONNECT is revoked per database and local auth is `scram-sha-256`. A wrong
  password is rejected, and from inside every container only its own database is
  connectable. The maintenance superuser is `sniffer`. Passwords are in
  `~/.config/antifox/pg-credentials.env` (mode 600).
- Verified after redeploy: all six nodes return HTTP 200; all 46 declared
  catalog checks resolve in all six containers; egress nftables rules are
  present in all five workers; a worker query to SearXNG returned 24 real
  results; containers run as UID 10001 with a read-only root filesystem,
  `no-new-privileges` and only `CAP_NET_ADMIN` added on workers.
- The pre-wipe backup (cluster dump, container and volume configs, systemd
  units, credentials, release-signing key copy, SearXNG settings) is
  `~/.local/share/antifox-backups/final-pre-wipe-20261214-180646/` with a
  verified `SHA256SUMS`. No other backup of the wiped runtime is retained.
- `/setup` has not been completed on the fresh databases; no administrator
  exists yet.
- SearXNG listens on all host interfaces (`:8080`, no auth): binding it to
  loopback breaks worker access through pasta (verified). The six AntiFox nodes
  remain loopback-only.

### Decisions needed from the operator

- **Release signature:** provide a signed provenance record for the exact
  artifact and a trusted public key, or explicitly accept an unsigned build.
  I cannot establish that trust myself.
- **Tool provisioning:** which catalog tools, if any, should be added to which
  profile images. `binutils`/`objdump` exists only in the `re` image now.
  Adding packages is a provisioning change; the seven deliberate skill
  exclusions and profile policy are unchanged.
- **Search backend:** resolved locally. `antifox-searxng.service` runs a
  SearXNG container on host port 8080 with JSON enabled, and all six databases
  use `web_search_backend=searxng` with
  `searxng_url=http://169.254.1.2:8080`. Brave/Tavily keys remain an
  alternative. Change it only if you want a different provider.

### Tool inventory diagnostic — 2026-12-13

Checked all 42 declared catalog binaries with `command -v` inside each
container (the same PATH the app uses), then searched the standard
directories and the whole portal filesystem for any missing one.

| Containers | Image | Resolved | Missing |
| --- | --- | ---: | ---: |
| portal, web, recon, reporting | `antifox-worker-web:tools-net` | 31 | 11 |
| windows | `antifox-worker-windows:net` | 13 | 29 |
| re | `antifox-worker-re:net` | 19 | 23 |

No missing binary exists elsewhere on the portal filesystem, so this is
**not a PATH or lookup bug**: the files are absent from those images. The 11
absent from the web image are `binwalk certipy file gdb ltrace msfconsole nxc
objdump r2 strace upx`, all planned for the `windows` or `re` profiles.
`binutils`/`objdump` is genuinely absent from the portal and four workers and
present at `/usr/bin/objdump` only in the `re` worker. The registry is global
while each image contains one profile, and the portal has no profile. Adding
tools to other images is a provisioning decision, not done here.

### Local verification — 2026-12-13

Working tree based on `ad8dd41`, after the redaction and search preference
changes. PostgreSQL 18 ran on a private Unix socket with TCP disabled.

- [x] `GOFLAGS=-v scripts/verify.sh` exited 0 (`verify: OK`) with
  `ANTIFOX_PG_DSN`, `ANTIFOX_TEST_DSN` and `ANTIFOX_OPT_OUT_TEST_DSN` set to
  separate databases. 236 top-level tests passed, 0 skipped, 0 failed,
  including `TestDuckDuckGoHTTP202IsNotSearchSuccess`.
  `TestSearchOptOutOnUpgrade` preserved the global opt-out and all six agent
  opt-outs. JSON, prefixed preview, history and live activity tests passed.
- [x] `TestSearchPreferencePrivacy` checks that a read failure for any of five
  search preferences blocks external queries, test requests and settings edits
  that include search fields. Restart after restoring database access.
- [x] Go vet, 18 documentation links, signed artifact fixtures (one valid,
  five rejected), three-locale key/placeholder parity and TypeScript passed.
  The separate browser fixture above was not rerun in this suite.
- [ ] **Release signature blocker:** obtain the provenance record for the exact
  release artifact, its detached signature and an independently trusted public
  key from the release authority. Fixture keys cannot authenticate a release.
  The recorded deployment below did not establish release authenticity.

### Previously recorded deployment

- The PostgreSQL cluster and portal state were reset. Worker images and named
  volumes were reused. Local fixture results do not certify the deployed build.
- GitHub release `v2.1.35` (tag `v2.1.35` → `507d6ec`) is complete: 13 assets and
  `qualification-summary.json` with result `pass` for all six platform reports.
- Five releases are retained: `v2.1.35`, `v2.1.33`, `v2.1.32`, `v2.1.31`,
  `v2.1.30`. The `v2.1.29` and `v2.1.34` releases were retired; their Git tags
  are preserved.
- Last recorded deployment: `2428052` on all six nodes from a clean wipe on
  2026-12-13. The runtime and PostgreSQL cluster were recreated, all six
  databases were initialized, and the SearXNG settings were restored.
  Supersedes `97f7833`, `bd87b95`, `00d52ba` and `a971cf3`:
  - portal: `http://127.0.0.1:8787`
  - web: `http://127.0.0.1:8788`
  - recon: `http://127.0.0.1:8789`
  - windows: `http://127.0.0.1:8790`
  - re: `http://127.0.0.1:8791`
  - reporting: `http://127.0.0.1:8792`
- Containers use local images `antifox-worker-web:tools-net`,
  `antifox-worker-re:net` and `antifox-worker-windows:net`, supervised by
  `antifox-local.service` and `antifox-worker@<profile>.service`.
- PostgreSQL 18.7 listens on the Unix socket
  `~/.local/share/antifox-local/socket`, port `15434`. Databases:
  `postgres` (portal), `antifox_worker_test` (web), `antifox_worker_recon`,
  `antifox_worker_windows`, `antifox_worker_re`, `antifox_worker_reporting`.
- Historical inventory before the reset: 84 entries per instance (42 built-in + 42 shell). Every executable in
  `tools.map` is registered, and the nine network utilities
  (`snmpwalk`, `snmpget`, `onesixtyone`, `rpcinfo`, `ntpdate`, `tftp`, `nc`,
  `nslookup`, `dig`) are registered in all six databases.
- Profile entries present: web 27/27, recon 16/16, windows 14/14, re 20/20,
  reporting 0 planned. These historical counts describe inventory only.
  `acceptance.sh` skips some version probes and ignores probe failures.
  Its exit status does not establish execution or functional coverage.

## First-run step

A fresh database is uninitialized. Complete `/setup` on each instance that needs
an administrator. The one-time setup token is printed to that container's log
(`podman logs antifox-portal` / `podman logs antifox-worker-web`). Do not commit
setup tokens or passwords.

## Architecture notes

- The portal and worker are separate AntiFox instances with separate databases.
  There is **no portal→worker task handoff or result delivery**.
- `deploy/worker/tools.map` is the cross-profile provisioning plan (46 entries:
  42 executable + 2 Python libraries + 2 data bundles). `profiles/<name>.txt`
  selects tools per node. `skill-tool.map` has 7 explicit skill→tool
  associations.
- `server/kali_tools.go` is the tool catalog. A test
  (`TestKaliCatalogMatchesWorkerToolMap`) fails when the catalog, `tools.map` or
  a profile reference drift apart. Catalog seeding is keyed by a content
  fingerprint, so added entries appear on upgrade without a version bump.
- `/api/tools` reports `available`, `verification` (`builtin`, `resolved`,
  `missing`, `unverified`), `binary`, `profile` and `in_profile` per entry,
  resolved in that instance's own environment. `resolved` is an
  `exec.LookPath` check: it does not prove execution, and tools with no declared
  binary are `unverified`, not verified.
- In the candidate build, `activity_executables` stores names inferred from
  command text. `/api/tools/usage` reports `basis: inferred_from_command_text`.
  Each name counts at most once per step. A step error can affect multiple
  names. Neither a match nor its absence establishes process execution.
- Activity summary/detail text is redacted on write for named credentials
  (`password=`, `token=`, `api_key=`...), auth headers, `--password`/`sshpass`
  values, known token formats and PEM private keys. Rows written before the
  redaction existed are not rewritten automatically; treat older activity as
  potentially sensitive. A dry run of `go run ./scripts/redact-activity`
  against a copy of the portal database previously flagged 158 of 1,745 rows.
  This predates the current rules. It is neither a confirmed credential count
  nor a current dry run. See [activity privacy](docs/activity-privacy.md).
- `in_profile` is informational today. Execution is not gated by profile.
- Each worker sets `ANTIFOX_NODE_PROFILE=<profile>` and
  `ANTIFOX_PROFILE_DIR=/opt/antifox-deploy/profiles`.
- The worker images add the repository tool bundle, nmap and the shared network
  utilities to the pinned base image. They are local tags, not registry
  artifacts.

## Known gaps

- Portal→worker task handoff and result delivery are not implemented.
- Execution-level verification (running each tool) is not implemented. The
  usage view records inferred invocations, and no Metasploit invocation was
  observed in the recorded history available at the time of writing.
- Profile membership does not block tool execution.
- nmap in the baked image comes from the host package plus copied libraries, not
  a pinned distro package.
- The images are pinned only by local tags; another host must rebuild them.
- No continuous isolation or egress monitoring beyond the nftables allowlist
  and journal checks.
- `docs/inventory-display.md` records the historical inventory limits and
  fresh-deployment counts at an earlier commit.

## Resume next

1. Decide the portal→worker integration. See
   `deploy/worker/INTEGRATION-DECISION.md`; option A (portal calls the worker's
   task API) is recommended.
2. Complete `/setup` on each instance with real administrator credentials.
3. Add execution-level verification if real assurance is required; the
   current inventory only proves registration and executable lookup.
4. Consider enforcing profile membership at task execution instead of only
   displaying it.
5. Rebuild and redeploy the images when the base image or tool bundle changes.

## Reproduce

```bash
# Web export and binary
cd web && npm ci && npm run build:static && cd ..
mkdir -p server/webui/dist server/skillsdist
cp -r web/out/. server/webui/dist/
cp -r skills/. server/skillsdist/ && rm -rf server/skillsdist/report-generation
CGO_ENABLED=0 go build -tags embedui -trimpath -o antifox ./cmd/antifox

# Full suite (URL-style DSN required for DB-backed tests)
ANTIFOX_PG_DSN="$DSN" ANTIFOX_TEST_DSN="$DSN" ANTIFOX_SCANNER_TEST_ALLOW=1 \
  go test -count=1 -p 1 ./...
```

A database backup from the last wipe is at
`/tmp/opencode/antifox-pre-wipe-20261213-020546` (temporary storage; cluster dump
SHA-256 `23a8cca815f0e08753f8cb96403b87999df8c18f5baaad018adea5e850be5d80`).

Browser acceptance is opt-in and needs a disposable database, Playwright core
and a Chromium binary:

```bash
ANTIFOX_DISPOSABLE_TEST_DSN="$DISPOSABLE_DSN" \
ANTIFOX_DISPOSABLE_READER_DSN="$READER_DSN" \
PLAYWRIGHT_PATH=/path/to/node_modules/playwright-core \
TEST_CHROMIUM_PATH=/path/to/chrome ANTIFOX_TEST_ACTUAL_UI=1 \
FIXTURE_SCREENSHOT=/tmp/tools-ui.png \
  go test -tags 'browserintegration embedui' ./server \
    -run TestDisposablePostgresBrowser -count=1 -v
```
