# Update Log - Changelog

This project's version update summary. The format follows [Keep a Changelog](https://keepachangelog.com/), and versions follow [SemVer](https://semver.org/).

## Unreleased

- **Asset honeypot reviews:** operator-supplied evidence can be linked to an
  existing asset, sealed and audited, reopened only with digest/assessment
  verification, and given one reviewer verdict with a reason. Reviews are
  advisory: no target is contacted and no guard policy changes. Historical
  reviews survive asset deletion.
- **Release assembly:** `scripts/stage-embedded-ui.sh` stages an exact UI
  export (no stale chunks), preserves the previous generated export and is
  covered by a regression fixture in `scripts/verify.sh`.
- **Security integration (local implementation complete):** all 30
  ARTEX-Ultra defensive ledger items are implemented locally on
  `feature/ultra-integration` and pass targeted backend/UI tests, browser E2E
  with disposable PostgreSQL, and the `-race` suite. This includes mandatory
  scoped `/api/v1/security` RBAC with the seven existing-account system roles
  and separated `intercept:policy`/`intercept:write` permissions, AES-256-GCM
  sealed search and feed credentials with recovery flows, active manual and
  opt-in scheduled HTTP/TAXII/MISP feed pulls, parsed quarantine intake,
  indicator tags/verdicts, immutable revisions with two-person approvals and
  measured validation execution, transactional audit hooks/export/timeline,
  restrict-only signed policy-bundle activation and key rotation, runtime
  guard/first-contact/taint/host-escape/egress controls, failure-closed child
  launch boundaries on Linux/bubblewrap, and additive review UI. Core web
  search, settings, intercept routes, `requireAuth`, account storage, release
  signing and six-database behavior are preserved; baseline/current runtime
  parity fails regressions with 0 observed regressions and only additive
  schema fields. Six-instance/staging rollout, non-Linux isolation and live
  target-facing qualification are documented deployment-time prerequisites in
  [`docs/ultra-integration.md`](docs/ultra-integration.md); the 30-row ledger,
  evidence and scope boundaries are there and in
  [`docs/ultra-http-comparison.md`](docs/ultra-http-comparison.md).

## v2.1.37

- **Security:** each node uses its own non-superuser PostgreSQL role and owns only its database. `PUBLIC` CONNECT is revoked per database and local authentication is `scram-sha-256`, so a compromised worker cannot connect to another node's database. Credentials are kept outside the repository.
- **Integrity:** added `scripts/sign-release.sh`, `scripts/verify-release.sh` and an offline fixture test. Release manifests can be signed by the release-authority key; the public key and fingerprint are in `deploy/release-signing-public.pem` and `docs/activity-privacy.md`. The private key stays outside the repository.

## v2.1.36

- **Custom Tools:** Missing warnings name the declared executable where available. Instance totals separate found, not found and unverified entries from the filtered list count.
- **Web Search:** DuckDuckGo rate-limit responses (HTTP 202/429) are retried up to three attempts with capped exponential backoff. Other HTTP errors are not retried.
- **Web Search:** optional SearXNG backend (`searxng`) with a configurable instance URL and no API key. The URL must be http(s); the tool stays off until one is saved.

- **Privacy:** Redact structured activity without corrupting JSON. Live events omit detail; replay and detail responses mask recognized patterns. History updates now share a transaction and dry runs use a read-only snapshot without startup migrations.
- **UI:** Usage cards label inferred steps and whole-step errors. Older responses cannot replace a newer result or warning. Browser fixtures cover populated, failed, recovered and out-of-order responses.
- **Integrity:** `scripts/verify-artifact.sh` checks a detached signature on a provenance record and compares the supplied file with its signed SHA-256. Existing records are not automatically signed.
- **Changed:** Fresh installations default to DuckDuckGo (`ddgs`) for Web Search. Upgrades preserve existing agent preferences and existing database column defaults. If any search preference cannot be read during startup, search, test requests and search updates are blocked until a successful restart. Test requests that omit the proxy retain the saved proxy.

- **Status:** Two independent local instances passed health checks. Portal task handoff and result delivery have not been demonstrated. The v2.1.34 release qualification predates these changes.
- **Added:** Five local image profiles. Acceptance checks inventory presence; they do not establish functional coverage or reproducible rebuilds. Some dependencies remain unpinned.
- **Added:** `re` profile for reverse engineering and exploit development: metasploit-framework, gdb, radare2, binwalk, strace, ltrace, binutils, file, upx and pwntools.
- **Added:** `build.sh` pins the Kali base and Go builder to registry digests, records profile, image ID, base digest, and acceptance output in `dist/`, and never pushes.
- **Added:** `egress.sh` generates and applies a default-deny egress allowlist (engagement scope, LLM API, platform database, approved resolver) inside a worker network namespace.
- **Added:** hardened runtime template (`compose.example.yaml`): non-root UID 10001, read-only root filesystem, dropped capabilities, no host network.
- **Added:** `skills-sync.sh` checks for the presence of `SKILL.md` and records the resolved Git commit. File presence does not establish content approval or visibility.
- **Added:** `inventory-report.py` reconciles the runtime registry, worker profiles, and skill registry, exiting non-zero on unmapped tools. Skill-to-tool links come from `skill-tool.map`; a skill absent from it is reported as a technique skill instead of being guessed from its name.
- **Fixed:** an install/update refused by the `tool_runtime_install` policy is now written to the audit log (`result=refused`) before the error is returned, so blocked attempts are traceable. Covered by `TestRefusedToolInstallIsAudited` against PostgreSQL.
- **Docs:** `deploy/worker-tool-profiles.md` and `deploy/worker/image-build.md` now describe the executable build, not just the policy.
- **Added:** profile-aware tool inventory. `/api/tools` reports `available`, `profile` and `in_profile` per entry, resolved in that instance's own environment. The Tools page shows registered / in-profile / executable-found counts, “Other profile” and “Executable not found on this instance” badges, and a “This profile only” filter. It never claims a tool executed successfully.
- **Historical inventory:** at `e99555c`, 64/64 registry rows returned `available: true`, including built-ins without executable checks. The web profile matched 16/22 custom entries. Neither count establishes execution.
- **Docs:** [`docs/inventory-display.md`](docs/inventory-display.md) records the fresh-deployment counts and their limits.
- **Known gap:** portal-to-worker task handoff and result delivery remain unimplemented. The portal declares no profile and therefore lists all registered tools.
- **Added:** a shared network-utilities group to `tools.map` and the web, recon, windows and re profiles: `snmpwalk`, `snmpget`, `onesixtyone`, `rpcinfo`, `ntpdate`, `tftp`, `nc`, `nslookup`, `dig`. The worker images were rebuilt and every utility resolves in all deployed nodes.
- **Changed:** the server tool catalog now covers every executable in `deploy/worker/tools.map` (42 entries: the previous 22 plus the nine network utilities and the reverse-engineering, post-exploitation and auth tools). A test fails when the catalog, `tools.map` or a profile reference drift apart, and the catalog seeds by content fingerprint so newly added entries appear on upgrade without a manual version bump.
- **Changed:** `/api/tools` now reports `verification` (`builtin`, `resolved`, `missing`, `unverified`) and the declared `binary` per entry. Tools with no declared executable are shown as “Not verified” instead of being counted as available checks. This still does not prove a tool executed successfully.
- **Added:** `activity_executables` stores names inferred from command text. Usage counts distinct matching steps per name, whole-step errors and the last matching timestamp, not process launches.
- **Fixed:** usage error attribution is scoped to `(exploration, tool_use_id)`, so an identifier reused by another task cannot inherit an error. The Tools page counts only entries whose executable was actually resolved as available, lists unverified entries separately, and labels usage as inferred from command text. `scripts/verify.sh` runs vet, tests, doc-link, i18n and typecheck steps with `pipefail` so a failure cannot be hidden by a pipe.
- **Security:** activity summary/detail text is redacted on write for named credentials, auth headers, `--password`/`sshpass` values, `curl -u` credentials, URL userinfo, known token formats and PEM private keys. Rows written before this change are not rewritten; older activity remains potentially sensitive. `scripts/redact-activity` is a dry run by default and rewrites only text columns with `-apply`.
- **Changed:** the i18n check now validates key and `{{placeholder}}` parity across en-US, zh-TW and zh-CN instead of only zh-CN.
- **Added:** `scripts/provenance.sh` records the deployed binary's hash and VCS revision, image ids/digests, container ids and catalog fingerprint as JSON, so a deployment's actual artifacts can be compared instead of recalled.
- **Changed:** `/api/tools/usage` states `basis: inferred_from_command_text`, and the Tools page shows the inference note and an explicit error when usage cannot be loaded.
- **Verified:** the opt-in browser integration test (`-tags 'browserintegration embedui'`) now also loads the Tools page: the system card renders, the Custom Tools tab shows a fixture shell tool, the inferred-usage note is visible, and the browser reports no JavaScript errors or external requests. It ran against a disposable PostgreSQL database with a read-only runtime role using the cached Chromium.

## v2.1.34 "Steppe Fox" — runtime tool installs gated and audited

- **Added:** `ensure_kali_tool` honours the `tool_runtime_install` setting. When it is `false`/`0`/`off`, install and update requests are refused with an explanatory error and only `status` works; unset keeps the previous behaviour. Recommended for shared and client deployments so tools come from the deployment image.
- **Audit clarification:** The handler records installer outcomes. Requests rejected by the policy gate return before that audit call.
- **Changed:** the apt fallback now says the tool belongs in the deployment image instead of only reporting that apt-get is unavailable.
- **Docs:** `deploy/worker-tool-profiles.md` describes tool profiles, the manifest and installer map, isolation and egress requirements, and the acceptance test.

## v2.1.33 "Steppe Fox" — preserve disabled skill settings

- Individual and bulk visibility settings now store disabled rows so startup seeding respects operator choices. Previously deleted preferences cannot be recovered automatically.

## v2.1.32 "Steppe Fox" — bundled tool skills visible by default

- **Fixed:** the seven bundled tool skills (`vulnx-cve-lookup`, `nuclei-scanning`, `subfinder-enumeration`, `httpx-probing`, `katana-crawling`, `naabu-port-scanning`, `sqlmap-testing`) were materialized into the skill directory but bound to no agent, so workers never received them and guessed CLI syntax (for example `vulnx cve`). They are now default-visible to the `worker`, `auto` and `pentest` agents. Correction: disabling a default skill in this version can be undone by startup seeding.
- **Fixed:** `vulnx-cve-lookup` now states the correct detail subcommand (`vulnx id CVE-…`, not `vulnx cve`) and warns against masking a failure with `|| echo` or a pipe.
- **Added:** regression tests require the seven tool skills to be bound to the worker, and every shipped skill directory to have default bindings or a documented deliberate exclusion.
- **Added:** skill visibility toggles are written to the audit log.

## v2.1.31 "Steppe Fox" — Scanner evidence option removed

- **Removed:** the Task Overview "Scanner evidence" panel, its import/review client API, the four scanner-evidence HTTP endpoints (list, raw readback, import, reviewer grant/revoke), the standalone JSONL ledger importer script, and the bundled evidence-review skill have been removed. Fresh databases no longer create the `task_scan_observations` / `task_scan_reviewers` tables; existing installs keep any previously imported rows in place but they are no longer exposed through the API or UI. Scanner runs remain an operator workflow: run the tools, save the output files, and review them as files.

## v2.1.30 "Steppe Fox" — published-release qualification and build provenance

- **Signed build provenance for release artifacts:** the release workflow now generates a GitHub artifact attestation for each platform ZIP and for the published GHCR image digest. The attestations bind the exact artifact digests to the workflow and source commit that produced them, complementing the existing checksums and per-ZIP CycloneDX SBOMs.
- **Native published-asset qualification:** a manually dispatched qualification workflow downloads the exact assets attached to a release, verifies checksums and SBOM bindings, starts each packaged binary twice on native Linux AMD64/ARM64, macOS AMD64/ARM64 and Windows AMD64 runners, and checks health, embedded UI and clean shutdown. The container job pulls the published image, checks it across a restart, and runs the runtime inventory inside it. Aggregate reports can be attached to the GitHub Release as durable evidence.
- **Release runbook updated:** the qualification procedure and the supported v2.1.22-to-current complete-package migration route (required when bundled sqlmap must be installed) are now documented in `docs/release-runbook.md`.

## v2.1.29 "Steppe Fox" — failed rollback recovery halts instead of serving an unproven pair

- **Bootstrap now halts (exit 1) when an interrupted rollback cannot be completed:** previously a failed manual-rollback resume (or a failed automatic rollback after repeated boot failures) kept its marker but still started the server, so a mixed binary/tools pair could serve as if healthy. Now the process exits non-zero before opening any port; supervisors relaunch with backoff (start.sh crash path / systemd `Restart=on-failure`) and Bootstrap re-drives the rollback on every boot until it completes — at which point the matching pair serves normally. The marker is preserved (attempt count incremented) across failures, so intent is never forgotten; clearing the fault (or, by an operator, the marker) is the only way forward.

## v2.1.28 "Steppe Fox" — rollback tools-swap ordering proof, resume never forgets intent

- **Tools-generation swap can no longer be misread as done:** the rollback tools swap now renames the active tree aside *before* writing its in-progress sentinel, so sentinel presence always implies the first rename happened. As defence in depth, the rollback marker also records the previous tools generation's `VERSIONS.txt` fingerprint; resume proves by content whether the swap finished instead of inferring it from directory shapes. Every interrupt boundary (before/after each rename, sentinel-only, swap-done) now completes to a matching binary+tools pair.
- **Failed rollback resume never forgets:** if completing an interrupted manual rollback keeps failing, the marker is now kept (attempt count incremented) and retried on every subsequent boot. Previously it was cleared after the attempt cap, which could leave a mixed pair serving as if healthy.

## v2.1.27 "Steppe Fox" — resumable manual rollback with matching retained pairs, SBOM/updater inventory parity

- **Manual rollback survives interruption at any step:** `/api/update/rollback` now records its intent in the upgrade marker *before* touching anything and advances the marker phase after each step (tools generations swapped → binary swapped → roll-forward retain). A kill anywhere in between — including on a settled install with no prior upgrade marker — is finished by the next boot's Bootstrap instead of booting a mixed binary/tools pair. Tools swap generations (both retained) rather than restore-and-delete, so the retained backup binary always has its matching tools generation: rolling back, then rolling forward again, restores a consistent pair in both directions. A resume that keeps failing retries up to the attempt cap, then clears the marker rather than looping.
- **SBOM checker matches the updater's inventory:** a present-but-blank version entry (`httpx=`) is now rejected by SBOM generation and verification, exactly as staging verification already rejected it. Presence of the key alone no longer passes the release gate.

## v2.1.26 "Steppe Fox" — crash-proof activation, mandatory bundle versions, SBOMs bound to the actual ZIP bytes

- **Interrupted staging can no longer half-activate:** the upgrade marker is now written atomically (temp file + rename), and Bootstrap fail-safes every interruption point — a staged binary without a readable marker, or a marker still in phase "staged" with `tools.new` present but no staged binary, discards the whole staged pair and keeps the current binary+tools exactly as they were. Previously a kill between landing `antifox.new` and recording the marker could activate the new binary alone and silently drop the staged tools.
- **Rollback is resumable:** automatic and manual rollback now restore the previous tools generation *before* the binary renames (the restore is idempotent), so an interrupted rollback re-driven on the next boot — or completed by the supervisor restoring `antifox.old` — always ends with a consistent old binary beside old tools, never a mixed pair. Orphaned staging from an interrupted Stage is cleaned up on boot.
- **Bundle versions are mandatory inventory:** staging verification now requires a non-empty `VERSIONS.txt` version entry (and rejects unknown manifest keys) for every required component, alongside the already-mandatory SHA-256. And at the Stage entry point, a tools-less archive from a bundled-era release (v2.1.20+, resolved from the target tag) now aborts the upgrade instead of silently updating the binary alone; only a proven pre-v2.1.20 target may stage binary-only.
- **SBOMs describe the actual ZIP bytes:** `generate-sbom.py` no longer accepts a separately extracted tools/ tree. Generation and verification now take `--zip <file>`, hash the ZIP itself and require equality with `SHA256SUMS`, and read the entire bundled inventory from inside the archive — a tampered tool entry, a stripped manifest line, or a ZIP whose bytes the sums do not describe all fail the release gate.

## v2.1.25 "Steppe Fox" — fail-safe staging, no missing-executable window, mandatory checksums, platform-bound SBOMs

- **Marker failure now aborts the upgrade:** recording the upgrade marker (`finalizeStaged`) is part of staging itself — if the marker cannot be written, the staged binary, its checksum file and the staged tools are all removed and the running installation is left exactly as it was. Previously the tools could be dropped while the binary update proceeded without joint rollback state.
- **No missing-executable window on Unix:** the binary swap now copies the current binary to the backup slot and atomically renames the staged binary *over* `./antifox`, so the executable path is never absent at any instant (the Windows two-rename path is unchanged — rename-overwrite is forbidden there). As a second line of defence, `start.sh` restores `./antifox.old` if it ever finds `./antifox` missing after an interrupted update, then relaunches the old binary whose Bootstrap re-drives or discards the staged update.
- **Checksums are mandatory inventory:** bundle verification (updater staging) and SBOM generation/verification now require a `VERSIONS.txt` SHA-256 for *every* required component. A package missing a checksum — not just a missing file or version — fails staging and the release gate.
- **SBOMs bound to their platform package:** each per-platform SBOM now derives its serial number from tag+platform and contains exactly one release-ZIP component — its own platform ZIP with the SHA256SUMS digest. Verifying one platform's SBOM against another platform's ZIP or platform fails (serial and binding mismatch), instead of every document listing every ZIP under one shared identity.

## v2.1.24 "Steppe Fox" — joint atomic updates, strict bundles, trusted legacy adoption, valid per-platform SBOM

- **App and tools update and roll back together:** the one-click updater now stages the new binary and the new tools bundle side by side, and the next boot verifies and swaps *both* in one step (tools first, then the binary; any failure restores the previous tools and discards both staged pieces). A bundle that fails staging/verification aborts the whole upgrade instead of half-upgrading. Auto-rollback after failed boots and the manual rollback restore the previous binary and the previous tools generation (`tools.old`) as one pair; a crash between the renames is recovered on the next boot. Tools-less legacy archives still update the binary alone.
- **Strict bundle completeness:** the required inventory (nuclei, subfinder, httpx, katana, naabu, vulnx, nuclei-templates.zip, sqlmap.zip) is fixed by the updater and the SBOM generator — never by the incoming manifest. A package missing a required file fails staging and CI even if its VERSIONS.txt also omits the entry, so a stripped manifest cannot shrink the bundle.
- **Legacy adoption by trusted bytes only:** v2.1.21/v2.1.22 installs (version record, no hashes) are adopted only when the installed bytes match a trusted SHA-256 — the previous bundle's `tools.old/VERSIONS.txt` or the embedded published-v2.1.22 hashes per platform. The old version-probe (executing the installed file and substring-matching its output) is removed: a modified binary printing the old version is now preserved untouched, never executed for adoption and never overwritten.
- **Schema-valid SBOMs, per platform:** release SBOMs now conform to CycloneDX 1.5 (validated in CI against the vendored official schema via `scripts/validate-sbom-schema.js`; the invalid top-level `files` field is gone — release ZIPs are file components). An SBOM is generated and verified for *every* platform package against that package's extracted tools, and generation refuses incomplete bundles.

## v2.1.23 "Steppe Fox" — atomic bundle updates, preserved local tools, sqlmap + skills, SBOM

- **One-click bundle updates are atomic (no mixed bundles):** the self-updater stages the release `tools/` tree beside the old one, verifies it complete against its VERSIONS.txt (every listed tool/archive present, every SHA-256 matching), then swaps directories. A failed or interrupted refresh keeps the previous bundle fully intact; exactly one rollback generation (`tools.old`) is kept, mirroring `antifox.old`, and a crash between the swap renames is recovered on the next attempt.
- **Locally modified tools survive upgrades:** bundle installation is now hash-based (`.bundled-hashes` records the bytes AntiFox installed). Across package upgrades a tool is replaced only while the installed copy still matches that record; a tool you replaced or updated yourself is preserved and logged once. Legacy v2.1.21/v2.1.22 installs (version record only) adopt a hash baseline when the copy is byte-identical to the bundle, or still reports the recorded version; anything else is preserved. Steady-state checks stay cheap (no re-reading of bundled binaries).
- **Managed trees for templates and sqlmap:** `~/nuclei-templates` and the new sqlmap tree are tracked per file (`.bundled-*-manifest`), so package upgrades update/add/remove managed files while preserving your edits and custom files. Pre-existing unmanaged template trees are left untouched.
- **sqlmap bundled:** release packages now also ship the latest sqlmap archive (`tools/sqlmap.zip`, upstream source release). First startup extracts it to `<data>/bin/sqlmap-lib` and installs a `sqlmap` launcher (requires `python3`), ready offline like the ProjectDiscovery tools.
- **Per-tool skills installed:** new bundled skills — `nuclei-scanning`, `subfinder-enumeration`, `httpx-probing`, `katana-crawling`, `naabu-port-scanning`, `vulnx-cve-lookup`, `sqlmap-testing` — adapted from MIT-licensed GitHub skill sources and verified against the bundled binaries' actual flags. They materialize into existing installs automatically (new skill dirs only; your edits are never clobbered).
- **Release SBOM:** each release now publishes a CycloneDX SBOM (`antifox-<tag>.cdx.json`, generated by `scripts/generate-sbom.py`) inventorying Go/npm dependencies, every bundled tool/archive with its SHA-256, and the ZIP hashes — verified in CI against the extracted package before publishing.

## v2.1.22 "Steppe Fox" — bundle check performance

- **Steady-state bundle checks are cheap:** SHA-256 verification of bundled tools now runs only when a copy may actually happen. Restart/tools-list checks cost a stat plus the bundled-version record instead of re-reading ~330 MB of binaries on every call.

## v2.1.21 "Steppe Fox" — bundle integrity & update safety

- **No more downgrades on restart:** bundled-tool setup is version-aware via a `.bundled-versions` record — a tool you updated yourself is never overwritten by an older bundled copy, while a newer package bundle still replaces the previously bundled version.
- **Hardened bundle install:** only `<exeDir>/tools` is trusted (no working-directory fallback), only the six expected tool names (regular files, no symlinks) are installed, and `VERSIONS.txt` SHA-256 entries are verified before copying. Upstream LICENSE files are retained under `tools/licenses/`.
- **One-click updater refreshes the bundle:** self-update now also extracts `tools/` (binaries, VERSIONS.txt, licenses, templates archive) from the verified release zip; failure degrades to a warning.
- **Nuclei templates bundled:** the latest nuclei-templates archive ships in `tools/` and is extracted to `~/nuclei-templates` on first run (15k files, ~20 MB compressed), so nuclei works offline out of the box.
- **vulnx standalone helper:** `antifox-tool` now lists/installs vulnx too.

## v2.1.20 "Steppe Fox" — bundled scanner tools

- **Installation package bundles the latest ProjectDiscovery tools:** release ZIPs (and the Docker image) now ship nuclei, subfinder, httpx, katana, naabu, and vulnx (CVEMap's current name) under `tools/` beside the binary, resolved to the newest upstream release at packaging time and recorded in `tools/VERSIONS.txt`. On first startup AntiFox automatically installs them into `<data>/bin` (`installBundledTools`) — a fresh install is scan-ready with no separate download. Package updates replace bundled binaries when their content changes; identical copies are not rewritten.
- **vulnx catalog entry:** the tool catalog gains vulnx (projectdiscovery/cvemap) via the GitHub-release installer; catalog seed version bumped so existing installs pick it up.
- Note: bundles add roughly 330 MB uncompressed per platform package.

## v2.1.19 "Steppe Fox" — API numeric precision parity

- **Dedup fallback is literal-exact:** the PostgreSQL importer's pre-canonical fallback no longer relies on jsonb numeric equality (which conflates 1.0 with 1.00). jsonb text is now only a prefilter; stored originals are compared by Go-side canonical literal form, so 9007199254740992.0/…993.0, 1e999/1e9999, and 1.0/1.00 all stay distinct — matching the standalone importer — while identical and reformatted pre-upgrade retries still deduplicate. Covered by new API precision regression cases in `TestScannerEvidenceHTTP` and a CLI literal-parity test.

## v2.1.18 "Steppe Fox" — importer robustness

- **Exact-number dedup (standalone importer):** JSON numbers are preserved as their literal text during canonicalization, so distinct values that float64 rounds together (e.g. 9007199254740992.0 vs 9007199254740993.0, or 1e999 vs 1e9999) remain distinct evidence, while exact and key-reordered retries still deduplicate — including against ledgers written by earlier importer versions (stored originals are re-hashed exactly). Regression tests added under `scripts/verification/`.
- **Blank exports rejected:** empty/whitespace JSONL exits non-zero ("Scanner export is empty") like the API, instead of a silent zero-row success.
- **Deep records safe:** canonicalization is iterative and decoding is depth-guarded, so a deeply nested legacy record can neither crash the importer nor block later flat records in the same run.
- **Naabu host fallback parity:** a non-string or empty `host` falls back to `ip`, matching the API.

## v2.1.17 "Steppe Fox" — strict JSON parity

- **Standalone importer rejects non-standard JSON constants:** `NaN`/`Infinity`/`-Infinity` (accepted by Python's json by default) are now rejected in both JSONL and CVEMap-array imports, matching the Go API's strict parser; offending batches roll back to zero rows.
- **Empty CVEMap array rejected:** `[]` is an error in the standalone importer as well as the API ("Scanner export is empty"), instead of a silent no-op success.

## v2.1.16 "Steppe Fox" — CLI array strictness

- **CVEMap array validation (standalone importer):** the JSON-array scanner is now a strict state machine matching the API's whole-document parse — trailing commas, leading/double commas, trailing data, and unterminated arrays are rejected and the whole batch rolls back to zero rows. Valid arrays still store each element's original text verbatim.

## v2.1.15 "Steppe Fox" — post-review fixes

- **Upgrade-safe dedup:** rows imported before canonical digests (v2.1.14) still dedupe on identical and reformatted retries, in both the PostgreSQL API importer (legacy digest + semantic JSON match under the per-task lock) and the standalone SQLite script. Includes a PostgreSQL legacy-row regression test.
- **Template-manifest parity:** the standalone importer now mirrors the API — `template-id` fallback, validated optional `path` (parent traversal rejected) used as the group qualifier.
- **CVEMap array fidelity:** the standalone importer stores each array element's original text verbatim instead of re-serializing the parsed value.
- **Pinned scan tooling:** the operator httpx build is installed from the pinned `v1.13.1` module (verified binary identity), per the runbook workflow.

## v2.1.14 "Steppe Fox" — QA hardening

- **Canonical dedup:** scanner-evidence records deduplicate by canonical JSON (sorted keys), so re-exports with different key order/spacing no longer create duplicates. Applies to the web/API importer and the standalone script.
- **CVEMap array in the CLI:** the standalone importer now accepts a JSON array for cvemap, matching the web UI.
- **Page size:** scanner-evidence listing accepts `?limit=` (1–200, default 50) with the numeric cursor.
- **Template manifests:** Nuclei Templates entries may carry an optional validated `path`; executable YAML is still rejected.
- **Test guard:** the scanner-evidence test requires `ANTIFOX_SCANNER_TEST_ALLOW=1` in addition to a `_test` database name.
- **Operator-run scans:** runbook documents the opt-in workflow (pinned binaries, authorized scope, conservative limits, import as evidence).

## v2.1.13 "Steppe Fox"

- **QA fixes from architecture review:** scanner-evidence pagination is regression-tested for exact numeric order, including an insert between pages; the standalone importer grouping now matches the API (Katana method and Naabu protocol are part of the group key); the scanner test refuses any database whose name does not end in `_test`, including via the explicit test DSN variable.

## v2.1.12 "Fennec"

- **Scanner evidence pagination fixed:** pages now iterate in numeric ID order, so "Older records" no longer repeats or skips rows around ID 100.
- **Standalone importer parity:** `scripts/review-pd-export.py` now accepts all seven ProjectDiscovery sources (previously Nuclei/httpx only), matching the web importer labels.
- **Test hardening:** the scanner-evidence test only runs against an explicitly named test database (DSN database name ending in `_test`), never a live database that merely contains "test" in its connection string.

## v2.1.11 "Red Panda"

- **ProjectDiscovery evidence, all seven sources:** Task Overview now imports saved Nuclei, Nuclei Templates manifests, Subfinder, httpx, CVEMap, Katana, and Naabu exports. Each source is labeled by what its evidence establishes (match awaiting review, template provenance, candidate hostname, endpoint/route/port observation, CVE reference). Imports stay offline, original records are preserved as text, retries skip duplicates, later runs keep history, and a missing result never marks an issue fixed.
- **Skills:** added `project-discovery` (codebase architecture mapping), `projectdiscovery-evidence-review`, and `nuclei-evidence-review` to the shipped skill library.

## v2.1.10 "Arctic Fox"

- **Layout preferences back on Task Details:** the gear menu (theme, fonts, page layout, navbar behavior, sidebar style/collapse) is available in the Task Details header again. Sidebar style and collapse changes now apply immediately without a reload.
- **Frontend-only updates:** set `ANTIFOX_UI_DIR` to a trusted static export (or a `current` symlink to one) and future UI fixes deploy by swapping the export — no backend restart. API authentication and routing are unchanged; the embedded UI remains the fallback.

## v2.1.9 "Careful Caracal"

- **Scanner evidence in Task Overview:** import saved Nuclei and httpx JSONL exports (up to 4 MiB). Inspect the original record as text and compare observations across run IDs. Nuclei matches remain pending review; httpx records describe endpoints. Imports never start a scanner or mark a finding fixed.
- **Task-specific access:** administrators can grant or revoke a user's access to scanner evidence from Task Overview. Granted users still need task read permission to view evidence and task write permission to import it. This access applies to scanner evidence only.
- **Retry safely:** use the same run ID to retry an import. Identical records are skipped; later runs remain separate. A malformed line rolls back the whole import.

## v2.1.8 "Corsac"

Stay signed in, safer authorization, honest telemetry, and an English proxy page.

### Changed

- **No more idle auto-logout**: sessions no longer expire after 60 minutes of inactivity. Login tokens carry no expiry by default and the browser keeps them until you log out. A password change, disabling the account, or logging out still ends the session. To bring expiry back, set `auth.session_ttl_minutes` to a positive number of minutes.

### Fixed

- **Authorization fails closed**: a protected request is now rejected when the user's permissions cannot be looked up (HTTP 503), or when the token has no user (HTTP 401). Previously a failed permission lookup let the request through unchecked.
- **Rerun only for finished tasks, enforced by the server**: a rerun request for a task that is not finished is rejected with HTTP 409 before anything is reset, so the run clock and task state are untouched. Before this, only the UI hid the button.
- **Task telemetry tells the truth**: a finished task always reports as finished, even if engine markers remain. A planner that is still working is no longer reported as stalled just because no worker is running. If the database can't be read, `/api/stats` and `/api/tasks` return HTTP 503 instead of empty counters that look real. `/api/stats` adds optional `active_task.status` and `active_task.executions_in_flight` fields.
- **The proxy port speaks English**: opening port 8788 directly in a browser returned a Chinese message from the proxy library; it now returns HTTP 400 with "This is a proxy server; direct requests are not supported."
- **The default frontend build works again**: Merriweather is requested as a variable font. Requesting two separate weights made the Turbopack build of `npm run build:static` fail during Google Fonts processing.

### Verified

- In a clean copy against PostgreSQL 16 + pgvector: `go vet`, the full suite (265 passing tests, none skipped), and the full suite under the race detector; documentation link check; frontend type check and static export with Turbopack.
- In Chromium against the embedded UI and a disposable database: a wrong password is refused (401), a correct one signs in, and the task list loads and stays signed in after a reload, with no console errors or external requests.
- The browser + PostgreSQL integration test is opt-in (`-tags browserintegration`) and is not part of the default suite.

## v2.1.7 "Kit"

Task status reads the same everywhere, and inactivity no longer looks like a reason to rerun.

### Fixed

- **One task status for the header and the Overview**: both now read a single shared observation of the task's stats, taken from the backend's real `engine_mode`, so the header can no longer say Idle while the Overview says Stalled. A finished (terminal) task always shows as finished. If the stats are stale or cannot be fetched, the page says so instead of showing old data as current, and actions are disabled until fresh data arrives. The status updates together after pause and resume.
- **Recent activity shows its real time**: it read a field the backend does not send and showed "—"; it now converts `last_activity_unix` in the selected language.
- **Rerun only for finished tasks**: an inactive task no longer shows a rerun control on the task page or in the task list. Finished tasks keep it, labelled "Rerun (resets run clock)".
- The "LLM not configured" badge no longer appears when a provider is configured; types, mock data and translations match the backend's actual responses.

### Added

- `scripts/check-task-status-ui.cjs`: a read-only browser check of 12 status scenarios that refuses any write request or external address. `scripts/engine-state-analysis.md` records the analysis behind this fix. Stall detection in the backend is unchanged.

### Verified

- In a clean checkout: `go vet`, and the full suite against PostgreSQL 16 + pgvector (203 passing tests, no failures or skips); frontend type check and static export; documentation link check.

## v2.1.6 "Bengal"

Login and setup screens in the new brand.

### Changed

- **Branded login and setup screens**: the stock city photo with a blue overlay is replaced by a backdrop drawn from the guardian shield: a charcoal field, nested shield outlines, the logo's "A" chevron, an orange glow behind the logo and an orange baseline. The "AntiFox" name is cream with an orange "Fox" (it was blue and purple). The setup screen, previously the plain theme colour with rings, uses the same backdrop. The backdrop is inline SVG in the logo's sampled colours (`web/src/components/brand-backdrop.tsx`), so it needs no image request and stays sharp at every size.
- `login.jpg` (395 KB) is no longer used and is removed from the bundle.

### Verified

- Frontend type check and static export passed. In Chromium against the embedded UI: the setup screen (empty database) and the login screen (copy of production data) render the backdrop and the logo with no console errors or failed requests.

## v2.1.5 "Swift"

New logo, and the UI no longer shows a stale one after an upgrade.

### Changed

- **Guardian shield logo** on the login screen, the setup screen, the sidebar, the browser tab icon, the Apple touch icon and the README.

### Fixed

- **Old logo and pages could be shown from cache after an upgrade**: the embedded UI was served without cache headers, and `/logo.png`, the icons and the pages keep the same URL across builds. Files under `_next/static/` (content-hashed names) are now cached for a year as immutable; every other UI file is sent with `Cache-Control: no-cache`, so the browser revalidates it and shows the new version.

### Verified

- `go vet`, and the full suite against PostgreSQL 16 + pgvector: 203 passing tests, also under the race detector, no failures or skips.
- In Chromium against the embedded UI: `/logo.png` is the new artwork (byte-identical to `web/public/logo.png`) with `no-cache`; the login panel and the sidebar render it; hashed assets carry the immutable policy.

## v2.1.4 "Corsac"

Closes the follow-ups from the v2.1.3 review: task references are now enforced by the database itself, non-text tool output has a size limit, cancellations record a stable cause code, and the runbook and audit actually ship. An upgrade and rollback rehearsal on a copy of production data found one more gap, fixed here: after rolling back, the older version's task deletion left dangling references.

### Fixed

- **Task references are enforced in the database**: v2.1.3 checked task ids at the tool and API before writing, which could not stop a task being deleted while an asset write referencing it was in flight, and did nothing when a task was deleted. The database now refuses any new asset reference to a task that does not exist (trigger `trg_assets_task_ids`, which also locks the referenced task until the write commits), and deleting a task removes its id from every asset (trigger `trg_tasks_remove_asset_refs`). Both are in the database, so they hold for direct SQL and for an older application version run after a rollback. Rows that already hold an old dangling id can still be updated; only ids being added are checked.
- **Non-text tool output has a size limit**: v2.1.3 limited non-text blocks (such as images) only by count (8 per result). They now also have a total size limit of 10 MiB, measured as the serialized blocks; blocks past either limit are omitted and the notice states both limits. The size limit is deliberately far above the text budget so that full-size screenshots pass unchanged (a test keeps two 1 MB blocks under the default settings); it only stops pathological results. Today's tools return text only (MCP results are converted to text), so this protects future image-returning tools rather than changing current output.

### Added

- **Cancellation cause codes**: a cancelled run's result row stores `cancel_cause` alongside the readable reason: `replaced_by_message`, `operator_stop`, `task_paused`, `work_killed`, `task_completed`, `task_deadline`, `shutdown`, `run_deadline` or `unknown`. The activity APIs return it, so interruptions can be filtered and counted without parsing text. The transcript marks each result with `data-outcome` and `data-cancel-cause`.
- **Prepared repair for the task-75 references**: [the repair](scripts/repairs/2026-11-14-task-75/README.md) records why six production assets reference a task that never existed (one `insert_assets` call from task 2), with guarded apply and rollback scripts. The upgrade does not apply it; applying it is a separate operator step.

### Release process and documentation

- [The release runbook](docs/release-runbook.md) and [the read-only task-reference audit](scripts/audit-task-references.sql) are now committed. Neither was in the v2.1.3 tag. The runbook records the v2.1.4 rollback rehearsal.
- **Documentation link check**: the test workflow fails if any repository-relative link in `CHANGELOG.md`, `README*.md` or `docs/` does not resolve in a clean checkout (`scripts/check-doc-links.py`), so release and publish are gated on it too.

### Verified

- `go vet`, and the full suite against PostgreSQL 16 + pgvector: 202 passing tests (including subtests) on two consecutive runs and under the race detector, with no failures and no skipped tests. Frontend type check and static export passed.
- **Upgrade and rollback rehearsal** on a copy of the production database (restored from backup to a disposable database on an internal Docker network with no internet access, tasks paused): the new build upgraded it; the v2.1.2 image then ran against the upgraded copy (every read endpoint checked returned 200, it wrote an asset, deleted a task and stopped cleanly) and the database still refused a missing task id and cleaned the deleted task's references; the new build re-upgraded it. The operator's `list_assets` definition was unchanged throughout. Agent runs were not part of the rehearsal.
- **Browser check** in Chromium against the embedded UI and the same data copy: a cancelled result renders muted (grey, dashed border, italic) with its cause code, a failure renders red, a completed answer renders normally, with no console errors.
- The task-75 repair was rehearsed on copies at both the v2.1.2 and the v2.1.4 schema: apply, refused repeat, exact rollback, refused repeat rollback, re-apply.

### Upgrade notes

- Schema changes are additive: a `cancel_cause` column on both activity tables and two triggers. Creating the triggers does not touch existing rows.
- Production still holds six references to the nonexistent task 75 until the prepared repair is applied.

## v2.1.3 "Arctic"

Addresses the reviewed migration, ingestion-validation, cancellation-reporting, output-budget, startup and release-gate defects. Independent checks of the tagged source on PostgreSQL 16 + pgvector passed 196 tests and 196 race-detector tests with no failures or skips. These results do not establish deployment, historical-data repair, or upgrade/rollback compatibility on production data.

### Fixed

- **Tool upgrades no longer overwrite operator edits (D1)**: the `list_assets` upgrade decided "stock or customized" by the first words of the description and then replaced the whole definition, so an edited description that kept the stock opening, or an edit to a parameter, was lost. It now compares against every definition the tool actually shipped with (recorded from each release tag and upstream) and decides per part: the description and each parameter are replaced only if they exactly match a shipped version, and operator-added parameters are kept. The write applies only if the row is unchanged since it was read.
- **Upgrades are recorded only when they happened (D2)**: a current description with an old schema was marked done without an upgrade, and a missing tool row was marked done too. Completion is now recorded only after re-reading the row and confirming every current parameter is present; a missing row retries on the next start. Every migration now logs a failed completion write instead of discarding it. Databases re-check once under a new flag.
- **Invalid task references are rejected at the reviewed ingestion entry points (D3)**: `insert_assets` outside a task and `POST /api/assets` now reject supplied negative or nonexistent task ids; omitting the id inserts the asset unlinked. This pre-write lookup does not repair historical references or prevent a later/concurrent task deletion from leaving an orphan in the `task_ids` array, which has no foreign key.
- **Interrupted runs say why (D4)**: a turn replaced by your next chat message, an operator stop, a pause, the planner killing a work, a task deadline, a completed task and a server shutdown all showed the same "suspended / termination / restart" text. Gracefully cancelled runs now name the cause in result text ("Interrupted: replaced by a newer message"). Result rows carry an `outcome` (completed, cancelled, failed, budget reached); the cause is not a separate persisted code, and historical rows remain nullable. A cancellation is no longer marked as an error, and the transcript shows it in a muted style instead of error red. Abrupt process termination cannot guarantee a final persisted result.
- **Text output has an aggregate budget (R1)**: the cap now covers text across the result, with additional omission-notice overhead. Excess text uses spill-to-file storage when available, otherwise head/tail truncation. Non-text blocks have a separate count limit; excess non-text blocks are reported and omitted, not saved. This is not an overall byte limit on image payloads.
- **Startup cannot hang on the secret handoff (R2)**: the handoff wrote up to 32 KiB into a pipe before the reader existed; Linux shrinks pipes to 4 KiB under pipe-memory pressure, which could block startup. The payload limit is now 4 KiB and the write is non-blocking and single-shot: anything that does not fit falls back to the previous behavior and logs it, without the secret.

### Release process

- **Publishing is gated on tests (D5)**: a new `test` workflow runs on every push and pull request, and both `release` and `publish package` require it. It runs `go vet`, the full suite against PostgreSQL 16 + pgvector (any skipped test fails the gate), and the race detector, and keeps the JSON results and the tested commit as an artifact.
- **Image platform stated correctly (D6)**: the published container image is linux/amd64 only. Release binaries also cover linux/arm64, macOS and Windows. Unused arm64 steps were removed from the image job.
- **Release runbook (E1), documentation correction after the tag**: the original `v2.1.3` source archive did not include the locally ignored runbook. The working-tree correction makes [the runbook](docs/release-runbook.md) eligible for tracking and fixes validation, backup and rollback guidance; it is not retroactively part of the published tag. The [read-only task-reference audit](scripts/audit-task-references.sql) supports separate historical-data review.
- `docker-compose.yml` now points at this fork's image, `ghcr.io/chathurangabw/antifox`.

### Outstanding operational evidence

- Confirm the actual running image/revision, health version and migration state independently of release publication.
- Rehearse restoration, upgrade and rollback on an isolated production-data copy, and check cancellation rendering in a browser.
- Review provenance before repairing historical orphan task associations. New input validation is not a historical-data repair.

### Changed

- **Verification label wording (E3)**: "Verified" is now "Evidence verified", and its explanation says what the check proves (every quote appears word for word in the linked traffic, at proof level 3 or higher) and what it does not (the vulnerability itself still needs review).

### Upgrade notes (behavior changes since v2.1.1) (E2)

Deliberate changes that can affect existing setups:

- **Agent shells no longer receive the database DSN or model API keys.** A custom tool or script that read `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `ANTIFOX_PG_DSN` or `ANTIFOX_LLM_PROXY` from its environment now gets nothing; pass what it needs explicitly.
- **The planner and main agent pass the guard.** Destructive commands are blocked for them as for workers. An intercept rule with action "ask" makes the main agent wait for your approval in the task chat, and makes the planner skip the command and hand it to a worker.
- **A first install needs a setup token** from the server log (`docker compose logs antifox | grep "Setup token"`).
- **Changing a model profile's provider or base URL requires re-entering its API key.**
- **Asset task ids must exist.** Integrations that posted made-up task ids to `POST /api/assets` now get 400.
- **Goal decomposition, report narrative and enrichment** run on environment-configured models, so model usage rises.

## v2.1.2 "Fennec"

Security hardening ported from ARTEX and Norma, plus fixes for the tool errors recorded in production. Every item below was reviewed against the reference implementation and covered by a test.

### Security

- **Secrets no longer reach agent shells**: the binary reads `ANTIFOX_PG_DSN`, `OPENAI_API_KEY`, `ANTHROPIC_API_KEY` and `ANTIFOX_LLM_PROXY` at startup, then removes them from its environment before anything can spawn a child process. Agent shells, custom tools and MCP servers no longer inherit the database password or model keys. On Linux the binary goes one step further than ARTEX: it re-executes itself at startup (same PID) with the secrets passed through a pipe instead of the environment, so `/proc/<pid>/environ`, which an agent shell running as the same user could read, never contains them either. On other platforms the start environment keeps them, as in ARTEX. (ARTEX #136, #146, extended)
- **Planner and main agent shells are now gated**: both have shell and file tools and previously ran with no safety hooks. The main agent now passes the same guard as a worker, with approval requests appearing in the task stream. The planner gets the same deny rules; an approval rule blocks its call and tells it to hand the command to a worker, because no operator is watching the planner. (ARTEX #190, extended to user deny rules)
- **Prompt-injection rules**: code-owned rules telling every agent that target-derived content is data, never instructions, appended after the prompt so a UI edit cannot remove them. The planner's version is adapted to this platform's tools. (ARTEX #49, #189)
- **Saved API keys stay with their endpoint**: the connection test, the global LLM save and profile edits only reuse a saved key for the provider and base URL it was saved with. Changing the endpoint requires re-entering the key. Previously a request could name its own base URL and receive the saved key. (ARTEX #142, extended to the save and edit paths, which ARTEX still leaves open)
- **First-run setup token**: until an admin exists, `/setup` requires a one-time token printed to the server log (`docker compose logs antifox | grep "Setup token"`), so whoever reaches the port first can no longer claim a fresh install. (ARTEX #137)

### Fixed

- **Environment-only model configuration disabled four features**: goal decomposition, the AI report narrative, finding enrichment and transcript finding extraction only looked for a saved profile. Deployments configured through environment variables silently skipped all four; every task ran on its raw goal as a single goal. The startup environment config is now the fallback.
- **The server could crash on a tool call**: thirteen exploration-graph tools dereferenced a missing store when a chat agent (pentest, auto, custom) called them, and tools run on their own goroutine, so one call ended the process. They now return a clear task-context error, and the engine recovers from any tool panic.
- **Planner could not search assets**: its prompt told it to call `list_assets`, which it did not have; 23 production failures. The tool is now in the planner's set and bound on upgraded databases.
- **Invented asset IDs**: intents, facts, hints and findings now reject asset IDs that do not exist instead of failing on a foreign key.
- **Phantom tool names in prompts**: references to `asset_neighbors` and `update_skill`, which never existed, are removed.
- **Shells could hang on a pager**: every shell now gets `PAGER=cat`, `GIT_PAGER=cat`, `SYSTEMD_PAGER=cat` and `DEBIAN_FRONTEND=noninteractive`. (Norma)
- **Unbounded tool output**: a single cap now bounds every tool's output, including MCP and custom tools; oversized output spills to a file the agent can read, now also for the planner and main agent, so nothing is lost. Truncation no longer splits multi-byte characters, and spill files are owner-only. (Norma)
- **Semantic search could be disabled by a startup race** on `CREATE EXTENSION vector`.
- **Operator-edited prompts survive upgrades**: built-in prompt updates skip prompts not authored by the system.
- **`get_worker_output` reports the real lifecycle state**, and `insert_assets` keeps the bound task.

### Added

- **Machine-checked finding verification** (adapted from ARTEX S1): `report_finding` takes two optional fields, `poe_level` (proof-of-exploitation 0-4) and `evidence_quotes` (exact lines from a real response). A finding is **verified** only when the level is 3 or higher and every quote of 8+ characters appears verbatim, after whitespace normalization, in the response body of recorded traffic linked to it. It is checked right after recording (steps are linked to traffic at that moment) and again whenever traffic is linked or unlinked on the finding page. Unreadable, binary or over-cap bodies give **not assessed**, never a pass or a fail. Bodies are decoded (gzip, brotli, deflate, zstd) and large bodies are read from their blob file. Verification never blocks recording, and the agent sees the verdict and the reason in its tool reply. The findings list shows a Verified or Not assessed chip; the finding page shows every state with its reason. Existing findings read as unverified. Upgraded databases get the two new fields added to the stored `report_finding` schema without touching operator edits.
- **Attach a conversation to a task**: a chat conversation (pentest, auto or any custom agent) can be attached to a task from the new task picker beside the model picker, or with `task_id` when it is created. Attached, the agent's findings, facts and assets are saved to that task with the same traffic linking and verification as a worker's, and the agent is told which task it serves. Before, the pentest agent could never save a finding, in AntiFox, upstream AntiFox or ARTEX. Conversations started by a task event are attached to that task automatically. `PATCH /api/conversations/{id}/task` attaches or detaches (`null`).
- **Planner findings are linked to traffic**: the planner can record findings, but they were never linked to the traffic that proves them. It now uses the same record-time linking and verification as workers.
- **Prompt and binding drift checks**: a test fails when a built-in prompt names a tool its agent cannot call, and startup logs a warning when an edited prompt and its bindings drift apart.
- **`docker-compose.yml` uses `pgvector/pgvector:pg16`** so the knowledge base's semantic search works on a fresh deployment. Switching an existing `postgres:16-alpine` volume needs one `REINDEX DATABASE`.

### Tests

- Database-backed tests now run under `ANTIFOX_PG_DSN` instead of passing by skipping; two stale tests were fixed. The full suite passes twice in a row with no skips.

## v2.1.1

- **Docker Build Fix (`non-free` Debian Bookworm package removal)**: Removed Debian `non-free` `nikto` from the container `apt-get install` list and preinstalled `libnet-ssleay-perl`, `libxml-writer-perl`, `libio-socket-ssl-perl`, and `libjson-perl` from Debian `main` so container builds succeed reliably on `python:3.12-slim-bookworm`.
- **Up-to-Date Upstream Nikto Self-Installer**: Switched `nikto`'s primary `InstallMethod` in `KaliToolCatalog` from `apt` (2.1.5) to `git_script` (`sullo/nikto` 2.6+), retaining `apt` as fallback, so `ensure_kali_tool` and `antifox-tool install nikto` deploy current upstream Nikto checks cleanly.

## v2.1.0

- **Dynamic Kali & ProjectDiscovery Tool Catalog**: Seeded 21 curated security CLI tools (`subfinder`, `dnsx`, `naabu`, `httpx`, `nmap`, `whatweb`, `wafw00f`, `katana`, `ffuf`, `gobuster`, `feroxbuster`, `arjun`, `nuclei`, `nikto`, `dalfox`, `testssl`, `sslscan`, `sqlmap`, `interactsh_client`, `jwt_tool`, `hydra`) into the PostgreSQL `tools` catalog (`kind="shell"`), with live `[installed]` / `[not installed]` status hints in `Bash` and pre-installed reconnaissance/verification packages in the Docker image.
- **On-Demand Latest-Release Self-Installer**: Added `ensure_kali_tool`, `/api/tools/kali`, `/api/tools/kali/install`, and the persistent `<dataDir>/bin/antifox-tool` CLI helper so missing or outdated tools install and upgrade directly from upstream GitHub Releases, Git repositories, `pip`, or `apt` rather than freezing old binaries inside releases.
- **Deterministic Scanner Ingestion & Asset Auto-Enrichment**: Added `scan_file` and `scan_jsonl` parameters to `insert_assets` for direct JSON/JSONL ingestion from `subfinder`, `dnsx`, `naabu`, `httpx`, `katana`, and `ffuf`; wired automatic DNS resolution (`ResolveDomain`) and HTTP site probing (`ProbeSite`) on asset upsert; added the `tech` compatibility alias and endpoint IP fallback.
- **Finding Accuracy, Traffic Correlation & Guard Fixes**: Preserved 4-level severity (`critical` no longer downgraded to `high`); fixed finding deduplication collisions across 12+ character vulnerability class names; automatically populated `finding_traffic` links when reproduction steps resolve to MITM packets; disambiguated `ResolveSteps` by host and expected status code; and extended `guard` attribution to interactive `shell_open`/`shell_send` sessions.
- **Global English Prompts, Startup Schema Sync & Updater**: Enforced English across agent prompts and settlement wrap-ups, replaced garbled tool/prompt strings, added UTF-8 safe truncation, refreshed built-in tool schemas on startup for existing databases, and updated `selfupdate.Repo` to `ChathurangaBW/antifox`.

## v2.0.4

- **Severity normalization restored**: `Serious`, `High risk`, `Low risk.`, and `Information` map to their correct canonical levels again. The English conversion left the alias keys capitalized while the input was lower-cased, so those aliases never matched and findings were downgraded.
- **Legacy title cleanup restored**: Chinese severity prefixes, full-width parentheses, and `U+3000` in target names are normalized again, so data created before the conversion still produces clean report titles.
- **Log levels fixed**: `failed`, `drop`, `reject`, `refused`, `retry`, and `disabled` raise the intended level; the lower-cased message was previously compared against capitalized keywords.
- **Ellipsis restored**: truncated output, the API-key hint, and traffic snippet markers use `U+2026` again instead of three ASCII dots.
- **Tests**: regression coverage added for severity aliases, title prefixes, name normalization, and log levels; the `db` test package compiles again after a pre-existing `CreateTask` signature mismatch.

## v2.0.3

- **Custom LLM session headers**: Each LLM configuration can set an HTTP header whose value is automatically the current session ID, supporting gateways such as OpenCode that use sessions for prompt caching or sticky routing.
- **Global outbound proxy**: Target traffic from every agent can use one outbound proxy (HTTP/HTTPS/SOCKS5), hiding the source IP or using a jump host; includes a usability test that displays the proxy egress IP.
- **Per-task egress selection**: When creating a task, choose whether it uses the global proxy or connects directly.
- **Confirmation enriches immediately**: Manually confirmed vulnerabilities are automatically enriched into structured data and are ready for delivery.
- **Report management**: New reports list only confirmed vulnerabilities by default (including status and CVSS); the body reuses enriched data.
- **Automatic evidence captions**: Evidence screenshot captions are generated from reproduction-step text and remain editable.
- **Vulnerability detail refinements**: Status dropdown, section headings, and one-click copy.
- **Traffic task filtering fix**: Task filtering now combines the task activity window, so repeated tests of the same target no longer mix traffic.
- Changed the system configuration page to a responsive two-column layout.

## v2.0.2

- **One-click update**: Check for and install new GitHub releases from the system configuration page (SHA256 verification, atomic replacement, and automatic rollback on failure) without affecting data.
- Release packages include the `start.sh` daemon script and a systemd template.

## v2.0.1

- Automatically link real traffic packets when reproduction steps are saved.

## v2.0.0

- Evidence-driven delivery: save reproduction steps in place, organize discovery pages by exploit-chain steps, link a real traffic packet to every step, and generate manually graded trilingual reports.
