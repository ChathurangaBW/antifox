# Reading the Custom Tools count

“Not found on this instance” names the executable the server could not locate
when that name is available. For example, the `binutils` card checks `objdump`,
not every executable in the package. The result does not rule out a copy
elsewhere. An entry without a warning may have no executable to check.
The list never runs a tool to verify that it works.

The tab counts non-system records returned by the current instance. Search
changes the number shown in the list, but not the tab total. A pending first
request shows a loading message. A failed first request shows an error rather
than an empty inventory. Found, not found and unverified totals cover the entire
instance even when search or the profile filter narrows the list.
If a refresh fails, the last successful list remains
visible alongside the error.

## Deployment status — 2026-12-12

**Fresh-install readiness: unverified.** The two saved API responses at
`92dd21d` describe the local environment after manual changes. They are not
evidence of what a new installation provides.

| Snapshot | Unique records | System | Custom | `available: true` |
| --- | ---: | ---: | ---: | ---: |
| Portal (`portal-tools-after.json`) | 64 | 42 | 22 | 64 |
| Worker (`worker-tools.json`) | 64 | 42 | 22 | 64 |

The two sets of registry keys matched exactly, with no duplicates. The 46
entries in the cross-profile plan are a separate count. Neither the 64 flags
nor the matching keys establish execution success: system records and
records without a declared executable can return `true` without a lookup.

The snapshots do not establish offline installation, deployment without
manual changes, or end-to-end result delivery. No execution pass rate can
be calculated from these responses.

### Fresh deployment checks (2026-12-12)

Each check used a new database, a new data directory or volume, and the
`90c9888` binary. Counts are `/api/tools` entries with `available: true`.

| Deployment | Available | Unavailable |
| --- | ---: | ---: |
| Bare binary, no tool bundle | 44 / 64 | 20 |
| Bare binary + repository `bundle/` | 49 / 64 | 15 |
| Pinned worker image + new volume | 58 / 64 | 6 |
| Pinned worker image + repository bundle + nmap | 64 / 64 | 0 |
| Baked image (bundle + nmap), no staging | 64 / 64 | 0 |

The pinned image was missing `dnsx`, `httpx`, `naabu`, `nmap`,
`subfinder` and `vulnx`. Staging the repository bundle closes five of
those; `nmap` needs separate provisioning. With both staged, the isolated
deployment matched the live environment.

A derived image that bakes the bundle and nmap reached the same result with
no staging. A final isolated run at `1b51005` on that image, with
`ANTIFOX_NODE_PROFILE=web`, reported 64/64 executable-found and 16 of the 22
custom entries in profile; the six recon tools were marked other profile.
The live instances use this derived image, so they no longer depend on
manual additions after startup.
