# Reading the Custom Tools count

“Executable not found on this instance” means the server could not locate
the declared executable in its environment. It does not rule out a copy
elsewhere. An entry without a warning may have no executable to check.
The list never runs a tool to verify that it works.

The tab counts non-system records returned by the current instance. Search
changes the number shown in the list, but not the tab total. A pending first
request shows a loading message. A failed first request shows an error rather
than an empty inventory. If a refresh fails, the last successful list remains
visible alongside the error.

## Deployment status — 2026-12-12

**Fresh-install readiness: unverified.** The two saved API responses at
`92dd21d` describe the local environment after manual changes. They are not
evidence of what a new installation provides.

| Snapshot | Unique records | System | Custom | `available: true` |
| --- | ---: | ---: | ---: | ---: |
| Portal (`portal-tools-after.json`) | 64 | 42 | 22 | 64 |
| Worker (`worker-tools.json`) | 64 | 42 | 22 | 64 |

The two sets of registry keys matched exactly, with no duplicates. The 37
entries in the cross-profile plan are a separate count. Neither the 64 flags
nor the matching keys establish execution success: system records and
records without a declared executable can return `true` without a lookup.

The snapshots do not establish offline installation, deployment without
manual changes, or end-to-end result delivery. No execution pass rate can
be calculated from these responses.
