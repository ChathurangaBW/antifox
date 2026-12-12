# Reading the Custom Tools count

Each card reports whether its declared binary resolves in the current
instance's environment; an unresolved binary is marked "Not installed".
The tab counts non-system records returned by the current instance. Search
changes the number shown in the list, but not the tab total. A pending first
request shows a loading message. A failed first request shows an error rather
than an empty inventory. If a refresh fails, the last successful list remains
visible alongside the error.

## Deployment status — 2026-12-12

The clean install at `0c9d953` predates this display change. The portal database
had 22 non-system entries and 42 system entries at the last inventory check.
The 37 entries in the cross-profile provisioning plan are a different count.
Registration does not verify installation or execution. The updated display
has not been verified on the live instance, and end-to-end result delivery
from a separate worker remains unverified.
