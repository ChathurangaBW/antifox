# Activity privacy and artifact verification

## Operating policy

These are operator requirements, not an automated deletion schedule.

| Data | Access | Retention |
| --- | --- | --- |
| Task and conversation summaries and details | Assigned reviewers and designated administrators only | Review at task or conversation closure; delete within 30 days of closure |
| Raw diagnostic logs, exports and screenshots | Incident responders with a recorded purpose | Delete within 7 days of collection |
| Encrypted database backups | Designated recovery administrators | Rotate out within 30 days of creation |

Review grants monthly and revoke them when assignments end. Record access
approvals, exports, retention exceptions and deletions without copying sensitive
text. For a documented legal hold, record an owner and review date. On restore,
reapply expired-data removals before granting access. Review exposed credentials
for revocation or rotation; masking a copy cannot invalidate a credential.

## What is protected

Candidate builds mask recognized credential patterns in task and conversation
activity summaries and details. Live task events omit detail. Replay and the
two activity detail endpoints apply masking on read, including to older rows.
For text previews containing JSON objects, complete objects are masked by
field. An incomplete object beginning with a quoted key is replaced through
the end of the preview, so some surrounding context may be lost.
Rules are best effort. Arbitrary free text, truncated values, separate process
logs, transcripts, backups and other exports can still contain sensitive data.

The history utility defaults to read-only and does not run application startup
migrations. Test on a restricted disposable copy first. Compare row counts,
metadata, JSON validity and a second dry run. Apply mode changes both tables
in one repeatable-read transaction; an error rolls back the operation. A
successful commit cannot be undone without a backup. No automatic live scrub.

## Artifact checks

`scripts/provenance.sh` records observations. A record alone does not prove
origin. Obtain the detached SHA-256 signature of the exact record bytes and
the release authority's public key through an independently trusted channel.
For a compatible OpenSSL RSA or EC signing key, run:

```sh
bash scripts/verify-artifact.sh BINARY RECORD.json RECORD.sig TRUSTED_PUBLIC_KEY.pem
```

Require exit code zero. This verifies the record signature and the binary
digest only. It does not inspect running containers, establish the signer's
identity independently of the supplied key, or prove reproducible builds.

`bash scripts/test-verify-artifact.sh` uses temporary keys and synthetic files.
It checks a valid signature and rejects a different public key, changed bytes,
changed metadata, duplicate digest fields and missing digests. This is part of
`scripts/verify.sh` and requires OpenSSL, Python 3 and `sha256sum`.

## Release manifest

Release assets are listed in `SHA256SUMS`, signed by the release authority.
The public key is `deploy/release-signing-public.pem`, SHA-256 fingerprint:

```text
6bf375a1bfe0d7b693ac19fd71163864549a230615ced9181c295aacec5735ae
```

Confirm that fingerprint through a channel you trust, download every asset
into one directory, and run:

```sh
bash scripts/verify-release.sh SHA256SUMS SHA256SUMS.sig TRUSTED_PUBLIC_KEY.pem
```

`scripts/sign-release.sh` produces the signature. The private key is kept
outside the repository (`ANTIFOX_RELEASE_KEY` names it) and must be backed up
offline. A signature made with a key generated on the release host proves only
that the holder of that key signed the manifest; trust comes from publishing
the fingerprint independently.
