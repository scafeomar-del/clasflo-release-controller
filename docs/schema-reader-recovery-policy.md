# Schema Reader Recovery Policy

Status: PROPOSED — NOT AUTHORIZED

## Scope

Application repository: scafeomar-del/ClasFlo
Application repository ID: 1222379658
Production project: fthjzzfajbcaisxfufju
Correction PR: 690
Controller PR: 44
Recovery issue: 43
Authorized human actor ID: 279347726

## Required authorization

- Separate reviewed recovery procedure.
- Authenticated GitHub identity verification.
- Explicit human approval bound to the exact correction.
- Immutable controller and application source commits.
- Authenticated rehearsal artifact and verified digest.
- Approved historical reconciliation record.
- Dedicated protected execution environment.
- Exclusive production database change coordination.

A successful test, draft PR, issue comment, local JSON file,
or source validation alone does not authorize execution.
The local evidence validator recomputes schema-fingerprint, migration-ledger,
and schema-archive digests from supplied bytes and compares them with the
manifest. This verifies byte integrity only; it does not authenticate the
artifact's origin. The caller must supply the controller commit from
authenticated source metadata.

## Required rehearsal

- Current production-equivalent schema restored independently.
- No production student records retrieved.
- No network access or persistent database storage.
- Exact correction migration checksum verified.
- All three function fingerprints verified.
- All four trigger definitions verified.
- Existing application-role permissions preserved.
- Only the approved PUBLIC privileges removed.
- Metadata-only role guard passes.
- Rollback independently tested.
- Before-and-after inventory differences verified.

## Production execution requirements

The execution implementation must fail closed unless all
authorization and rehearsal requirements are satisfied.

Preflight, correction, and post-correction verification
must be transaction-bound with appropriate concurrency
controls. Any unexpected difference requires rollback.

The migration ledger must remain accurate. No historical
migration may be reconstructed, replayed, or silently
marked as reconciled.

## Historical reconciliation

Migration 20261008154602 remains unresolved.

The historical placeholder and recovered schema evidence
are not substitutes for the original migration checksum.
The local checkout contains no recovered SQL bytes, so tests must reject
synthetic placeholder bytes rather than mock a successful checksum. A
positive integrity check remains pending receipt of authenticated ledger SQL.

Any alternative reconciliation requires separate policy
review and explicit approval.

## Release freeze

The existing production deployment freeze remains active.

This proposal does not authorize production SQL execution,
deployment, migration ledger changes, student record
changes, or grade release.

Normal release safeguards must remain unchanged.
