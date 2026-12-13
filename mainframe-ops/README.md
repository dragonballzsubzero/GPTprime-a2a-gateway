# SAC Mainframe 1.4.0

This branch adds live diagnostics to the existing Command Center. It has no dispatch, node enrollment, inference, broker or provider credential path. It leaves original queues, telemetry retention, worker settings and scheduled jobs in place.

## Operator workflow

1. Sign in with an enabled founder account. In **Security & access**, enroll or challenge a TOTP authenticator. Keep recovery data and keys off the console after enrollment.
2. Open **Operations**. The server checks both the user token and the current Auth session, verified factor and founder grant on every call. The limited view is available only after an independent status request succeeds if the older overview is unavailable.
3. Inspect the direct v8 queue reading, v7 readiness view and worker timestamp separately. A current tick can still be blocked. Treat an old or missing telemetry sample as unknown. Resource values come from their named sources.
4. Choose **Record readiness**, **Record coverage** or **Record commissioning**. The request contains only the operation and UUID. A lost response can be retried with the same ID in this session. Refresh and inspect recent receipts if the tab is lost.
5. **Verify chain** recomputes sequence, request binding, previous digest and head in the database. **Export JSON** checks the selected receipt in the browser before download. A diagnostic never grants authority.

## Reproduction

From the repository root with Node 22 or newer, run the following.

```sh
cd admin-console
npm run check
npm test
cd ..
node mainframe-ops/verify.mjs receipts.json 38b7258bfa5be8c28e38dde721589bf4a233a210585846e934aea5ffd4fa7748
```

The example pin identifies the original six-entry checkpoint. For later checks pass the independently retained digest of that checkpoint and a full ordered JSON array from sequence 1 to the corresponding height. Supply an optional third argument with the Q30 release evidence directory to check its original file hash, scoped Ed25519 signature and HOLD disposition. The local Q30 signature and database checksums are separate trust boundaries. Hash chaining alone cannot prove the honesty of a database administrator who controls the full history. Protect checkpoint digests independently.

## Database installation and rollback

The SAC project uses the following migrations. Do not reapply them. For a new authorized instance use the corresponding existing SAC schemas, functions and roles as prerequisites. The console pins its configured SAC project origin in the CSP and client. Migrate in order in transactions and keep web traffic on the earlier release until complete.

| File | Purpose |
| --- | --- |
| 001_operations.sql | Private receipt store, append lock, deny-by-default grants, founder entry and invoker RPC |
| 003_direct_observation.sql | Independent direct state reader, intermediate version |
| 004_fast_status.sql | Direct reader omits scheduler history scans and reads raw sample timestamps for coverage |
| 005_minute_history.sql | Retain compact observed minute totals and combine them with new raw observations |

Run 002_selftest.sql **inside BEGIN and ROLLBACK** as the migration administrator. It uses isolated random IDs, triggers an intentional subtransaction failure and temporarily tests a bad head. Its rows must never be committed. Verify unchanged ledger height and digest after rollback. Existing post-upgrade callers use the final reader.

A deployment rollback leaves the previous Vercel alias intact. To quarantine just this API, revoke EXECUTE on both public.sac_mainframe_operations_v140(text,uuid) and sac_mainframe_v140.founder_operation(text,uuid) from authenticated in one transaction and refresh the PostgREST schema cache. Retain all receipts. Re-enable both grants only after review. No original function needs replacement.

## Boundaries

- Only status, verify, receipt retrieval and three fixed diagnostics are defined. There is no arbitrary SQL or input payload. A principal can create at most 12 receipts in a rolling minute. Replays retain the original bytes.
- Coverage counts distinct completed UTC minutes with evidence in a 30-day window. The source prunes after seven days. Recording coverage checkpoints minute counts in a private 44,640-slot ring and reads a two-minute overlap. There is no new scheduled job. If more than a week passes between checks or the source backfills older samples, coverage can be incomplete. A missing minute can mean retention, a feed gap or no instrumentation. The 30-day value is an evidence count, never a service-level estimate. The updated daily blocked count is null when unmeasured.
- The older telemetry collector can time out on the scheduler history. The interactive read uses the current worker tick, queue controls, connections and embedding status. It marks stale scheduler counts and storage size unknown. Revisit the original collector separately with platform authorization.
- Founder TOTP alone does not complete dual OpenAI and Vercel identity registration, key possession or independent runtime qualification. Follow the stored dependency order for all twelve commissioning actions. No synthetic actor may satisfy them.
