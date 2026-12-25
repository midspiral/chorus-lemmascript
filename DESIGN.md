# Chorus — `fugue-lemmascript` Showcase on Cloudflare Durable Objects

Chorus is a local-first, real-time collaborative notes app built on
**Cloudflare Workers + SQLite Durable Objects + Hibernatable WebSockets** and
powered by [`fugue-lemmascript`](https://github.com/midspiral/fugue-lemmascript)
(15,292 Dafny VCs, 0 axioms; 9.86M TLC protocol states).

## Architecture

```
Browser (React 19 + Vite SPA)
  ├─ SyncClient (fugue-lemmascript — used directly by src/App.tsx & test/mbt.ts)
  │    ├─ Immutable 52-bit CSPRNG replica IDs (no op remapping, no Web Locks!)
  │    ├─ Required roomId binding (refuses cross-note merges/uploads)
  │    ├─ Dotted Version Vector delta sync (`hello` <-> `welcome`) on reconnect
  │    ├─ Single-press collaborative undo/redo that survives every reconnect
  │    ├─ Tombstone-safe CursorAnchors, flushSync caret stability, and IME deferral
  │    └─ Per-tab persistence in sessionStorage (survives reload; clears on sign-out/tab close)
  ├─ WebSocket (/api/notes/:id/ws) ──▶ NoteRoom (SQLite Durable Object per note)
  │    ├─ SyncRoom (fugue-lemmascript) over SQLite `fugue_batches` + `replica_owners`
  │    ├─ Atomic batch + `(replicaId, ownerEmail)` writes via `transactionSync`
  │    ├─ Enforces RBAC (`canWrite`), cross-user replica ownership (`getOwnerId`), & causal validity
  │    ├─ Seamless legacy single-key KV `"doc"` migration without overwriting load errors
  │    └─ Closes with 1011 on transient storage failures so clients preserve & resend drafts
  └─ WebSocket (/api/index/ws)     ──▶ UserIndex (SQLite Durable Object per user)
       ├─ Real-time sidebar push on create / rename / edit / share / revoke / delete
       └─ Server-side salted, single-use, attempt-capped, rate-limited OTP challenges
```

## Principled Verification Division of Labor

Every verification layer owns a distinct, non-overlapping responsibility — with
zero mock servers or unused build-time proofs:

1. **LemmaScript + Dafny + TLC (`fugue-lemmascript`, 15,292 VCs, 0 axioms, 9.86M TLC states):**
   Formally proves the CRDT tree core, iterative fast runtime, DVV delta sync
   convergence, atomic causal batch validation, single-press undo/redo, and
   tombstone-safe `CursorAnchor` bijection — plus TLC model-checking of the
   `SyncClient` ↔ `SyncRoom` protocol over 9.86M distinct states across reloads,
   cloned tabs, silent drops, room restarts, async persistence, and chunked rejections.
2. **Chorus RBAC & Multi-Tab Quint Model (`specs/room.qnt`):**
   Models 3 `SyncClient` sessions (`alice`, `bob1`, `bob2`) against one `NoteRoom`
   DO — covering edit-before-welcome, duplicated-tab `sessionStorage` cloning with
   unsynced drafts (without Web Locks), silent connection drops with in-flight
   edits, offline DVV delta sync, role downgrades (`editor` ↔ `viewer`), and
   access revocation, with non-vacuous invariants (`NoUnauthorizedCommitInv`,
   `PairwiseCompatibleInv`, `ConnectedSyncedInv`, `UniqueClientReplicasInv`,
   `RevokedNotConnectedInv`).
3. **Real-DO & Real-Client Model-Based Testing (`test/mbt.ts`):**
   Replays 150 Quint traces by default **directly against the real bundled
   Cloudflare Worker, SQLite `NoteRoom` DO, and production `SyncClient`** —
   asserting bit-for-bit `FugueDoc.treesEqual` convergence, unique 52-bit replica
   IDs, zero duplicated characters, and exact state parity on every step.
4. **End-to-End Miniflare Integration Tests (`test/integration.test.ts`):**
   Tests server-side OTP secrecy (no hash/salt in cookie, single-use, 5-attempt
   cap, 10-attempt per-email cap, per-IP and per-`(IP, email)` rate limits),
   RBAC 401/403/last-owner guards, live `UserIndex` sidebar push, edit-before-welcome
   convergence, cloned tabs with unsynced drafts (no Web Locks), reload-before-ack,
   cross-user `replica_owners` spoofing rejection (including after DO restart),
   oversized-batch and orphan rejection, chunked 4,500-char pastes, collaborative
   Undo/Redo, anchored caret stability, 12,000-node cap (deletes allowed), and
   SQLite DO restart persistence.

## Scope

- **Note size cap (`12,000` CRDT nodes) & replacement protection:** `NoteRoom`
  persists ops in individual SQLite `fugue_batches` rows (no single-key KV cliff
  and no `AUTOINCREMENT` overhead) and caps new inserts at 12,000 CRDT nodes
  (deletes remain allowed). Live replacements up to `maxOpsPerMessage`
  (`4,000` ops) are sent in a single atomic message, and reconnect deltas keep
  that single-message atomicity whenever the entire reconnect delta fits within
  `maxOpsPerMessage` (`4,000` ops); deterministic `maxNodes` preflight on the
  client also prevents over-capacity replacements from committing only their
  destructive deletions. Oversized replacements (`> 4,000` ops) emit
  inserts before deletes with ack-paced sequential chunks, which prevents
  destructive deletes on capacity rejection (though without multi-message server
  transactions, a permission revocation between an insert chunk and a delete
  chunk can still leave both old and new text intact).
- **Selection-aware editing & revocation recovery:** `<textarea>` edits capture
  native `beforeinput` selection + `inputType` and delegate to `fugue-lemmascript`'s
  `planTextEdit` / `SyncClient.applyTextEdit` so typing or deleting among
  identical neighboring characters preserves Fugue's non-interleaving guarantee.
  Unacknowledged drafts on access revocation are stored separately from the
  active note selection (without retaining the revoked note body) so sidebar
  updates never drop the recovery banner.
- **Offline persistence & cloned tabs:** Unsynced offline edits persist across
  same-tab reloads in `sessionStorage` without persisting `replicaId`. Cloned
  tabs keep the copied offline draft with its original immutable `(replica, counter)`
  IDs and mint a fresh 52-bit CSPRNG `replicaId` for future edits, so `SyncRoom`
  deduplicates via `ApplyOpIdempotent` without Web Locks or text doubling.
- **Sign-in brute-force bounds:** Server-side salted, single-use OTP challenges
  cap guesses at 5 per challenge and **10 total failed attempts per email across
  all challenges per 10 minutes**, alongside pre-send per-IP and per-`(IP, email)`
  rate limits.
