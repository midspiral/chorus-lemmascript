# Chorus — `fugue-lemmascript` Showcase on Cloudflare Durable Objects

Chorus is a local-first, real-time collaborative notes app built on
**Cloudflare Workers + SQLite Durable Objects + Hibernatable WebSockets** and
powered by [`fugue-lemmascript`](https://github.com/midspiral/fugue-lemmascript)
(2,622 Dafny VCs, 0 axioms).

## Architecture

```
Browser (React 19 + Vite SPA)
  ├─ RoomClient (src/roomClient.ts — shared with MBT, backed by fugue-lemmascript)
  │    ├─ Pre-welcome & duplicate-tab op re-IDing (enforces PairwiseCompatible)
  │    ├─ Dotted Version Vector delta sync on offline reconnect
  │    ├─ Tombstone-safe CursorAnchors for caret stability & live presence
  │    └─ Per-tab persistence in sessionStorage (survives reload; clears on tab close)
  ├─ WebSocket (/api/notes/:id/ws) ──▶ NoteRoom (SQLite Durable Object per note)
  │    ├─ Canonical FugueDoc snapshot + member roles + owned monotonic replica IDs
  │    ├─ Enforces op.id.replica === socket.replicaId & active-socket uniqueness
  │    ├─ Explicit rejection on viewer writes, replica mismatch, or oversized batches
  │    └─ Preserves durable storage on load errors (never silently overwrites with empty doc)
  └─ WebSocket (/api/index/ws)     ──▶ UserIndex (SQLite Durable Object per user)
       ├─ Real-time sidebar push on create / rename / edit / share / revoke / delete
       └─ Server-side salted, single-use, attempt-capped, rate-limited OTP challenges
```

## Principled Verification Division of Labor

Every verification layer owns a distinct, non-overlapping responsibility — with
zero mock servers or unused build-time proofs:

1. **LemmaScript + Dafny (`fugue-lemmascript`, 2,622 VCs, 0 axioms):**
   Formally proves the CRDT data structure and iterative fast runtime running in
   both the browser and the `NoteRoom` Durable Object: idempotence, commutativity,
   Strong Eventual Consistency, forward + backward non-interleaving, traversal
   bijection, iterative $O(N \log N)$ child index & explicit-stack DFS, and
   tombstone-safe `CursorAnchor` bijection.
2. **Quint Protocol Model (`specs/room.qnt`):**
   Models 3 sessions (`alice`, `bob1`, `bob2`) against one `NoteRoom` DO —
   covering edit-before-welcome, duplicated-tab `sessionStorage` cloning,
   silent connection drops with in-flight edits, offline DVV delta sync, role
   downgrades (`editor` ↔ `viewer`), and access revocation, with non-vacuous
   invariants (`NoUnauthorizedCommitInv`, `PairwiseCompatibleInv`,
   `ConnectedSyncedInv`, `UniqueActiveReplicasInv`, `RevokedNotConnectedInv`).
3. **Real-DO & Real-Client Model-Based Testing (`test/mbt.ts`):**
   Replays 150 Quint traces by default (verified up to 400 traces / 8,400 steps)
   **directly against the real bundled Cloudflare Worker, SQLite `NoteRoom` DO,
   and production `RoomClient` (`src/roomClient.ts`)** — asserting bit-for-bit
   `FugueDoc.treesEqual` convergence, unique active replica IDs, and exact state
   parity on every step.
4. **End-to-End Miniflare Integration Tests (`test/integration.test.ts`):**
   Tests server-side OTP secrecy (no hash/salt in cookie, single-use, 5-attempt
   cap, send rate limit), live `UserIndex` sidebar push, edit-before-welcome
   convergence, duplicate-tab replica reassignment, replica-ID spoofing
   rejection, oversized-batch rejection, offline DVV delta sync, collaborative
   Undo, anchored caret stability, and SQLite DO restart persistence.

## Scope

- **Note size cap (`12,000` CRDT nodes):** `NoteRoom` caps new inserts at 12,000
  CRDT nodes (including tombstones; deletes remain allowed) to keep single-key
  snapshots (~2.8–4.1 MB even with non-Latin-1 characters and full tombstones)
  comfortably under Cloudflare SQLite Durable Objects' 8 MB per-key storage limit.
  Client sync automatically splits large pastes and offline batches into 1,000-op
  messages, and preserves rejected unsaved drafts for one-click copy.
- **Offline persistence & cloned tabs:** Unsynced offline edits persist across
  same-tab reloads in `sessionStorage` without persisting `replicaId`; live
  duplicated tabs coordinate via Web Locks (`navigator.locks`) so a clone drops
  the original tab's unsynced draft instead of doubling it.
- **Sign-in brute-force bounds:** Server-side salted, single-use OTP challenges
  cap guesses at 5 per challenge and **10 total failed attempts per email across
  all challenges per 10 minutes**, alongside pre-send per-IP and per-`(IP, email)`
  rate limits.
