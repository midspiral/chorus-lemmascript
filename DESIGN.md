# Chorus — `fugue-lemmascript` Showcase on Cloudflare Durable Objects

Chorus is a local-first, real-time collaborative notes app built on
**Cloudflare Workers + SQLite Durable Objects + Hibernatable WebSockets** and
powered by [`fugue-lemmascript`](https://github.com/midspiral/fugue-lemmascript)
(2,206 Dafny VCs, 0 axioms).

## Architecture

```
Browser (React 19 + Vite SPA)
  ├─ FugueDoc (fugue-lemmascript — verified CRDT, 2,206 Dafny VCs, 0 axioms)
  │    ├─ Real-time keystroke ops & local-only collaborative Undo / Redo
  │    ├─ Dotted Version Vector delta sync on offline reconnect
  │    ├─ Tombstone-safe CursorAnchors for caret stability & live presence
  │    └─ Local persistence via FugueDoc.save() / FugueDoc.load()
  ├─ WebSocket (/api/notes/:id/ws) ──▶ NoteRoom (SQLite Durable Object per note)
  │    ├─ Canonical FugueDoc snapshot + member roles + monotonic replica IDs
  │    ├─ Hibernatable WebSockets with attached presence & role re-checks
  │    └─ Rejects unauthorized viewer/revoked writes & broadcasts rollback
  └─ WebSocket (/api/index/ws)     ──▶ UserIndex (SQLite Durable Object per user)
       └─ Real-time sidebar push on create / rename / share / revoke / delete
```

## Principled Verification Division of Labor

Every verification layer owns a distinct, non-overlapping responsibility — with
zero mock servers or unused build-time proofs:

1. **LemmaScript + Dafny (`fugue-lemmascript`, 2,206 VCs, 0 axioms):**
   Formally proves the CRDT data structure running in both the browser and the
   `NoteRoom` Durable Object: idempotence, commutativity, Strong Eventual
   Consistency, forward + backward non-interleaving, traversal bijection, and
   tombstone-safe `CursorAnchor` bijection.
2. **Quint Protocol Model (`specs/room.qnt`):**
   Models two collaborators (`alice` owner, `bob` collaborator) over WebSockets
   with offline editing, DVV delta sync on reconnect, role downgrades
   (`editor` ↔ `viewer`), and access revocation (3 deterministic scenarios +
   1,000-trace simulation with 4 reachability witnesses).
3. **Real-DO Model-Based Testing (`test/mbt.ts` via `lemmascript-quint/connect`):**
   Replays Quint traces **directly against the real bundled Cloudflare Worker
   and SQLite `NoteRoom` Durable Object in Miniflare** with real `WebSocket`s
   and real `FugueDoc` clients — asserting bit-for-bit `FugueDoc.treesEqual`
   convergence and zero unauthorized commits on every transition.
4. **End-to-End Miniflare Integration Tests (`test/integration.test.ts`):**
   Tests Email OTP auth (including cross-browser OTP replay rejection), live
   `UserIndex` sidebar push, concurrent non-interleaving edits, offline DVV
   delta sync, collaborative Undo/Redo, anchored caret stability, role
   revocation, never-ownerless protection, and SQLite Durable Object restart
   persistence.
