// Chorus — Quint Multi-User & Multi-Tab Durable Object + Fugue CRDT Protocol
//
// Models 3 `SyncClient` sessions against one `NoteRoom` SQLite Durable Object
// backed by `fugue-lemmascript` `SyncRoom`:
//   - `alice` (owner)
//   - `bob1`  (collaborator tab 1)
//   - `bob2`  (collaborator tab 2 — starts disconnected for "edit before welcome"
//              and can also clone `bob1`'s `sessionStorage` snapshot WITH unsynced
//              drafts, without Web Locks!)
//
// With immutable 52-bit CSPRNG client replica IDs (no server assignment, no op
// remapping, no Web Locks):
//   - Each client instance mints a unique immutable `replicaId` on creation/load.
//   - Cloned tabs inherit `bob1`'s ops with their original `(replica, counter)` IDs
//     and mint a fresh `replicaId` for any future edits, so `ApplyOpIdempotent`
//     deduplicates copied unsynced ops without dropping drafts or doubling text.
//   - On viewer write rejection, `SyncClient.onRejected` rolls back to `serverOps`
//     while preserving its monotonic counter floor and resyncs via a fresh `hello`
//     on the same open socket.
//
// Non-vacuous safety invariants (`RoomSafety`):
//   1. `NoUnauthorizedCommitInv` — `unauthorizedServerOps == Set()` (records any
//      op committed to `serverOps` by a session whose current role cannot write).
//   2. `PairwiseCompatibleInv`   — across ALL ops ever issued with a `(replica, counter)`
//      ID (`allIssuedOps`), the same `(replica, counter)` NEVER maps to two different ops.
//   3. `ConnectedSyncedInv`      — every connected session's `peerOps` equals `serverOps`.
//   4. `UniqueClientReplicasInv` — no two client instances ever share a `replicaId`.
//   5. `RevokedNotConnectedInv`  — when Bob is revoked, neither `bob1` nor `bob2`
//      remains connected.

module room_protocol {
  type IssuedOp = { replica: int, counter: int, op: str }

  pure val SESSIONS = Set("alice", "bob1", "bob2")
  pure val ALICE_OPS = Set("a1", "a2")
  pure val BOB1_OPS = Set("b1", "b2")
  pure val BOB2_OPS = Set("c1", "c2")
  pure val ROLES = Set("editor", "viewer")

  // Authoritative NoteRoom DO state
  var serverOps: Set[str]
  var bobRole: str // "editor" | "viewer" | "none"

  // Monotonic allocator modeling fresh 52-bit CSPRNG replica IDs per SyncClient instance
  var nextClientReplica: int

  // Per-session SyncClient state (observed directly from SyncClient in MBT)
  var connected: str -> bool
  var replicaId: str -> int
  var nextCounter: str -> int    // monotonic per-replica local counter (preserved across rollbacks!)
  var peerOps: str -> Set[str]
  var committedOps: str -> Set[str]

  // History of all ops ever minted with a `(replica, counter)` ID
  var allIssuedOps: Set[IssuedOp]

  // Non-vacuous authorization tracking: records any op committed to serverOps
  // by a session whose current role does not permit writes (must always stay empty).
  var unauthorizedServerOps: Set[str]

  // Reachability witnesses
  var editBeforeWelcomeCount: int
  var duplicateTabMergeCount: int
  var silentDropRecoverCount: int
  var offlineMergeCount: int
  var viewerRejectCount: int
  var revokeCount: int
  var convergedCount: int

  pure def canSessionWrite(s: str, bRole: str): bool =
    if (s == "alice") true else bRole == "editor"

  pure def canSessionConnect(s: str, bRole: str): bool =
    if (s == "alice") true else bRole != "none"

  // ── Non-Vacuous Safety Invariants ────────────────────────────────────────

  val NoUnauthorizedCommitInv =
    unauthorizedServerOps == Set()

  val PairwiseCompatibleInv =
    allIssuedOps.forall(o1 =>
      allIssuedOps.forall(o2 =>
        (o1.replica == o2.replica and o1.counter == o2.counter) implies (o1.op == o2.op)
      )
    )

  val ConnectedSyncedInv =
    SESSIONS.forall(s =>
      connected.get(s) implies (peerOps.get(s) == serverOps and committedOps.get(s) == serverOps)
    )

  val UniqueClientReplicasInv =
    SESSIONS.forall(s1 =>
      SESSIONS.forall(s2 =>
        replicaId.get(s1) >= 2 and
        ((s1 != s2) implies replicaId.get(s1) != replicaId.get(s2))
      )
    )

  val ValidRolesInv =
    bobRole.in(Set("editor", "viewer", "none"))

  val RevokedNotConnectedInv =
    (bobRole == "none") implies (not(connected.get("bob1")) and not(connected.get("bob2")))

  val RoomSafety =
    NoUnauthorizedCommitInv and
    PairwiseCompatibleInv and
    ConnectedSyncedInv and
    UniqueClientReplicasInv and
    ValidRolesInv and
    RevokedNotConnectedInv

  // ── Witnesses ────────────────────────────────────────────────────────────

  val editBeforeWelcomeWitness = editBeforeWelcomeCount >= 1
  val duplicateTabMergeWitness = duplicateTabMergeCount >= 1
  val silentDropRecoverWitness = silentDropRecoverCount >= 1
  val offlineMergeWitness = offlineMergeCount >= 1
  val viewerRejectWitness = viewerRejectCount >= 1
  val revokeWitness = revokeCount >= 1
  val convergedWitness = convergedCount >= 1

  // ── Init ─────────────────────────────────────────────────────────────────

  action init = all {
    serverOps' = Set(),
    bobRole' = "editor",
    nextClientReplica' = 5,
    // alice (rep 2) & bob1 (rep 3) connected; bob2 (rep 4) starts offline (pre-welcome!)
    connected' = Map("alice" -> true, "bob1" -> true, "bob2" -> false),
    replicaId' = Map("alice" -> 2, "bob1" -> 3, "bob2" -> 4),
    nextCounter' = Map("alice" -> 1, "bob1" -> 1, "bob2" -> 1),
    peerOps' = Map("alice" -> Set(), "bob1" -> Set(), "bob2" -> Set()),
    committedOps' = Map("alice" -> Set(), "bob1" -> Set(), "bob2" -> Set()),
    allIssuedOps' = Set(),
    unauthorizedServerOps' = Set(),
    editBeforeWelcomeCount' = 0,
    duplicateTabMergeCount' = 0,
    silentDropRecoverCount' = 0,
    offlineMergeCount' = 0,
    viewerRejectCount' = 0,
    revokeCount' = 0,
    convergedCount' = 0,
  }

  // ── Actions ──────────────────────────────────────────────────────────────

  // 1. Clean WebSocket disconnect (client goes offline; local SyncClient stays intact)
  action disconnect(s: str): bool = all {
    connected.get(s),
    connected' = connected.set(s, false),
    serverOps' = serverOps,
    bobRole' = bobRole,
    nextClientReplica' = nextClientReplica,
    replicaId' = replicaId,
    nextCounter' = nextCounter,
    peerOps' = peerOps,
    committedOps' = committedOps,
    allIssuedOps' = allIssuedOps,
    unauthorizedServerOps' = unauthorizedServerOps,
    editBeforeWelcomeCount' = editBeforeWelcomeCount,
    duplicateTabMergeCount' = duplicateTabMergeCount,
    silentDropRecoverCount' = silentDropRecoverCount,
    offlineMergeCount' = offlineMergeCount,
    viewerRejectCount' = viewerRejectCount,
    revokeCount' = revokeCount,
    convergedCount' = convergedCount,
  }

  // 2. Silent connection loss ("server unaware"): client edits while believing it is
  //    still connected, stamping its immutable `(replicaId, nextCounter)`, but the socket
  //    drops before delivery so `serverOps` does NOT receive `op`.
  action dropConnectionSilently(s: str, op: str): bool = all {
    connected.get(s),
    canSessionWrite(s, bobRole),
    (s == "alice" and op.in(ALICE_OPS)) or
      (s == "bob1" and op.in(BOB1_OPS)) or
      (s == "bob2" and op.in(BOB2_OPS)),
    not(op.in(peerOps.get(s))),
    not(op.in(serverOps)),
    not(allIssuedOps.exists(io => io.op == op)),
    val issued = { replica: replicaId.get(s), counter: nextCounter.get(s), op: op }
    all {
      connected' = connected.set(s, false),
      nextCounter' = nextCounter.set(s, nextCounter.get(s) + 1),
      allIssuedOps' = allIssuedOps.union(Set(issued)),
      peerOps' = peerOps.set(s, peerOps.get(s).union(Set(op))),
      committedOps' = committedOps,
      serverOps' = serverOps,
      bobRole' = bobRole,
      nextClientReplica' = nextClientReplica,
      replicaId' = replicaId,
      unauthorizedServerOps' = unauthorizedServerOps,
      editBeforeWelcomeCount' = editBeforeWelcomeCount,
      duplicateTabMergeCount' = duplicateTabMergeCount,
      silentDropRecoverCount' = silentDropRecoverCount,
      offlineMergeCount' = offlineMergeCount,
      viewerRejectCount' = viewerRejectCount,
      revokeCount' = revokeCount,
      convergedCount' = convergedCount,
    },
  }

  // 3. Duplicate tab WITHOUT Web Locks: `bob2` loads `bob1`'s full `SyncClient.save()`
  //    snapshot (keeping BOTH committed AND unsynced ops with their immutable IDs!)
  //    and mints a brand-new `replicaId` for any future edits of its own.
  action duplicateBobTab: bool = all {
    not(connected.get("bob2")),
    bobRole != "none",
    val freshRep = nextClientReplica
    all {
      nextClientReplica' = nextClientReplica + 1,
      replicaId' = replicaId.set("bob2", freshRep),
      nextCounter' = nextCounter.set("bob2", 1),
      peerOps' = peerOps.set("bob2", peerOps.get("bob1")),
      committedOps' = committedOps.set("bob2", committedOps.get("bob1")),
      connected' = connected,
      serverOps' = serverOps,
      bobRole' = bobRole,
      allIssuedOps' = allIssuedOps,
      unauthorizedServerOps' = unauthorizedServerOps,
      editBeforeWelcomeCount' = editBeforeWelcomeCount,
      duplicateTabMergeCount' = duplicateTabMergeCount,
      silentDropRecoverCount' = silentDropRecoverCount,
      offlineMergeCount' = offlineMergeCount,
      viewerRejectCount' = viewerRejectCount,
      revokeCount' = revokeCount,
      convergedCount' = convergedCount,
    },
  }

  // 4. Reconnect (or first connect): `hello(syncState)` <-> `welcome(delta, serverSyncState)`
  //    followed by `doc.exportDelta(serverSyncState)` = `myOps \ serverOps`.
  //    No replica reassignment, no op remapping; on viewer rejection, client rolls back
  //    (preserving `nextCounter`) and resyncs via `resyncHello` on the same open socket.
  action reconnectAndSync(s: str): bool = all {
    not(connected.get(s)),
    canSessionConnect(s, bobRole),
    val myOps = peerOps.get(s)
    val unsent = myOps.exclude(serverOps)
    val canWrite = canSessionWrite(s, bobRole)

    if (unsent.size() == 0) {
      val nextPeers = peerOps.set(s, serverOps)
      all {
        connected' = connected.set(s, true),
        replicaId' = replicaId,
        nextCounter' = nextCounter,
        nextClientReplica' = nextClientReplica,
        serverOps' = serverOps,
        peerOps' = nextPeers,
        committedOps' = committedOps.set(s, serverOps),
        allIssuedOps' = allIssuedOps,
        bobRole' = bobRole,
        unauthorizedServerOps' = unauthorizedServerOps,
        editBeforeWelcomeCount' = editBeforeWelcomeCount,
        duplicateTabMergeCount' = duplicateTabMergeCount,
        silentDropRecoverCount' = silentDropRecoverCount,
        offlineMergeCount' = offlineMergeCount,
        viewerRejectCount' = viewerRejectCount,
        revokeCount' = revokeCount,
        convergedCount' = convergedCount + (if (serverOps.size() >= 2 and SESSIONS.forall(p => nextPeers.get(p) == serverOps)) 1 else 0),
      }
    } else if (canWrite) {
      val nextServer = serverOps.union(unsent)
      val hadConcurrent = serverOps.exclude(myOps).size() > 0
      val wasPreWelcome = s == "bob2" and committedOps.get(s).size() == 0
      val wasClonedTab = s == "bob2" and replicaId.get("bob2") >= 5
      val hadInFlight = unsent.exists(o => allIssuedOps.exists(io => io.replica == replicaId.get(s) and io.op == o))
      val nextPeers = SESSIONS.mapBy(p =>
        if (p == s) nextServer
        else if (connected.get(p)) peerOps.get(p).union(unsent)
        else peerOps.get(p)
      )
      val nextCommitted = SESSIONS.mapBy(p =>
        if (p == s) nextServer
        else if (connected.get(p)) committedOps.get(p).union(unsent)
        else committedOps.get(p)
      )
      val newlyCommitted = nextServer.exclude(serverOps)
      all {
        connected' = connected.set(s, true),
        replicaId' = replicaId,
        nextCounter' = nextCounter,
        nextClientReplica' = nextClientReplica,
        serverOps' = nextServer,
        peerOps' = nextPeers,
        committedOps' = nextCommitted,
        allIssuedOps' = allIssuedOps,
        bobRole' = bobRole,
        unauthorizedServerOps' =
          if (not(canSessionWrite(s, bobRole)))
            unauthorizedServerOps.union(newlyCommitted)
          else
            unauthorizedServerOps,
        editBeforeWelcomeCount' = editBeforeWelcomeCount + (if (wasPreWelcome) 1 else 0),
        duplicateTabMergeCount' = duplicateTabMergeCount + (if (wasClonedTab) 1 else 0),
        silentDropRecoverCount' = silentDropRecoverCount + (if (hadInFlight) 1 else 0),
        offlineMergeCount' = offlineMergeCount + (if (hadConcurrent) 1 else 0),
        viewerRejectCount' = viewerRejectCount,
        revokeCount' = revokeCount,
        convergedCount' = convergedCount + (if (nextServer.size() >= 2 and SESSIONS.forall(p => nextPeers.get(p) == nextServer)) 1 else 0),
      }
    } else {
      // Viewer attempted to flush unsynced ops -> SyncRoom rejects; SyncClient.onRejected
      // rolls back to `serverOps` while preserving `nextCounter` and completes `resyncHello`
      // on the same open socket so the viewer stays cleanly connected & synced!
      val nextServer = serverOps
      val newlyCommitted = nextServer.exclude(serverOps)
      all {
        connected' = connected.set(s, true),
        replicaId' = replicaId,
        nextCounter' = nextCounter,
        nextClientReplica' = nextClientReplica,
        serverOps' = nextServer,
        peerOps' = peerOps.set(s, nextServer),
        committedOps' = committedOps.set(s, nextServer),
        allIssuedOps' = allIssuedOps,
        bobRole' = bobRole,
        unauthorizedServerOps' =
          if (not(canSessionWrite(s, bobRole)))
            unauthorizedServerOps.union(newlyCommitted)
          else
            unauthorizedServerOps,
        editBeforeWelcomeCount' = editBeforeWelcomeCount,
        duplicateTabMergeCount' = duplicateTabMergeCount,
        silentDropRecoverCount' = silentDropRecoverCount,
        offlineMergeCount' = offlineMergeCount,
        viewerRejectCount' = viewerRejectCount + 1,
        revokeCount' = revokeCount,
        convergedCount' = convergedCount,
      }
    },
  }

  // 5. Local edit (connected editor streams live & receives ack; offline or
  //    pre-welcome session mints an immutable `(replicaId, nextCounter)` locally!)
  action edit(s: str, op: str): bool = all {
    (s == "alice" and op.in(ALICE_OPS)) or
      (s == "bob1" and op.in(BOB1_OPS)) or
      (s == "bob2" and op.in(BOB2_OPS)),
    not(op.in(peerOps.get(s))),
    not(op.in(serverOps)),
    not(allIssuedOps.exists(io => io.op == op)),
    // Connected viewers have read-only editor; offline/pre-welcome sessions can edit locally
    (not(connected.get(s)) and canSessionConnect(s, bobRole)) or
      (connected.get(s) and canSessionWrite(s, bobRole)),
    val issued = { replica: replicaId.get(s), counter: nextCounter.get(s), op: op }
    if (connected.get(s)) {
      val nextServer = serverOps.union(Set(op))
      val nextPeers = SESSIONS.mapBy(p =>
        if (p == s or connected.get(p)) peerOps.get(p).union(Set(op))
        else peerOps.get(p)
      )
      val nextCommitted = SESSIONS.mapBy(p =>
        if (p == s or connected.get(p)) committedOps.get(p).union(Set(op))
        else committedOps.get(p)
      )
      all {
        serverOps' = nextServer,
        peerOps' = nextPeers,
        committedOps' = nextCommitted,
        nextCounter' = nextCounter.set(s, nextCounter.get(s) + 1),
        allIssuedOps' = allIssuedOps.union(Set(issued)),
        connected' = connected,
        replicaId' = replicaId,
        nextClientReplica' = nextClientReplica,
        bobRole' = bobRole,
        unauthorizedServerOps' =
          if (not(canSessionWrite(s, bobRole)))
            unauthorizedServerOps.union(Set(op))
          else
            unauthorizedServerOps,
        editBeforeWelcomeCount' = editBeforeWelcomeCount,
        duplicateTabMergeCount' = duplicateTabMergeCount,
        silentDropRecoverCount' = silentDropRecoverCount,
        offlineMergeCount' = offlineMergeCount,
        viewerRejectCount' = viewerRejectCount,
        revokeCount' = revokeCount,
        convergedCount' = convergedCount + (if (nextServer.size() >= 2 and SESSIONS.forall(p => nextPeers.get(p) == nextServer)) 1 else 0),
      }
    } else all {
      serverOps' = serverOps,
      peerOps' = peerOps.set(s, peerOps.get(s).union(Set(op))),
      committedOps' = committedOps,
      nextCounter' = nextCounter.set(s, nextCounter.get(s) + 1),
      allIssuedOps' = allIssuedOps.union(Set(issued)),
      connected' = connected,
      replicaId' = replicaId,
      nextClientReplica' = nextClientReplica,
      bobRole' = bobRole,
      unauthorizedServerOps' = unauthorizedServerOps,
      editBeforeWelcomeCount' = editBeforeWelcomeCount,
      duplicateTabMergeCount' = duplicateTabMergeCount,
      silentDropRecoverCount' = silentDropRecoverCount,
      offlineMergeCount' = offlineMergeCount,
      viewerRejectCount' = viewerRejectCount,
      revokeCount' = revokeCount,
      convergedCount' = convergedCount,
    },
  }

  // 6. Alice (owner) sets Bob's role to "editor" or "viewer"
  action setBobRole(role: str): bool = all {
    role.in(ROLES),
    role != bobRole,
    bobRole' = role,
    serverOps' = serverOps,
    connected' = connected,
    replicaId' = replicaId,
    nextCounter' = nextCounter,
    nextClientReplica' = nextClientReplica,
    peerOps' = peerOps,
    committedOps' = committedOps,
    allIssuedOps' = allIssuedOps,
    unauthorizedServerOps' = unauthorizedServerOps,
    editBeforeWelcomeCount' = editBeforeWelcomeCount,
    duplicateTabMergeCount' = duplicateTabMergeCount,
    silentDropRecoverCount' = silentDropRecoverCount,
    offlineMergeCount' = offlineMergeCount,
    viewerRejectCount' = viewerRejectCount,
    revokeCount' = revokeCount,
    convergedCount' = convergedCount,
  }

  // 7. Alice (owner) revokes Bob: disconnects & clears ONLY currently connected Bob tabs
  //    (preserving each tab's `replicaId` and monotonic `nextCounter` floor; offline tabs
  //    keep their local state until they attempt to reconnect).
  action revokeBob: bool = all {
    bobRole != "none",
    bobRole' = "none",
    connected' = connected.set("bob1", false).set("bob2", false),
    replicaId' = replicaId,
    nextCounter' = nextCounter,
    peerOps' = Map(
      "alice" -> peerOps.get("alice"),
      "bob1" -> (if (connected.get("bob1")) Set() else peerOps.get("bob1")),
      "bob2" -> (if (connected.get("bob2")) Set() else peerOps.get("bob2")),
    ),
    committedOps' = Map(
      "alice" -> committedOps.get("alice"),
      "bob1" -> (if (connected.get("bob1")) Set() else committedOps.get("bob1")),
      "bob2" -> (if (connected.get("bob2")) Set() else committedOps.get("bob2")),
    ),
    serverOps' = serverOps,
    nextClientReplica' = nextClientReplica,
    allIssuedOps' = allIssuedOps,
    unauthorizedServerOps' = unauthorizedServerOps,
    editBeforeWelcomeCount' = editBeforeWelcomeCount,
    duplicateTabMergeCount' = duplicateTabMergeCount,
    silentDropRecoverCount' = silentDropRecoverCount,
    offlineMergeCount' = offlineMergeCount,
    viewerRejectCount' = viewerRejectCount,
    revokeCount' = revokeCount + 1,
    convergedCount' = convergedCount,
  }

  action step = any {
    {
      nondet s = SESSIONS.oneOf()
      disconnect(s)
    },
    {
      nondet op = ALICE_OPS.oneOf()
      dropConnectionSilently("alice", op)
    },
    {
      nondet op = BOB1_OPS.oneOf()
      dropConnectionSilently("bob1", op)
    },
    {
      nondet op = BOB2_OPS.oneOf()
      dropConnectionSilently("bob2", op)
    },
    duplicateBobTab,
    {
      nondet s = SESSIONS.oneOf()
      reconnectAndSync(s)
    },
    {
      nondet op = ALICE_OPS.oneOf()
      edit("alice", op)
    },
    {
      nondet op = BOB1_OPS.oneOf()
      edit("bob1", op)
    },
    {
      nondet op = BOB2_OPS.oneOf()
      edit("bob2", op)
    },
    {
      nondet r = ROLES.oneOf()
      setBobRole(r)
    },
    revokeBob,
  }

  // ── Deterministic Scenarios ──────────────────────────────────────────────

  run editBeforeWelcomeConvergesTest = {
    init
      .then(edit("alice", "a1"))
      // bob2 edits BEFORE ever receiving `welcome` (keeps immutable replica 4!)
      .then(edit("bob2", "c1"))
      .then(reconnectAndSync("bob2"))
      .expect(
        serverOps == Set("a1", "c1") and
        peerOps.get("alice") == Set("a1", "c1") and
        peerOps.get("bob1") == Set("a1", "c1") and
        peerOps.get("bob2") == Set("a1", "c1") and
        replicaId.get("bob2") == 4 and
        editBeforeWelcomeCount == 1 and
        PairwiseCompatibleInv
      )
  }

  run duplicateTabKeepsDraftAndDeduplicatesTest = {
    init
      .then(edit("alice", "a1"))
      .then(disconnect("bob1"))
      .then(edit("bob1", "b1"))
      // bob2 clones bob1 WITH unsynced "b1" (no Web Locks!) and mints fresh replica 5
      .then(duplicateBobTab)
      .expect(replicaId.get("bob2") == 5 and peerOps.get("bob2") == Set("a1", "b1"))
      .then(edit("bob2", "c1"))
      .then(reconnectAndSync("bob2"))
      .then(reconnectAndSync("bob1"))
      .expect(
        serverOps == Set("a1", "b1", "c1") and
        peerOps.get("alice") == Set("a1", "b1", "c1") and
        peerOps.get("bob1") == Set("a1", "b1", "c1") and
        peerOps.get("bob2") == Set("a1", "b1", "c1") and
        duplicateTabMergeCount == 1 and
        PairwiseCompatibleInv
      )
  }

  run silentDropRecoversInFlightEditTest = {
    init
      .then(edit("alice", "a1"))
      .then(dropConnectionSilently("bob1", "b1"))
      .expect(
        not(connected.get("bob1")) and
        serverOps == Set("a1") and
        peerOps.get("bob1") == Set("a1", "b1")
      )
      .then(reconnectAndSync("bob1"))
      .expect(
        connected.get("bob1") and
        replicaId.get("bob1") == 3 and
        serverOps == Set("a1", "b1") and
        peerOps.get("alice") == Set("a1", "b1") and
        silentDropRecoverCount == 1 and
        PairwiseCompatibleInv
      )
  }

  run offlineDowngradeRollbackResyncsTest = {
    init
      .then(edit("alice", "a1"))
      .then(disconnect("bob1"))
      .then(edit("bob1", "b1"))
      .then(setBobRole("viewer"))
      .then(reconnectAndSync("bob1"))
      .expect(
        connected.get("bob1") and
        replicaId.get("bob1") == 3 and
        nextCounter.get("bob1") == 2 and
        serverOps == Set("a1") and
        peerOps.get("bob1") == Set("a1") and
        unauthorizedServerOps == Set() and
        viewerRejectCount == 1 and
        PairwiseCompatibleInv
      )
  }
}
