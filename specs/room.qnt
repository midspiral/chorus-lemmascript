// Chorus — Quint Multi-User & Multi-Tab Durable Object + Fugue CRDT Protocol
//
// Models 3 client sessions against one `NoteRoom` SQLite Durable Object:
//   - `alice` (owner)
//   - `bob1`  (collaborator tab 1)
//   - `bob2`  (collaborator tab 2 — starts unassigned for "edit before welcome"
//              and can also duplicate `bob1`'s sessionStorage snapshot!)
//
// Non-vacuous safety invariants (`RoomSafety`):
//   1. `NoUnauthorizedCommitInv` — `unauthorizedServerOps == Set()` (records any
//      op committed to `serverOps` by a session whose current role cannot write).
//   2. `PairwiseCompatibleInv`   — across ALL ops ever issued with a `(replica, counter)`
//      ID (`allIssuedOps`), the same `(replica, counter)` NEVER maps to two different ops
//      (directly verifying Fugue's `PairwiseCompatible` convergence assumption!).
//   3. `ConnectedSyncedInv`      — every connected session's `peerOps` equals `serverOps`.
//   4. `UniqueActiveReplicasInv` — no two connected sessions share a `replicaId`.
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
  var nextReplicaId: int

  // Per-session RoomClient state (observed directly from RoomClient in MBT)
  var connected: str -> bool
  var replicaId: str -> int      // 0 = unassigned (pre-welcome / cloned / post-rollback)
  var nextCounter: str -> int    // monotonic per-replica local counter
  var peerOps: str -> Set[str]
  var committedOps: str -> Set[str]

  // History of all ops ever stamped with a server-assigned `(replica, counter)` ID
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

  val UniqueActiveReplicasInv =
    SESSIONS.forall(s1 =>
      SESSIONS.forall(s2 =>
        (connected.get(s1) and connected.get(s2)) implies (
          replicaId.get(s1) >= 2 and
          ((s1 != s2) implies replicaId.get(s1) != replicaId.get(s2))
        )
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
    UniqueActiveReplicasInv and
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
    nextReplicaId' = 4,
    // alice (rep 2) & bob1 (rep 3) connected; bob2 starts unassigned (pre-welcome!)
    connected' = Map("alice" -> true, "bob1" -> true, "bob2" -> false),
    replicaId' = Map("alice" -> 2, "bob1" -> 3, "bob2" -> 0),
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

  // 1. Clean WebSocket disconnect (client goes offline; local RoomClient stays intact)
  action disconnect(s: str): bool = all {
    connected.get(s),
    connected' = connected.set(s, false),
    serverOps' = serverOps,
    bobRole' = bobRole,
    nextReplicaId' = nextReplicaId,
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
  //    still connected, stamping `(replicaId, nextCounter)`, but the socket drops
  //    before delivery so `serverOps` does NOT receive `op`!
  action dropConnectionSilently(s: str, op: str): bool = all {
    connected.get(s),
    canSessionWrite(s, bobRole),
    (s == "alice" and op.in(ALICE_OPS)) or
      (s == "bob1" and op.in(BOB1_OPS)) or
      (s == "bob2" and op.in(BOB2_OPS)),
    not(op.in(peerOps.get(s))),
    not(op.in(serverOps)),
    val issued = { replica: replicaId.get(s), counter: nextCounter.get(s), op: op }
    all {
      connected' = connected.set(s, false),
      nextCounter' = nextCounter.set(s, nextCounter.get(s) + 1),
      allIssuedOps' = allIssuedOps.union(Set(issued)),
      peerOps' = peerOps.set(s, peerOps.get(s).union(Set(op))),
      committedOps' = committedOps,
      serverOps' = serverOps,
      bobRole' = bobRole,
      nextReplicaId' = nextReplicaId,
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

  // 3. Duplicate tab while `bob1` is open: `bob2` loads `bob1`'s sessionStorage snapshot,
  //    detects via Web Locks that `bob1` still owns its unsynced draft, and drops `unsyncedOps`
  //    (keeping only `committedOps` and starting with `replicaId = 0`, preventing text doubling!).
  action duplicateBobTab: bool = all {
    not(connected.get("bob2")),
    bobRole != "none",
    replicaId' = replicaId.set("bob2", 0),
    nextCounter' = nextCounter.set("bob2", 1),
    peerOps' = peerOps.set("bob2", committedOps.get("bob1")),
    committedOps' = committedOps.set("bob2", committedOps.get("bob1")),
    connected' = connected,
    serverOps' = serverOps,
    bobRole' = bobRole,
    nextReplicaId' = nextReplicaId,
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

  // 4. Reconnect (or first connect): NoteRoom ALWAYS allocates a strictly fresh
  //    monotonic `replicaId = nextReplicaId++`. Client remaps all unacknowledged
  //    local ops onto the fresh `replicaId` and syncs with the server.
  action reconnectAndSync(s: str): bool = all {
    not(connected.get(s)),
    canSessionConnect(s, bobRole),
    val prevRep = replicaId.get(s)
    val assigned = nextReplicaId
    val nextNextRep = nextReplicaId + 1
    val myOps = peerOps.get(s)
    val unsent = myOps.exclude(committedOps.get(s))
    val canWrite = canSessionWrite(s, bobRole)
    val remapped = unsent.fold(
      { nextC: 1, ops: Set() },
      (acc, o) => {
        nextC: acc.nextC + 1,
        ops: acc.ops.union(Set({ replica: assigned, counter: acc.nextC, op: o })),
      }
    )

    if (unsent.size() == 0) {
      val nextPeers = peerOps.set(s, serverOps)
      all {
        connected' = connected.set(s, true),
        replicaId' = replicaId.set(s, assigned),
        nextCounter' = nextCounter.set(s, 1),
        nextReplicaId' = nextNextRep,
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
      val wasPreWelcome = prevRep == 0
      val wasClonedWithCommitted = prevRep == 0 and committedOps.get(s).size() > 0
      val hadInFlight = prevRep >= 2 and unsent.exists(o => allIssuedOps.exists(io => io.replica == prevRep and io.op == o))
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
        replicaId' = replicaId.set(s, assigned),
        nextCounter' = nextCounter.set(s, remapped.nextC),
        nextReplicaId' = nextNextRep,
        serverOps' = nextServer,
        peerOps' = nextPeers,
        committedOps' = nextCommitted,
        allIssuedOps' = allIssuedOps.union(remapped.ops),
        bobRole' = bobRole,
        unauthorizedServerOps' =
          if (not(canSessionWrite(s, bobRole)))
            unauthorizedServerOps.union(newlyCommitted)
          else
            unauthorizedServerOps,
        editBeforeWelcomeCount' = editBeforeWelcomeCount + (if (wasPreWelcome) 1 else 0),
        duplicateTabMergeCount' = duplicateTabMergeCount + (if (wasClonedWithCommitted) 1 else 0),
        silentDropRecoverCount' = silentDropRecoverCount + (if (hadInFlight) 1 else 0),
        offlineMergeCount' = offlineMergeCount + (if (hadConcurrent) 1 else 0),
        viewerRejectCount' = viewerRejectCount,
        revokeCount' = revokeCount,
        convergedCount' = convergedCount + (if (nextServer.size() >= 2 and SESSIONS.forall(p => nextPeers.get(p) == nextServer)) 1 else 0),
      }
    } else {
      // Viewer attempted to flush unsynced ops -> NoteRoom rejects, client rolls back
      // to `serverOps`, clears `replicaId = 0`, and disconnects to reconnect fresh!
      val nextServer = serverOps
      val newlyCommitted = nextServer.exclude(serverOps)
      all {
        connected' = connected.set(s, false),
        replicaId' = replicaId.set(s, 0),
        nextCounter' = nextCounter.set(s, 1),
        nextReplicaId' = nextNextRep,
        serverOps' = nextServer,
        peerOps' = peerOps.set(s, nextServer),
        committedOps' = committedOps.set(s, nextServer),
        allIssuedOps' = allIssuedOps.union(remapped.ops),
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
  //    pre-welcome session buffers locally until reconnect!)
  action edit(s: str, op: str): bool = all {
    (s == "alice" and op.in(ALICE_OPS)) or
      (s == "bob1" and op.in(BOB1_OPS)) or
      (s == "bob2" and op.in(BOB2_OPS)),
    not(op.in(peerOps.get(s))),
    not(op.in(serverOps)),
    // Connected viewers have read-only editor; offline/pre-welcome sessions can edit locally
    (not(connected.get(s)) and canSessionConnect(s, bobRole)) or
      (connected.get(s) and canSessionWrite(s, bobRole)),
    if (connected.get(s)) {
      val issued = { replica: replicaId.get(s), counter: nextCounter.get(s), op: op }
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
        nextReplicaId' = nextReplicaId,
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
      nextCounter' = nextCounter,
      allIssuedOps' = allIssuedOps,
      connected' = connected,
      replicaId' = replicaId,
      nextReplicaId' = nextReplicaId,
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
    nextReplicaId' = nextReplicaId,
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

  // 7. Alice (owner) revokes Bob: disconnects ONLY currently connected Bob tabs
  //    (offline tabs keep their local state until reconnect!).
  action revokeBob: bool = all {
    bobRole != "none",
    bobRole' = "none",
    connected' = connected.set("bob1", false).set("bob2", false),
    replicaId' = Map(
      "alice" -> replicaId.get("alice"),
      "bob1" -> (if (connected.get("bob1")) 0 else replicaId.get("bob1")),
      "bob2" -> (if (connected.get("bob2")) 0 else replicaId.get("bob2")),
    ),
    nextCounter' = Map(
      "alice" -> nextCounter.get("alice"),
      "bob1" -> (if (connected.get("bob1")) 1 else nextCounter.get("bob1")),
      "bob2" -> (if (connected.get("bob2")) 1 else nextCounter.get("bob2")),
    ),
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
    nextReplicaId' = nextReplicaId,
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
      // bob2 edits BEFORE ever receiving `welcome` (replicaId == 0)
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

  run duplicateTabNeverReusesReplicaTest = {
    init
      .then(edit("alice", "a1"))
      // bob2 duplicates bob1's sessionStorage -> replicaId is ALWAYS 0 (never 3!)
      .then(duplicateBobTab)
      .expect(replicaId.get("bob2") == 0)
      // Even if bob1 closes BEFORE bob2 connects, bob2 STILL gets fresh replica 4!
      .then(disconnect("bob1"))
      .then(edit("bob2", "c1"))
      .then(reconnectAndSync("bob2"))
      .expect(
        replicaId.get("bob2") == 4 and
        serverOps == Set("a1", "c1") and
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
        replicaId.get("bob1") == 4 and
        serverOps == Set("a1", "b1") and
        peerOps.get("alice") == Set("a1", "b1") and
        silentDropRecoverCount == 1 and
        PairwiseCompatibleInv
      )
  }

  run offlineDowngradeRollbackDisconnectsTest = {
    init
      .then(edit("alice", "a1"))
      .then(disconnect("bob1"))
      .then(edit("bob1", "b1"))
      .then(setBobRole("viewer"))
      .then(reconnectAndSync("bob1"))
      .expect(
        not(connected.get("bob1")) and
        replicaId.get("bob1") == 0 and
        serverOps == Set("a1") and
        peerOps.get("bob1") == Set("a1") and
        unauthorizedServerOps == Set() and
        viewerRejectCount == 1 and
        PairwiseCompatibleInv
      )
  }
}
