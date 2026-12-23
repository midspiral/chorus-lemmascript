// Chorus — Quint Multi-User & Multi-Tab Durable Object + Fugue CRDT Protocol
//
// Models 3 client sessions against one `NoteRoom` SQLite Durable Object:
//   - `alice` (owner)
//   - `bob1`  (collaborator tab 1)
//   - `bob2`  (collaborator tab 2 — starts unallocated for "edit before welcome"
//              and can also duplicate `bob1`'s sessionStorage snapshot!)
//
// Non-vacuous safety invariants (`RoomSafety`):
//   1. `NoUnauthorizedCommitInv` — no op rejected from a viewer/non-editor ever
//      appears in `serverOps` (`rejectedOps.intersect(serverOps) == Set()`).
//   2. `ConnectedSyncedInv`      — every connected session's ops equal `serverOps`.
//   3. `UniqueActiveReplicasInv` — no two connected sessions share a `replicaId`
//      (structurally enforcing Fugue's `PairwiseCompatible` assumption).
//   4. `RevokedNotConnectedInv`  — when Bob is revoked, neither `bob1` nor `bob2`
//      remains connected.

module room_protocol {
  pure val SESSIONS = Set("alice", "bob1", "bob2")
  pure val ALICE_OPS = Set("a1", "a2")
  pure val BOB1_OPS = Set("b1", "b2")
  pure val BOB2_OPS = Set("c1", "c2")
  pure val ROLES = Set("editor", "viewer")

  // Authoritative NoteRoom DO state
  var serverOps: Set[str]
  var bobRole: str // "editor" | "viewer" | "none"
  var nextReplicaId: int
  var minBobReplica: int

  // Per-session RoomClient state (observed directly from RoomClient in MBT)
  var connected: str -> bool
  var replicaId: str -> int // 0 = unassigned (pre-welcome)
  var peerOps: str -> Set[str]

  // Non-vacuous authorization tracking: records any op committed to serverOps
  // by a session whose current role does not permit writes (must always stay empty).
  var unauthorizedServerOps: Set[str]

  // Reachability witnesses
  var editBeforeWelcomeCount: int
  var duplicateTabMergeCount: int
  var offlineMergeCount: int
  var viewerRejectCount: int
  var revokeCount: int
  var convergedCount: int

  pure def isBob(s: str): bool = s == "bob1" or s == "bob2"

  pure def canSessionWrite(s: str, bRole: str): bool =
    if (s == "alice") true else bRole == "editor"

  pure def canSessionConnect(s: str, bRole: str): bool =
    if (s == "alice") true else bRole != "none"

  // ── Non-Vacuous Safety Invariants ────────────────────────────────────────

  val NoUnauthorizedCommitInv =
    unauthorizedServerOps == Set()

  val ConnectedSyncedInv =
    SESSIONS.forall(s => connected.get(s) implies peerOps.get(s) == serverOps)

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
    ConnectedSyncedInv and
    UniqueActiveReplicasInv and
    ValidRolesInv and
    RevokedNotConnectedInv

  // ── Witnesses ────────────────────────────────────────────────────────────

  val editBeforeWelcomeWitness = editBeforeWelcomeCount >= 1
  val duplicateTabMergeWitness = duplicateTabMergeCount >= 1
  val offlineMergeWitness = offlineMergeCount >= 1
  val viewerRejectWitness = viewerRejectCount >= 1
  val revokeWitness = revokeCount >= 1
  val convergedWitness = convergedCount >= 1

  // ── Init ─────────────────────────────────────────────────────────────────

  action init = all {
    serverOps' = Set(),
    bobRole' = "editor",
    nextReplicaId' = 4,
    minBobReplica' = 2,
    // alice (rep 2) & bob1 (rep 3) connected; bob2 starts unassigned (pre-welcome!)
    connected' = Map("alice" -> true, "bob1" -> true, "bob2" -> false),
    replicaId' = Map("alice" -> 2, "bob1" -> 3, "bob2" -> 0),
    peerOps' = Map("alice" -> Set(), "bob1" -> Set(), "bob2" -> Set()),
    unauthorizedServerOps' = Set(),
    editBeforeWelcomeCount' = 0,
    duplicateTabMergeCount' = 0,
    offlineMergeCount' = 0,
    viewerRejectCount' = 0,
    revokeCount' = 0,
    convergedCount' = 0,
  }

  // ── Actions ──────────────────────────────────────────────────────────────

  // 1. Session disconnects WebSocket (goes offline; local RoomClient stays intact)
  action disconnect(s: str): bool = all {
    connected.get(s),
    connected' = connected.set(s, false),
    serverOps' = serverOps,
    bobRole' = bobRole,
    nextReplicaId' = nextReplicaId,
    minBobReplica' = minBobReplica,
    replicaId' = replicaId,
    peerOps' = peerOps,
    unauthorizedServerOps' = unauthorizedServerOps,
    editBeforeWelcomeCount' = editBeforeWelcomeCount,
    duplicateTabMergeCount' = duplicateTabMergeCount,
    offlineMergeCount' = offlineMergeCount,
    viewerRejectCount' = viewerRejectCount,
    revokeCount' = revokeCount,
    convergedCount' = convergedCount,
  }

  // 2. Duplicate tab: disconnected `bob2` copies `bob1`'s exact sessionStorage snapshot
  //    (including `bob1`'s replicaId and peerOps!)
  action duplicateBobTab: bool = all {
    not(connected.get("bob2")),
    bobRole != "none",
    replicaId.get("bob1") >= 2,
    replicaId' = replicaId.set("bob2", replicaId.get("bob1")),
    peerOps' = peerOps.set("bob2", peerOps.get("bob1")),
    connected' = connected,
    serverOps' = serverOps,
    bobRole' = bobRole,
    nextReplicaId' = nextReplicaId,
    minBobReplica' = minBobReplica,
    unauthorizedServerOps' = unauthorizedServerOps,
    editBeforeWelcomeCount' = editBeforeWelcomeCount,
    duplicateTabMergeCount' = duplicateTabMergeCount,
    offlineMergeCount' = offlineMergeCount,
    viewerRejectCount' = viewerRejectCount,
    revokeCount' = revokeCount,
    convergedCount' = convergedCount,
  }

  // 3. Reconnect (or first connect for pre-welcome `bob2`) & perform DVV sync / re-IDing
  action reconnectAndSync(s: str): bool = all {
    not(connected.get(s)),
    canSessionConnect(s, bobRole),
    val req = replicaId.get(s)
    val minAllowed = if (isBob(s)) minBobReplica else 2
    val inUseByOther = SESSIONS.exists(o => o != s and connected.get(o) and replicaId.get(o) == req)
    val canReuse = req >= minAllowed and req < nextReplicaId and not(inUseByOther)
    val assigned = if (canReuse) req else nextReplicaId
    val nextNextRep = if (canReuse) nextReplicaId else nextReplicaId + 1
    val wasPreWelcome = req == 0
    val wasDuplicateCollision = req >= 2 and inUseByOther

    val myOps = peerOps.get(s)
    val unsent = myOps.exclude(serverOps)
    val canWrite = canSessionWrite(s, bobRole)

    if (unsent.size() == 0) {
      val nextPeers = peerOps.set(s, serverOps)
      all {
        connected' = connected.set(s, true),
        replicaId' = replicaId.set(s, assigned),
        nextReplicaId' = nextNextRep,
        serverOps' = serverOps,
        peerOps' = nextPeers,
        bobRole' = bobRole,
        minBobReplica' = minBobReplica,
        unauthorizedServerOps' = unauthorizedServerOps,
        editBeforeWelcomeCount' = editBeforeWelcomeCount,
        duplicateTabMergeCount' = duplicateTabMergeCount,
        offlineMergeCount' = offlineMergeCount,
        viewerRejectCount' = viewerRejectCount,
        revokeCount' = revokeCount,
        convergedCount' = convergedCount + (if (serverOps.size() >= 2 and SESSIONS.forall(p => nextPeers.get(p) == serverOps)) 1 else 0),
      }
    } else if (canWrite) {
      val nextServer = serverOps.union(unsent)
      val hadConcurrent = serverOps.exclude(myOps).size() > 0
      val nextPeers = SESSIONS.mapBy(p =>
        if (p == s) nextServer
        else if (connected.get(p)) peerOps.get(p).union(unsent)
        else peerOps.get(p)
      )
      val newlyCommitted = nextServer.exclude(serverOps)
      all {
        connected' = connected.set(s, true),
        replicaId' = replicaId.set(s, assigned),
        nextReplicaId' = nextNextRep,
        serverOps' = nextServer,
        peerOps' = nextPeers,
        bobRole' = bobRole,
        minBobReplica' = minBobReplica,
        unauthorizedServerOps' =
          if (not(canSessionWrite(s, bobRole)))
            unauthorizedServerOps.union(newlyCommitted)
          else
            unauthorizedServerOps,
        editBeforeWelcomeCount' = editBeforeWelcomeCount + (if (wasPreWelcome) 1 else 0),
        duplicateTabMergeCount' = duplicateTabMergeCount + (if (wasDuplicateCollision) 1 else 0),
        offlineMergeCount' = offlineMergeCount + (if (hadConcurrent) 1 else 0),
        viewerRejectCount' = viewerRejectCount,
        revokeCount' = revokeCount,
        convergedCount' = convergedCount + (if (nextServer.size() >= 2 and SESSIONS.forall(p => nextPeers.get(p) == nextServer)) 1 else 0),
      }
    } else {
      // Viewer attempted to flush offline ops -> NoteRoom rejects & rolls client back to serverOps!
      val nextServer = serverOps
      val newlyCommitted = nextServer.exclude(serverOps)
      all {
        connected' = connected.set(s, true),
        replicaId' = replicaId.set(s, assigned),
        nextReplicaId' = nextNextRep,
        serverOps' = nextServer,
        peerOps' = peerOps.set(s, nextServer),
        bobRole' = bobRole,
        minBobReplica' = minBobReplica,
        unauthorizedServerOps' =
          if (not(canSessionWrite(s, bobRole)))
            unauthorizedServerOps.union(newlyCommitted)
          else
            unauthorizedServerOps,
        editBeforeWelcomeCount' = editBeforeWelcomeCount,
        duplicateTabMergeCount' = duplicateTabMergeCount,
        offlineMergeCount' = offlineMergeCount,
        viewerRejectCount' = viewerRejectCount + 1,
        revokeCount' = revokeCount,
        convergedCount' = convergedCount,
      }
    },
  }

  // 4. Local edit (connected editor streams live; offline or pre-welcome session buffers locally!)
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
      val nextServer = serverOps.union(Set(op))
      val nextPeers = SESSIONS.mapBy(p =>
        if (p == s or connected.get(p)) peerOps.get(p).union(Set(op))
        else peerOps.get(p)
      )
      all {
        serverOps' = nextServer,
        peerOps' = nextPeers,
        connected' = connected,
        replicaId' = replicaId,
        nextReplicaId' = nextReplicaId,
        bobRole' = bobRole,
        minBobReplica' = minBobReplica,
        unauthorizedServerOps' =
          if (not(canSessionWrite(s, bobRole)))
            unauthorizedServerOps.union(Set(op))
          else
            unauthorizedServerOps,
        editBeforeWelcomeCount' = editBeforeWelcomeCount,
        duplicateTabMergeCount' = duplicateTabMergeCount,
        offlineMergeCount' = offlineMergeCount,
        viewerRejectCount' = viewerRejectCount,
        revokeCount' = revokeCount,
        convergedCount' = convergedCount + (if (nextServer.size() >= 2 and SESSIONS.forall(p => nextPeers.get(p) == nextServer)) 1 else 0),
      }
    } else all {
      serverOps' = serverOps,
      peerOps' = peerOps.set(s, peerOps.get(s).union(Set(op))),
      connected' = connected,
      replicaId' = replicaId,
      nextReplicaId' = nextReplicaId,
      bobRole' = bobRole,
      minBobReplica' = minBobReplica,
      unauthorizedServerOps' = unauthorizedServerOps,
      editBeforeWelcomeCount' = editBeforeWelcomeCount,
      duplicateTabMergeCount' = duplicateTabMergeCount,
      offlineMergeCount' = offlineMergeCount,
      viewerRejectCount' = viewerRejectCount,
      revokeCount' = revokeCount,
      convergedCount' = convergedCount,
    },
  }

  // 5. Alice (owner) sets Bob's role to "editor" or "viewer"
  action setBobRole(role: str): bool = all {
    role.in(ROLES),
    role != bobRole,
    bobRole' = role,
    serverOps' = serverOps,
    connected' = connected,
    replicaId' = replicaId,
    nextReplicaId' = nextReplicaId,
    minBobReplica' = minBobReplica,
    peerOps' = peerOps,
    unauthorizedServerOps' = unauthorizedServerOps,
    editBeforeWelcomeCount' = editBeforeWelcomeCount,
    duplicateTabMergeCount' = duplicateTabMergeCount,
    offlineMergeCount' = offlineMergeCount,
    viewerRejectCount' = viewerRejectCount,
    revokeCount' = revokeCount,
    convergedCount' = convergedCount,
  }

  // 6. Alice (owner) revokes Bob: burns Bob's replica IDs and disconnects ONLY
  //    currently connected Bob tabs (offline tabs keep local state until reconnect!)
  action revokeBob: bool = all {
    bobRole != "none",
    bobRole' = "none",
    minBobReplica' = nextReplicaId,
    connected' = connected.set("bob1", false).set("bob2", false),
    replicaId' = Map(
      "alice" -> replicaId.get("alice"),
      "bob1" -> (if (connected.get("bob1")) 0 else replicaId.get("bob1")),
      "bob2" -> (if (connected.get("bob2")) 0 else replicaId.get("bob2")),
    ),
    peerOps' = Map(
      "alice" -> peerOps.get("alice"),
      "bob1" -> (if (connected.get("bob1")) Set() else peerOps.get("bob1")),
      "bob2" -> (if (connected.get("bob2")) Set() else peerOps.get("bob2")),
    ),
    serverOps' = serverOps,
    nextReplicaId' = nextReplicaId,
    unauthorizedServerOps' = unauthorizedServerOps,
    editBeforeWelcomeCount' = editBeforeWelcomeCount,
    duplicateTabMergeCount' = duplicateTabMergeCount,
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
        editBeforeWelcomeCount == 1
      )
  }

  run duplicateTabReassignsReplicaTest = {
    init
      .then(edit("alice", "a1"))
      // bob2 duplicates bob1's sessionStorage (replicaId = 3), edits, and connects while bob1 is still connected!
      .then(duplicateBobTab)
      .expect(replicaId.get("bob2") == 3)
      .then(edit("bob2", "c1"))
      .then(reconnectAndSync("bob2"))
      .expect(
        replicaId.get("bob1") == 3 and
        replicaId.get("bob2") == 4 and
        serverOps == Set("a1", "c1") and
        duplicateTabMergeCount == 1
      )
  }

  run offlineDowngradeRollbackTest = {
    init
      .then(edit("alice", "a1"))
      .then(disconnect("bob1"))
      .then(edit("bob1", "b1"))
      .then(setBobRole("viewer"))
      .then(reconnectAndSync("bob1"))
      .expect(
        serverOps == Set("a1") and
        peerOps.get("bob1") == Set("a1") and
        unauthorizedServerOps == Set() and
        viewerRejectCount == 1
      )
  }
}
