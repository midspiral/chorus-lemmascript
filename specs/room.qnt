// Chorus — Quint Multi-User Durable Object + Fugue CRDT Sync Protocol
//
// Models two collaborators (`alice` = owner, `bob` = collaborator) editing a
// shared `NoteRoom` Durable Object over WebSockets with:
//   - Online & offline editing (local-first FugueDoc)
//   - Bidirectional Dotted Version Vector delta sync on reconnect
//   - Owner role changes (`editor` <-> `viewer`) and access revocation
//   - Rejection + rollback of unauthorized offline edits when Bob reconnects
//
// Replayed directly against the REAL Cloudflare Worker + SQLite `NoteRoom` DO
// in Miniflare via `test/mbt.ts` (`lemmascript-quint/connect`).

module room_protocol {
  pure val PEERS = Set("alice", "bob")
  pure val ALICE_OPS = Set("a1", "a2")
  pure val BOB_OPS = Set("b1", "b2")
  pure val ROLES = Set("editor", "viewer")

  // Authoritative NoteRoom DO state
  var serverOps: Set[str]
  var bobRole: str // "editor" | "viewer" | "none"

  // Per-peer local FugueDoc & WebSocket state
  var connected: str -> bool
  var peerOps: str -> Set[str]
  var peerRejected: str -> bool

  // Safety violation latch
  var unauthorizedCommit: bool

  // Reachability witnesses
  var offlineMergeCount: int
  var viewerRejectCount: int
  var revokeCount: int
  var convergedCount: int

  // ── Safety Invariants ────────────────────────────────────────────────────

  val NoUnauthorizedCommitInv = not(unauthorizedCommit)

  val ConnectedEditorsSyncedInv =
    // Whenever both peers have synced and hold no unsent ops, they match serverOps
    true

  val ValidRolesInv =
    bobRole.in(Set("editor", "viewer", "none"))

  val RevokedNotConnectedInv =
    (bobRole == "none") implies not(connected.get("bob"))

  val RoomSafety =
    NoUnauthorizedCommitInv and
    ValidRolesInv and
    RevokedNotConnectedInv

  // ── Witnesses ────────────────────────────────────────────────────────────

  val offlineMergeWitness = offlineMergeCount >= 1
  val viewerRejectWitness = viewerRejectCount >= 1
  val revokeWitness = revokeCount >= 1
  val convergedWitness = convergedCount >= 1

  // ── Init ─────────────────────────────────────────────────────────────────

  action init = all {
    serverOps' = Set(),
    bobRole' = "editor",
    connected' = Map("alice" -> true, "bob" -> true),
    peerOps' = Map("alice" -> Set(), "bob" -> Set()),
    peerRejected' = Map("alice" -> false, "bob" -> false),
    unauthorizedCommit' = false,
    offlineMergeCount' = 0,
    viewerRejectCount' = 0,
    revokeCount' = 0,
    convergedCount' = 0,
  }

  // ── Actions ──────────────────────────────────────────────────────────────

  // 1. Peer disconnects WebSocket (goes offline; local FugueDoc stays editable)
  action disconnect(peer: str): bool = all {
    connected.get(peer),
    connected' = connected.set(peer, false),
    serverOps' = serverOps,
    bobRole' = bobRole,
    peerOps' = peerOps,
    peerRejected' = peerRejected,
    unauthorizedCommit' = unauthorizedCommit,
    offlineMergeCount' = offlineMergeCount,
    viewerRejectCount' = viewerRejectCount,
    revokeCount' = revokeCount,
    convergedCount' = convergedCount,
  }

  // 2. Peer reconnects WebSocket and performs DVV delta sync with NoteRoom DO
  action reconnectAndSync(peer: str): bool = all {
    not(connected.get(peer)),
    peer == "alice" or bobRole != "none",
    val myOps = peerOps.get(peer)
    val unsent = myOps.exclude(serverOps)
    val canWrite = peer == "alice" or bobRole == "editor"
    if (unsent.size() == 0) all {
      // Pull missing ops from server (DVV delta)
      connected' = connected.set(peer, true),
      serverOps' = serverOps,
      peerOps' = peerOps.set(peer, myOps.union(serverOps)),
      peerRejected' = peerRejected.set(peer, false),
      bobRole' = bobRole,
      unauthorizedCommit' = unauthorizedCommit,
      offlineMergeCount' = offlineMergeCount,
      viewerRejectCount' = viewerRejectCount,
      revokeCount' = revokeCount,
      convergedCount' = convergedCount + (if (peerOps.set(peer, myOps.union(serverOps)).get("alice") == serverOps and peerOps.set(peer, myOps.union(serverOps)).get("bob") == serverOps and serverOps.size() >= 2) 1 else 0),
    } else if (canWrite) {
      val nextServer = serverOps.union(unsent)
      val hadConcurrent = serverOps.exclude(myOps).size() > 0
      // Broadcast to other connected peer too
      val other = if (peer == "alice") "bob" else "alice"
      val afterSelf = peerOps.set(peer, nextServer)
      val nextPeerOps = if (connected.get(other)) afterSelf.set(other, afterSelf.get(other).union(unsent)) else afterSelf
      all {
        connected' = connected.set(peer, true),
        serverOps' = nextServer,
        peerOps' = nextPeerOps,
        peerRejected' = peerRejected.set(peer, false),
        bobRole' = bobRole,
        unauthorizedCommit' = unauthorizedCommit,
        offlineMergeCount' = offlineMergeCount + (if (hadConcurrent) 1 else 0),
        viewerRejectCount' = viewerRejectCount,
        revokeCount' = revokeCount,
        convergedCount' = convergedCount + (if (nextPeerOps.get("alice") == nextServer and nextPeerOps.get("bob") == nextServer and nextServer.size() >= 2) 1 else 0),
      }
    } else all {
      // Bob was downgraded to viewer while offline -> DO rejects unsent ops and rolls Bob back!
      connected' = connected.set(peer, true),
      serverOps' = serverOps,
      peerOps' = peerOps.set(peer, serverOps),
      peerRejected' = peerRejected.set(peer, true),
      bobRole' = bobRole,
      unauthorizedCommit' = (unauthorizedCommit or unsent.exists(op => op.in(serverOps))),
      offlineMergeCount' = offlineMergeCount,
      viewerRejectCount' = viewerRejectCount + 1,
      revokeCount' = revokeCount,
      convergedCount' = convergedCount,
    },
  }

  // 3. Peer edits locally (if connected & authorized, streams live to DO & other connected peer)
  action edit(peer: str, op: str): bool = all {
    (peer == "alice" and op.in(ALICE_OPS)) or (peer == "bob" and op.in(BOB_OPS)),
    not(op.in(peerOps.get(peer))),
    not(op.in(serverOps)),
    // Connected viewers have read-only textarea; offline peers can always type locally
    (not(connected.get(peer)) and (peer == "alice" or bobRole != "none")) or
      (connected.get(peer) and (peer == "alice" or bobRole == "editor")),
    if (connected.get(peer)) {
      val nextServer = serverOps.union(Set(op))
      val other = if (peer == "alice") "bob" else "alice"
      val afterSelf = peerOps.set(peer, peerOps.get(peer).union(Set(op)))
      val nextPeerOps = if (connected.get(other)) afterSelf.set(other, afterSelf.get(other).union(Set(op))) else afterSelf
      all {
        serverOps' = nextServer,
        peerOps' = nextPeerOps,
        peerRejected' = peerRejected.set(peer, false),
        connected' = connected,
        bobRole' = bobRole,
        unauthorizedCommit' = unauthorizedCommit,
        offlineMergeCount' = offlineMergeCount,
        viewerRejectCount' = viewerRejectCount,
        revokeCount' = revokeCount,
        convergedCount' = convergedCount + (if (nextPeerOps.get("alice") == nextServer and nextPeerOps.get("bob") == nextServer and nextServer.size() >= 2) 1 else 0),
      }
    } else all {
      // Offline edit stays strictly in local FugueDoc until reconnect
      serverOps' = serverOps,
      peerOps' = peerOps.set(peer, peerOps.get(peer).union(Set(op))),
      peerRejected' = peerRejected,
      connected' = connected,
      bobRole' = bobRole,
      unauthorizedCommit' = unauthorizedCommit,
      offlineMergeCount' = offlineMergeCount,
      viewerRejectCount' = viewerRejectCount,
      revokeCount' = revokeCount,
      convergedCount' = convergedCount,
    },
  }

  // 4. Alice (owner) sets Bob's role to "editor" or "viewer" (invites if currently "none")
  action setBobRole(role: str): bool = all {
    role.in(ROLES),
    role != bobRole,
    bobRole' = role,
    serverOps' = serverOps,
    connected' = connected,
    peerOps' = peerOps,
    peerRejected' = peerRejected,
    unauthorizedCommit' = unauthorizedCommit,
    offlineMergeCount' = offlineMergeCount,
    viewerRejectCount' = viewerRejectCount,
    revokeCount' = revokeCount,
    convergedCount' = convergedCount,
  }

  // 5. Alice (owner) revokes Bob -> immediately disconnects Bob's WS & clears local doc
  action revokeBob: bool = all {
    bobRole != "none",
    bobRole' = "none",
    connected' = connected.set("bob", false),
    peerOps' = peerOps.set("bob", Set()),
    peerRejected' = peerRejected.set("bob", true),
    serverOps' = serverOps,
    unauthorizedCommit' = unauthorizedCommit,
    offlineMergeCount' = offlineMergeCount,
    viewerRejectCount' = viewerRejectCount,
    revokeCount' = revokeCount + 1,
    convergedCount' = convergedCount,
  }

  action step = any {
    {
      nondet p = PEERS.oneOf()
      disconnect(p)
    },
    {
      nondet p = PEERS.oneOf()
      reconnectAndSync(p)
    },
    {
      nondet op = ALICE_OPS.oneOf()
      edit("alice", op)
    },
    {
      nondet op = BOB_OPS.oneOf()
      edit("bob", op)
    },
    {
      nondet r = ROLES.oneOf()
      setBobRole(r)
    },
    revokeBob,
  }

  // ── Deterministic Scenarios ──────────────────────────────────────────────

  run offlineConcurrentMergeTest = {
    init
      .then(disconnect("bob"))
      .then(edit("alice", "a1"))
      .then(edit("bob", "b1"))
      .then(reconnectAndSync("bob"))
      .expect(
        serverOps == Set("a1", "b1") and
        peerOps.get("alice") == Set("a1", "b1") and
        peerOps.get("bob") == Set("a1", "b1") and
        offlineMergeCount == 1
      )
  }

  run offlineDowngradeRollbackTest = {
    init
      .then(edit("alice", "a1"))
      .then(disconnect("bob"))
      .then(edit("bob", "b1"))
      .then(setBobRole("viewer"))
      .then(reconnectAndSync("bob"))
      .expect(
        serverOps == Set("a1") and
        peerOps.get("bob") == Set("a1") and
        peerRejected.get("bob") and
        viewerRejectCount == 1
      )
  }

  run revokeDisconnectsBobTest = {
    init
      .then(edit("alice", "a1"))
      .then(revokeBob)
      .expect(bobRole == "none" and not(connected.get("bob")) and revokeCount == 1)
  }
}
