/**
 * Real-Durable-Object & Real-SyncClient Model-Based Testing (`lemmascript-quint/connect`):
 *
 * Replays Quint traces from `specs/room.qnt` directly against:
 *   - The REAL bundled Cloudflare Worker + SQLite `NoteRoom` Durable Object in Miniflare
 *     (backed by `fugue-lemmascript` `SyncRoom` + SQLite `fugue_batches` & `replica_owners`)
 *   - Three REAL `SyncClient` instances (`fugue-lemmascript`, the exact sync controller
 *     used by `src/App.tsx`): `alice`, `bob1`, and `bob2` (exercising edit-before-welcome,
 *     duplicated-tab `sessionStorage` cloning WITH unsynced drafts & zero Web Locks,
 *     silent connection drops with in-flight edits, viewer rollback + resyncHello, and revocation).
 *
 * Every observed state field in `getState()` comes strictly from the real `NoteRoom` DO
 * and real `SyncClient` instances — zero shadow bookkeeping.
 */

import assert from "node:assert/strict";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { FugueDoc, parsePackedLog, SyncClient, type WirePackedOp } from "fugue-lemmascript";
import { convertV4MiniflareOptions, Miniflare, type WebSocket } from "miniflare";
import type { NoteSummary, ServerRoomMessage } from "../src/protocol.js";

async function loadConnect() {
  for (const dir of [
    process.env.LEMMASCRIPT_QUINT_ROOT,
    ".tooling/lemmascript-quint",
    "../lemmascript-quint",
  ].filter(Boolean) as string[]) {
    const local = resolve(dir, "dist/connect.js");
    if (existsSync(local)) return await import(pathToFileURL(local).href);
  }
  const pkg = "lemmascript-quint/connect";
  return await import(pkg);
}

const { runQuintMBT } = await loadConnect();

class CookieJar {
  private cookies = new Map<string, string>();

  absorb(res: { headers: { getSetCookie?(): string[] } }) {
    const setCookies = res.headers.getSetCookie?.() ?? [];
    for (const line of setCookies) {
      const [pair, ...attrs] = line.split(";").map((s) => s.trim());
      const eq = pair.indexOf("=");
      if (eq <= 0) continue;
      const name = pair.slice(0, eq);
      const val = pair.slice(eq + 1);
      const maxAge = attrs.find((a) => a.toLowerCase().startsWith("max-age="));
      if (maxAge && maxAge.split("=")[1] === "0") this.cookies.delete(name);
      else this.cookies.set(name, val);
    }
  }

  header(): string {
    return [...this.cookies.entries()].map(([k, v]) => `${k}=${v}`).join("; ");
  }
}

class WsInbox {
  private queue: ServerRoomMessage[] = [];
  private waiters: Array<(msg: ServerRoomMessage) => void> = [];

  constructor(readonly ws: WebSocket) {
    ws.accept();
    ws.addEventListener("message", ((ev: { data: unknown }) => {
      const parsed = JSON.parse(String(ev.data)) as ServerRoomMessage;
      const waiter = this.waiters.shift();
      if (waiter) waiter(parsed);
      else this.queue.push(parsed);
    }) as never);
  }

  send(msg: unknown) {
    this.ws.send(JSON.stringify(msg));
  }

  async nextWhere(
    pred: (m: ServerRoomMessage) => boolean,
    timeoutMs = 4000,
  ): Promise<ServerRoomMessage> {
    const deadline = Date.now() + timeoutMs;
    while (true) {
      const idx = this.queue.findIndex(pred);
      if (idx >= 0) return this.queue.splice(idx, 1)[0];
      const remaining = deadline - Date.now();
      if (remaining <= 0) {
        throw new Error(`Timed out waiting for WS message (queued: ${JSON.stringify(this.queue)})`);
      }
      const msg = await new Promise<ServerRoomMessage>((resolve, reject) => {
        const timer = setTimeout(
          () => reject(new Error("Timed out waiting for WS message")),
          remaining,
        );
        this.waiters.push((m) => {
          clearTimeout(timer);
          resolve(m);
        });
      });
      if (pred(msg)) return msg;
      this.queue.push(msg);
    }
  }

  close() {
    try {
      this.ws.close(1000, "done");
    } catch {
      // ignore
    }
  }
}

type SessionId = "alice" | "bob1" | "bob2";
const SESSIONS: SessionId[] = ["alice", "bob1", "bob2"];

const OP_TO_CHAR: Record<string, string> = {
  a1: "A",
  a2: "B",
  b1: "X",
  b2: "Y",
  c1: "P",
  c2: "Q",
};
const CHAR_TO_OP: Record<string, string> = {
  A: "a1",
  B: "a2",
  X: "b1",
  Y: "b2",
  P: "c1",
  Q: "c2",
};

function assertNoDuplicateChars(text: string, label: string, traceLog: string[] = []) {
  const seen = new Set<string>();
  for (const ch of text) {
    assert.equal(
      seen.has(ch),
      false,
      `Duplicated character '${ch}' detected in ${label}: ${JSON.stringify(text)}\nTrace:\n${traceLog.join("\n")}`,
    );
    seen.add(ch);
  }
}

function textToOpSet(text: string): string[] {
  const ops = new Set<string>();
  for (const ch of text) {
    if (CHAR_TO_OP[ch]) ops.add(CHAR_TO_OP[ch]);
  }
  return [...ops].sort();
}

function getVar(s: Record<string, unknown>, name: string): unknown {
  return s[name] ?? s[`room_protocol::${name}`];
}

function toSortedArray(x: unknown): string[] {
  if (x instanceof Set) return [...(x as Set<string>)].sort();
  if (Array.isArray(x)) return [...x].map(String).sort();
  return [];
}

function mapGet<T>(m: unknown, key: string): T {
  if (m instanceof Map) return m.get(key) as T;
  return (m as Record<string, T>)[key];
}

const nTraces = Number(process.env.MBT_TRACES ?? "150");

// Boot ONE real Miniflare instance with SQLite Durable Objects for all MBT traces
const dir = mkdtempSync(join(tmpdir(), "chorus-mbt-"));
const mf = new Miniflare({
  ...convertV4MiniflareOptions({
    name: "chorus-mbt",
    modules: true,
    scriptPath: "dist/worker/index.js",
    compatibilityDate: "2026-11-30",
    bindings: {
      DEV_AUTH: "local",
      AUTH_SECRET: "chorus-mbt-secret-at-least-16-chars",
    },
    durableObjects: {
      NOTE_ROOMS: { className: "NoteRoom", useSQLite: true },
      USER_INDEX: { className: "UserIndex", useSQLite: true },
    },
    durableObjectsPersist: dir,
  }),
  resourcePersistencePath: dir,
});

async function api(
  jar: CookieJar,
  path: string,
  init: { method?: string; body?: string; headers?: Record<string, string> } = {},
) {
  const headers: Record<string, string> = { ...(init.headers ?? {}) };
  if (jar.header()) headers["Cookie"] = jar.header();
  if (init.body && !headers["Content-Type"]) headers["Content-Type"] = "application/json";
  const res = await mf.dispatchFetch(`http://127.0.0.1:8787${path}`, { ...init, headers });
  jar.absorb(res);
  return res;
}

async function openWs(jar: CookieJar, path: string): Promise<WsInbox> {
  const res = await mf.dispatchFetch(`http://127.0.0.1:8787${path}`, {
    headers: { Upgrade: "websocket", Cookie: jar.header() },
  });
  assert.equal(res.status, 101, `Expected 101 WS upgrade for ${path}, got ${res.status}`);
  return new WsInbox(res.webSocket!);
}

async function signIn(jar: CookieJar, email: string) {
  const startRes = await api(jar, "/api/auth/start", {
    method: "POST",
    body: JSON.stringify({ email }),
  });
  const { devCode } = (await startRes.json()) as { devCode: string };
  const verifyRes = await api(jar, "/api/auth/verify", {
    method: "POST",
    body: JSON.stringify({ code: devCode }),
  });
  assert.equal(verifyRes.status, 200);
}

try {
  const aliceJar = new CookieJar();
  const bobJar = new CookieJar();
  await signIn(aliceJar, "alice@example.com");
  await signIn(bobJar, "bob@example.com");

  const activeInboxes = new Set<WsInbox>();
  const closeAllInboxes = () => {
    for (const box of activeInboxes) box.close();
    activeInboxes.clear();
  };

  const result = await runQuintMBT({
    spec: "specs/room.qnt",
    main: "room_protocol",
    nTraces,
    maxSteps: 20,
    invariant: "RoomSafety",
    requiredActions: [
      "disconnect",
      "dropConnectionSilently",
      "duplicateBobTab",
      "reconnectAndSync",
      "edit",
      "setBobRole",
      "revokeBob",
    ],
    createDriver() {
      let noteId = "init";
      let clients: Record<SessionId, SyncClient> = {
        alice: new SyncClient({ roomId: noteId }),
        bob1: new SyncClient({ roomId: noteId }),
        bob2: new SyncClient({ roomId: noteId }),
      };
      let sockets: Record<SessionId, WsInbox | null> = {
        alice: null,
        bob1: null,
        bob2: null,
      };
      let serverRoleForBob: "editor" | "viewer" | "none" = "editor";
      let traceLog: string[] = [];

      const jarFor = (s: SessionId) => (s === "alice" ? aliceJar : bobJar);

      const closeSocketOnly = (s: SessionId) => {
        const box = sockets[s];
        if (box) {
          box.close();
          activeInboxes.delete(box);
          sockets[s] = null;
        }
      };

      const closeSession = (s: SessionId) => {
        closeSocketOnly(s);
        clients[s].onDisconnect();
      };

      const awaitAckAndBroadcasts = async (sender: SessionId) => {
        const ackPromise = sockets[sender]!
          .nextWhere((m) => m.type === "ack")
          .then((m) => {
            const ack = m as Extract<ServerRoomMessage, { type: "ack" }>;
            const { needsResync } = clients[sender].onAck(ack);
            assert.equal(needsResync, false);
          });

        const otherConnected = SESSIONS.filter((p) => p !== sender && sockets[p] !== null);
        const peerPromises = otherConnected.map(async (p) => {
          const msg = (await sockets[p]!.nextWhere((m) => m.type === "ops")) as Extract<
            ServerRoomMessage,
            { type: "ops" }
          >;
          clients[p].onRemoteOps(msg.ops);
        });

        await Promise.all([ackPromise, ...peerPromises]);
      };

      const connectAndWelcome = async (s: SessionId) => {
        const rc = clients[s];
        const ws = await openWs(jarFor(s), `/api/notes/${noteId}/ws`);
        activeInboxes.add(ws);
        sockets[s] = ws;

        ws.send(rc.createHelloMessage());
        const welcome = (await ws.nextWhere((m) => m.type === "welcome")) as Extract<
          ServerRoomMessage,
          { type: "welcome" }
        >;
        const { opsToSend, mismatch } = rc.onWelcome(welcome);
        assert.equal(mismatch, null);
        return { ws, opsToSend };
      };

      return {
        async step(action: string, picks: Record<string, unknown>) {
          if (action === "init") {
            traceLog = ["init"];
            closeAllInboxes();
            sockets = { alice: null, bob1: null, bob2: null };
            serverRoleForBob = "editor";

            const created = (await (
              await api(aliceJar, "/api/notes", {
                method: "POST",
                body: JSON.stringify({ title: "MBT Note" }),
              })
            ).json()) as NoteSummary;
            noteId = created.id;

            clients = {
              alice: new SyncClient({ roomId: noteId }),
              bob1: new SyncClient({ roomId: noteId }),
              bob2: new SyncClient({ roomId: noteId }),
            };

            const inv = await api(aliceJar, `/api/notes/${noteId}/members`, {
              method: "POST",
              body: JSON.stringify({ email: "bob@example.com", role: "editor" }),
            });
            assert.equal(inv.status, 200);

            await connectAndWelcome("alice");
            await connectAndWelcome("bob1");
            // bob2 intentionally stays disconnected (pre-welcome) with its own 52-bit replicaId!
            return;
          }

          traceLog.push(`${action}(${JSON.stringify(picks)})`);

          if (action === "disconnect") {
            const s = String(picks.s) as SessionId;
            closeSession(s);
            return;
          }

          if (action === "dropConnectionSilently") {
            const symOp = String(picks.op);
            const s: SessionId = symOp.startsWith("a")
              ? "alice"
              : symOp.startsWith("b")
                ? "bob1"
                : "bob2";
            // Drop socket silently BEFORE SyncClient learns it is offline!
            closeSocketOnly(s);
            // Client still thinks it is connected -> produces in-flight ops that never reach server
            const { opsToSend } = clients[s].insert(0, OP_TO_CHAR[symOp]);
            assert.ok(opsToSend.length > 0);
            // Now client notices the disconnect
            clients[s].onDisconnect();
            return;
          }

          if (action === "duplicateBobTab") {
            // Real browser clone WITHOUT Web Locks: keeps bob1's full snapshot (including unsynced ops!)
            // and automatically mints a fresh 52-bit CSPRNG replicaId for bob2's future edits!
            const cloned = SyncClient.load(clients.bob1.save(), { roomId: noteId });
            assert.notEqual(cloned.getReplicaId(), clients.bob1.getReplicaId());
            clients.bob2 = cloned;
            return;
          }

          if (action === "edit") {
            const symOp = String(picks.op);
            const s: SessionId = symOp.startsWith("a")
              ? "alice"
              : symOp.startsWith("b")
                ? "bob1"
                : "bob2";
            const ch = OP_TO_CHAR[symOp];
            const { opsToSend } = clients[s].insert(0, ch);
            if (opsToSend.length > 0 && sockets[s]) {
              sockets[s]!.send({ type: "ops", ops: opsToSend });
              await awaitAckAndBroadcasts(s);
            }
            return;
          }

          if (action === "reconnectAndSync") {
            const s = String(picks.s) as SessionId;
            const { ws, opsToSend } = await connectAndWelcome(s);
            if (opsToSend.length === 0) return;

            ws.send({ type: "ops", ops: opsToSend });
            if (s !== "alice" && serverRoleForBob === "viewer") {
              const rej = (await ws.nextWhere((m) => m.type === "rejected")) as Extract<
                ServerRoomMessage,
                { type: "rejected" }
              >;
              const rb = clients[s].onRejected(rej);
              assert.equal(rb.ignored, false);
              // Matches App.tsx: send resyncHello on the SAME open socket and await welcome!
              ws.send(rb.resyncHello);
              const resyncWelcome = (await ws.nextWhere((m) => m.type === "welcome")) as Extract<
                ServerRoomMessage,
                { type: "welcome" }
              >;
              const w2 = clients[s].onWelcome(resyncWelcome);
              assert.equal(w2.mismatch, null);
              assert.equal(w2.opsToSend.length, 0);
            } else {
              await awaitAckAndBroadcasts(s);
            }
            return;
          }

          if (action === "setBobRole") {
            const role = String(picks.r) as "editor" | "viewer";
            const res = await api(aliceJar, `/api/notes/${noteId}/members`, {
              method: "POST",
              body: JSON.stringify({ email: "bob@example.com", role }),
            });
            assert.equal(res.status, 200);
            serverRoleForBob = role;
            return;
          }

          if (action === "revokeBob") {
            const res = await api(
              aliceJar,
              `/api/notes/${noteId}/members/${encodeURIComponent("bob@example.com")}`,
              { method: "DELETE" },
            );
            assert.equal(res.status, 200);
            serverRoleForBob = "none";
            // Only currently connected Bob tabs receive `{ type: "revoked" }`!
            // Offline Bob tabs keep their local state (exact real App.tsx behavior!).
            for (const tab of ["bob1", "bob2"] as const) {
              if (sockets[tab]) {
                const rev = (await sockets[tab]!.nextWhere(
                  (m) => m.type === "revoked",
                )) as Extract<ServerRoomMessage, { type: "revoked" }>;
                clients[tab].onRejected({
                  type: "rejected",
                  reason: rev.reason,
                  fullOps: [],
                  serverSyncState: { vv: {}, dots: [], deleted: [] },
                });
                closeSession(tab);
              }
            }
            return;
          }
        },

        async getState() {
          const stateRes = await api(aliceJar, `/api/notes/${noteId}`);
          assert.equal(stateRes.status, 200);
          const serverData = (await stateRes.json()) as {
            note: NoteSummary;
            text: string;
            ops: WirePackedOp[];
          };

          const serverDoc = new FugueDoc(1);
          const parsedServerOps = parsePackedLog(serverData.ops);
          assert.ok(parsedServerOps !== null, "Server /state must return valid v3 packed ops");
          serverDoc.applyPackedDelta(parsedServerOps);

          // Unique 52-bit CSPRNG replica IDs across all 3 SyncClient instances!
          const repIds = new Set(SESSIONS.map((s) => clients[s].getReplicaId()));
          assert.equal(repIds.size, SESSIONS.length, "SyncClient instances must have unique replica IDs");

          // Catch any doubled text (e.g. "XX" / "ABYXYX") that set comparison would hide!
          assertNoDuplicateChars(serverData.text, "server", traceLog);
          for (const s of SESSIONS) {
            if (clients[s].isConnected()) {
              assertNoDuplicateChars(clients[s].getText(), s, traceLog);
            }
          }

          const serverOps = textToOpSet(serverData.text);
          const peerOps = {
            alice: textToOpSet(clients.alice.getText()),
            bob1: textToOpSet(clients.bob1.getText()),
            bob2: textToOpSet(clients.bob2.getText()),
          };

          // Bit-for-bit Fugue tree convergence check for every connected session!
          for (const s of SESSIONS) {
            if (clients[s].isConnected()) {
              assert.equal(
                FugueDoc.treesEqual(clients[s].getDoc(), serverDoc),
                true,
                `Connected session ${s} Fugue tree diverged from real NoteRoom DO!`,
              );
            }
          }

          const realBobMember = serverData.note.members.find((m) => m.email === "bob@example.com");
          return {
            serverOps,
            bobRole: realBobMember ? realBobMember.role : "none",
            connected: {
              alice: clients.alice.isConnected(),
              bob1: clients.bob1.isConnected(),
              bob2: clients.bob2.isConnected(),
            },
            peerOps,
          };
        },
      };
    },
    extractSpecState(decoded: Record<string, unknown>) {
      const connected = getVar(decoded, "connected");
      const peerOps = getVar(decoded, "peerOps");
      return {
        serverOps: toSortedArray(getVar(decoded, "serverOps")),
        bobRole: String(getVar(decoded, "bobRole")),
        connected: {
          alice: Boolean(mapGet<boolean>(connected, "alice")),
          bob1: Boolean(mapGet<boolean>(connected, "bob1")),
          bob2: Boolean(mapGet<boolean>(connected, "bob2")),
        },
        peerOps: {
          alice: toSortedArray(mapGet(peerOps, "alice")),
          bob1: toSortedArray(mapGet(peerOps, "bob1")),
          bob2: toSortedArray(mapGet(peerOps, "bob2")),
        },
      };
    },
  });

  closeAllInboxes();
  console.log(
    `Chorus real-DO + real-SyncClient MBT passed: ${result.tracesReplayed} traces / ${result.totalSteps} steps!`,
  );
  console.log("Action coverage:", result.actionCounts);
} finally {
  await mf.dispose();
  rmSync(dir, { recursive: true, force: true });
}
