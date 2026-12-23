/**
 * Real-Durable-Object Model-Based Testing (`lemmascript-quint/connect`):
 *
 * Replays Quint traces from `specs/room.qnt` directly against the REAL bundled
 * Cloudflare Worker + SQLite `NoteRoom` Durable Object in Miniflare with real
 * WebSockets and real `FugueDoc` instances (`fugue-lemmascript`), verifying:
 *   - Exact op-set equality between Quint spec and real `NoteRoom` + peer `FugueDoc`s
 *   - Bit-for-bit `FugueDoc.treesEqual` convergence whenever peers are synced
 *   - Offline Dotted Version Vector delta sync on reconnect
 *   - Viewer downgrade rejection & rollback + instant WebSocket revocation
 */

import assert from "node:assert/strict";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { FugueDoc, type FugueOp } from "fugue-lemmascript";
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

  async nextWhere(pred: (m: ServerRoomMessage) => boolean, timeoutMs = 4000): Promise<ServerRoomMessage> {
    const deadline = Date.now() + timeoutMs;
    while (true) {
      const idx = this.queue.findIndex(pred);
      if (idx >= 0) return this.queue.splice(idx, 1)[0];
      const remaining = deadline - Date.now();
      if (remaining <= 0) {
        throw new Error(`Timed out waiting for WS message (queued: ${JSON.stringify(this.queue)})`);
      }
      const msg = await new Promise<ServerRoomMessage>((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error("Timed out waiting for WS message")), remaining);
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

const OP_TO_CHAR: Record<string, string> = { a1: "A", a2: "B", b1: "X", b2: "Y" };
const CHAR_TO_OP: Record<string, string> = { A: "a1", B: "a2", X: "b1", Y: "b2" };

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
    nTraces: 20,
    maxSteps: 20,
    invariant: "RoomSafety",
    requiredActions: [
      "disconnect",
      "reconnectAndSync",
      "edit",
      "setBobRole",
      "revokeBob",
    ],
    createDriver() {
      let noteId = "";
      let aliceDoc = new FugueDoc(2);
      let bobDoc = new FugueDoc(3);
      let aliceReplicaId = 2;
      let bobReplicaId = 3;
      let provisionalReplica = 1000;
      let aliceWs: WsInbox | null = null;
      let bobWs: WsInbox | null = null;
      let bobRole: "editor" | "viewer" | "none" = "editor";
      let peerRejected = { alice: false, bob: false };

      const connectPeer = async (peer: "alice" | "bob") => {
        const jar = peer === "alice" ? aliceJar : bobJar;
        const rep = peer === "alice" ? aliceReplicaId : bobReplicaId;
        const qs = rep >= 2 ? `?replicaId=${rep}` : "";
        const box = await openWs(jar, `/api/notes/${noteId}/ws${qs}`);
        activeInboxes.add(box);
        if (peer === "alice") aliceWs = box;
        else bobWs = box;
        return box;
      };

      const closePeer = (peer: "alice" | "bob") => {
        const box = peer === "alice" ? aliceWs : bobWs;
        if (box) {
          box.close();
          activeInboxes.delete(box);
          if (peer === "alice") aliceWs = null;
          else bobWs = null;
        }
      };

      const syncBarrier = async (ws: WsInbox, doc: FugueDoc) => {
        ws.send({ type: "sync", syncState: doc.getSyncState() });
        await ws.nextWhere((m) => m.type === "welcome");
      };

      return {
        async step(action: string, picks: Record<string, unknown>) {
          if (action === "init") {
            closeAllInboxes();
            aliceWs = null;
            bobWs = null;
            bobRole = "editor";
            peerRejected = { alice: false, bob: false };

            const created = (await (
              await api(aliceJar, "/api/notes", {
                method: "POST",
                body: JSON.stringify({ title: "MBT Note" }),
              })
            ).json()) as NoteSummary;
            noteId = created.id;

            const inv = await api(aliceJar, `/api/notes/${noteId}/members`, {
              method: "POST",
              body: JSON.stringify({ email: "bob@example.com", role: "editor" }),
            });
            assert.equal(inv.status, 200);

            aliceWs = await openWs(aliceJar, `/api/notes/${noteId}/ws`);
            activeInboxes.add(aliceWs);
            aliceWs.send({ type: "sync", syncState: { vv: {}, dots: [], deleted: [] } });
            const aw = (await aliceWs.nextWhere((m) => m.type === "welcome")) as Extract<
              ServerRoomMessage,
              { type: "welcome" }
            >;
            aliceReplicaId = aw.replicaId;
            aliceDoc = new FugueDoc(aliceReplicaId);

            bobWs = await openWs(bobJar, `/api/notes/${noteId}/ws`);
            activeInboxes.add(bobWs);
            bobWs.send({ type: "sync", syncState: { vv: {}, dots: [], deleted: [] } });
            const bw = (await bobWs.nextWhere((m) => m.type === "welcome")) as Extract<
              ServerRoomMessage,
              { type: "welcome" }
            >;
            bobReplicaId = bw.replicaId;
            bobDoc = new FugueDoc(bobReplicaId);
            return;
          }

          if (action === "disconnect") {
            const peer = String(picks.p) as "alice" | "bob";
            closePeer(peer);
            return;
          }

          if (action === "edit") {
            const symOp = String(picks.op);
            const peer: "alice" | "bob" = symOp.startsWith("a") ? "alice" : "bob";
            const ch = OP_TO_CHAR[symOp];
            const doc = peer === "alice" ? aliceDoc : bobDoc;
            const ws = peer === "alice" ? aliceWs : bobWs;
            const otherWs = peer === "alice" ? bobWs : aliceWs;
            const otherDoc = peer === "alice" ? bobDoc : aliceDoc;

            // Insert at index 0 to stress concurrent edits at identical cursor!
            const ops = doc.insert(0, ch);
            if (ws) {
              peerRejected[peer] = false;
              ws.send({ type: "ops", ops });
              if (otherWs) {
                const broadcast = (await otherWs.nextWhere((m) => m.type === "ops")) as Extract<
                  ServerRoomMessage,
                  { type: "ops" }
                >;
                otherDoc.applyRemoteOps(broadcast.ops);
              } else {
                await syncBarrier(ws, doc);
              }
            }
            return;
          }

          if (action === "reconnectAndSync") {
            const peer = String(picks.p) as "alice" | "bob";
            const doc = peer === "alice" ? aliceDoc : bobDoc;
            const otherWs = peer === "alice" ? bobWs : aliceWs;
            const otherDoc = peer === "alice" ? bobDoc : aliceDoc;

            const ws = await connectPeer(peer);
            ws.send({ type: "sync", syncState: doc.getSyncState() });
            const welcome = (await ws.nextWhere((m) => m.type === "welcome")) as Extract<
              ServerRoomMessage,
              { type: "welcome" }
            >;

            // Adopt fresh server-assigned replicaId if prior replicaId was burned on revocation
            if (peer === "bob" && welcome.replicaId !== bobDoc.replicaId) {
              bobReplicaId = welcome.replicaId;
              const rebuilt = new FugueDoc(bobReplicaId);
              rebuilt.applyRemoteOps(bobDoc.getOpLog());
              bobDoc = rebuilt;
            }
            const curDoc = peer === "alice" ? aliceDoc : bobDoc;

            if (welcome.delta.length > 0) {
              curDoc.applyDelta(welcome.delta);
            }
            const unsent = curDoc.exportDelta(welcome.serverSyncState);
            if (unsent.length === 0) {
              peerRejected[peer] = false;
              return;
            }

            ws.send({ type: "ops", ops: unsent });
            if (peer === "bob" && bobRole === "viewer") {
              const rej = (await ws.nextWhere((m) => m.type === "rejected")) as Extract<
                ServerRoomMessage,
                { type: "rejected" }
              >;
              const fresh = new FugueDoc(bobReplicaId);
              fresh.applyRemoteOps(rej.fullOps);
              bobDoc = fresh;
              peerRejected.bob = true;
            } else {
              peerRejected[peer] = false;
              if (otherWs) {
                const broadcast = (await otherWs.nextWhere((m) => m.type === "ops")) as Extract<
                  ServerRoomMessage,
                  { type: "ops" }
                >;
                otherDoc.applyRemoteOps(broadcast.ops);
              } else {
                await syncBarrier(ws, curDoc);
              }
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
            bobRole = role;
            return;
          }

          if (action === "revokeBob") {
            const res = await api(
              aliceJar,
              `/api/notes/${noteId}/members/${encodeURIComponent("bob@example.com")}`,
              { method: "DELETE" },
            );
            assert.equal(res.status, 200);
            bobRole = "none";
            if (bobWs) {
              await bobWs.nextWhere((m) => m.type === "rejected");
            }
            closePeer("bob");
            // Burn Bob's old replica ID (matches NoteRoom's minReplicaByEmail + App.tsx sessionStorage clear)
            bobReplicaId = 0;
            bobDoc = new FugueDoc(++provisionalReplica);
            peerRejected.bob = true;
            return;
          }
        },

        async getState() {
          const stateRes = await api(aliceJar, `/api/notes/${noteId}`);
          assert.equal(stateRes.status, 200);
          const serverData = (await stateRes.json()) as {
            note: NoteSummary;
            text: string;
            ops: FugueOp[];
          };

          const serverDoc = new FugueDoc(1);
          serverDoc.applyRemoteOps(serverData.ops);

          const serverOps = textToOpSet(serverData.text);
          const aliceOps = textToOpSet(aliceDoc.toString());
          const bobOps = textToOpSet(bobDoc.toString());

          // Strong Eventual Consistency check: bit-for-bit canonical Fugue tree identity!
          if (JSON.stringify(aliceOps) === JSON.stringify(serverOps)) {
            assert.equal(
              FugueDoc.treesEqual(aliceDoc, serverDoc),
              true,
              "Alice Fugue tree diverged from real NoteRoom DO!",
            );
          }
          if (JSON.stringify(bobOps) === JSON.stringify(serverOps) && bobRole !== "none") {
            assert.equal(
              FugueDoc.treesEqual(bobDoc, serverDoc),
              true,
              "Bob Fugue tree diverged from real NoteRoom DO!",
            );
          }

          const realBobMember = serverData.note.members.find((m) => m.email === "bob@example.com");
          return {
            serverOps,
            bobRole: realBobMember ? realBobMember.role : "none",
            connected: { alice: aliceWs !== null, bob: bobWs !== null },
            peerOps: { alice: aliceOps, bob: bobOps },
            peerRejected: { alice: peerRejected.alice, bob: peerRejected.bob },
          };
        },
      };
    },
    extractSpecState(decoded: Record<string, unknown>) {
      const connected = getVar(decoded, "connected");
      const peerOps = getVar(decoded, "peerOps");
      const peerRejected = getVar(decoded, "peerRejected");
      return {
        serverOps: toSortedArray(getVar(decoded, "serverOps")),
        bobRole: String(getVar(decoded, "bobRole")),
        connected: {
          alice: Boolean(mapGet<boolean>(connected, "alice")),
          bob: Boolean(mapGet<boolean>(connected, "bob")),
        },
        peerOps: {
          alice: toSortedArray(mapGet(peerOps, "alice")),
          bob: toSortedArray(mapGet(peerOps, "bob")),
        },
        peerRejected: {
          alice: Boolean(mapGet<boolean>(peerRejected, "alice")),
          bob: Boolean(mapGet<boolean>(peerRejected, "bob")),
        },
      };
    },
  });

  closeAllInboxes();
  console.log(
    `Chorus real-DO MBT passed: ${result.tracesReplayed} traces / ${result.totalSteps} steps replayed directly against real SQLite NoteRoom DO + FugueDocs!`,
  );
  console.log("Action coverage:", result.actionCounts);
} finally {
  await mf.dispose();
  rmSync(dir, { recursive: true, force: true });
}
