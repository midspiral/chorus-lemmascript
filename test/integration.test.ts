import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { FugueDoc, type FugueOp } from "fugue-lemmascript";
import { convertV4MiniflareOptions, Miniflare, type WebSocket } from "miniflare";
import type { IndexServerMessage, NoteSummary, ServerRoomMessage } from "../src/protocol.js";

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
      if (maxAge && maxAge.split("=")[1] === "0") {
        this.cookies.delete(name);
      } else {
        this.cookies.set(name, val);
      }
    }
  }

  header(): string {
    return [...this.cookies.entries()].map(([k, v]) => `${k}=${v}`).join("; ");
  }
}

class WsInbox<T> {
  private queue: T[] = [];
  private waiters: Array<(msg: T) => void> = [];
  closed = false;

  constructor(readonly ws: WebSocket) {
    ws.accept();
    ws.addEventListener("message", ((ev: { data: unknown }) => {
      const parsed = JSON.parse(String(ev.data)) as T;
      const waiter = this.waiters.shift();
      if (waiter) waiter(parsed);
      else this.queue.push(parsed);
    }) as never);
    ws.addEventListener("close", (() => {
      this.closed = true;
    }) as never);
  }

  send(msg: unknown) {
    this.ws.send(JSON.stringify(msg));
  }

  async nextWhere(pred: (m: T) => boolean, timeoutMs = 4000): Promise<T> {
    const deadline = Date.now() + timeoutMs;
    while (true) {
      const idx = this.queue.findIndex(pred);
      if (idx >= 0) {
        return this.queue.splice(idx, 1)[0];
      }
      const remaining = deadline - Date.now();
      if (remaining <= 0) {
        throw new Error(`Timed out waiting for WS message (queued: ${JSON.stringify(this.queue)})`);
      }
      const msg = await new Promise<T>((resolve, reject) => {
        const timer = setTimeout(
          () => reject(new Error(`Timed out waiting for WS message`)),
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

test("real Worker + SQLite Durable Objects: OTP auth, live WebSocket Fugue CRDT sync, offline DVV merge, undo, anchors, revocation, and restart persistence", async () => {
  const dir = mkdtempSync(join(tmpdir(), "chorus-cf-"));
  const make = () =>
    new Miniflare({
      ...convertV4MiniflareOptions({
        name: "chorus-test",
        modules: true,
        scriptPath: "dist/worker/index.js",
        compatibilityDate: "2026-11-30",
        bindings: {
          DEV_AUTH: "local",
          AUTH_SECRET: "chorus-test-secret-at-least-16-chars",
        },
        durableObjects: {
          NOTE_ROOMS: { className: "NoteRoom", useSQLite: true },
          USER_INDEX: { className: "UserIndex", useSQLite: true },
        },
        durableObjectsPersist: dir,
      }),
      resourcePersistencePath: dir,
    });

  let mf = make();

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

  async function openWs<T>(jar: CookieJar, path: string): Promise<WsInbox<T>> {
    const res = await mf.dispatchFetch(`http://127.0.0.1:8787${path}`, {
      headers: { Upgrade: "websocket", Cookie: jar.header() },
    });
    assert.equal(res.status, 101, `Expected 101 WS upgrade for ${path}, got ${res.status}`);
    return new WsInbox<T>(res.webSocket!);
  }

  async function signIn(jar: CookieJar, email: string) {
    const startRes = await api(jar, "/api/auth/start", {
      method: "POST",
      body: JSON.stringify({ email }),
    });
    assert.equal(startRes.status, 200);
    const { devCode } = (await startRes.json()) as { devCode?: string };
    assert.ok(devCode && /^\d{6}$/.test(devCode));

    const verifyRes = await api(jar, "/api/auth/verify", {
      method: "POST",
      body: JSON.stringify({ code: devCode }),
    });
    assert.equal(verifyRes.status, 200);
    return devCode;
  }

  try {
    const aliceJar = new CookieJar();
    const bobJar = new CookieJar();
    const attackerJar = new CookieJar();

    // 1. Cross-browser OTP replay rejected
    const startAlice = await api(aliceJar, "/api/auth/start", {
      method: "POST",
      body: JSON.stringify({ email: "alice@example.com" }),
    });
    const { devCode: aliceCode } = (await startAlice.json()) as { devCode: string };
    const replay = await api(attackerJar, "/api/auth/verify", {
      method: "POST",
      body: JSON.stringify({ code: aliceCode }),
    });
    assert.equal(replay.status, 401);

    const verifyAlice = await api(aliceJar, "/api/auth/verify", {
      method: "POST",
      body: JSON.stringify({ code: aliceCode }),
    });
    assert.equal(verifyAlice.status, 200);
    await signIn(bobJar, "bob@example.com");

    // 2. Bob connects to UserIndex WebSocket (zero-polling sidebar!)
    const bobIndexWs = await openWs<IndexServerMessage>(bobJar, "/api/index/ws");
    const initialBobList = await bobIndexWs.nextWhere((m) => m.type === "notes");
    assert.equal(initialBobList.notes.length, 0);

    // Alice creates a note and shares it with Bob as editor
    const createRes = await api(aliceJar, "/api/notes", {
      method: "POST",
      body: JSON.stringify({ title: "Design Doc" }),
    });
    assert.equal(createRes.status, 201);
    const note = (await createRes.json()) as NoteSummary;
    assert.equal(note.title, "Design Doc");
    assert.equal(note.myRole, "owner");

    // Uninvited attacker cannot connect to NoteRoom WebSocket
    const attWsRes = await mf.dispatchFetch(`http://127.0.0.1:8787/api/notes/${note.id}/ws`, {
      headers: { Upgrade: "websocket", Cookie: attackerJar.header() },
    });
    assert.equal(attWsRes.status, 401);

    // Uninvited Bob gets 403 before invite
    const bobBeforeInvite = await mf.dispatchFetch(
      `http://127.0.0.1:8787/api/notes/${note.id}/ws`,
      { headers: { Upgrade: "websocket", Cookie: bobJar.header() } },
    );
    assert.equal(bobBeforeInvite.status, 403);

    // Alice invites Bob -> Bob's UserIndex WebSocket immediately pushes the shared note!
    const inviteRes = await api(aliceJar, `/api/notes/${note.id}/members`, {
      method: "POST",
      body: JSON.stringify({ email: "bob@example.com", role: "editor" }),
    });
    assert.equal(inviteRes.status, 200);
    const pushedToBob = await bobIndexWs.nextWhere(
      (m) => m.type === "notes" && m.notes.some((n) => n.id === note.id),
    );
    assert.equal(pushedToBob.notes[0].myRole, "editor");
    bobIndexWs.close();

    // 3. Live WebSocket Fugue CRDT sync + Non-Interleaving + Anchored Cursor Stability
    const aliceWs = await openWs<ServerRoomMessage>(aliceJar, `/api/notes/${note.id}/ws`);
    const bobWs = await openWs<ServerRoomMessage>(bobJar, `/api/notes/${note.id}/ws`);

    aliceWs.send({ type: "sync", syncState: { vv: {}, dots: [], deleted: [] } });
    const aliceWelcome = (await aliceWs.nextWhere((m) => m.type === "welcome")) as Extract<
      ServerRoomMessage,
      { type: "welcome" }
    >;
    bobWs.send({ type: "sync", syncState: { vv: {}, dots: [], deleted: [] } });
    const bobWelcome = (await bobWs.nextWhere((m) => m.type === "welcome")) as Extract<
      ServerRoomMessage,
      { type: "welcome" }
    >;
    assert.notEqual(aliceWelcome.replicaId, bobWelcome.replicaId);

    const aliceDoc = new FugueDoc(aliceWelcome.replicaId);
    const bobDoc = new FugueDoc(bobWelcome.replicaId);

    // Shared base "[]"
    const baseOps = aliceDoc.insert(0, "[]");
    aliceWs.send({ type: "ops", ops: baseOps });
    const bobGotBase = (await bobWs.nextWhere((m) => m.type === "ops")) as Extract<
      ServerRoomMessage,
      { type: "ops" }
    >;
    bobDoc.applyRemoteOps(bobGotBase.ops);
    assert.equal(bobDoc.toString(), "[]");

    // 4. Offline disconnect + concurrent edits at exact same cursor + DVV delta sync on reconnect!
    aliceWs.close();
    // Alice edits offline at index 1 ("hello"); Bob edits online at index 1 ("world")
    const aliceAnchor = aliceDoc.createAnchor(1, "right"); // anchor right after '['
    aliceDoc.insert(1, "hello");
    const bobOfflineConcurrentOps = bobDoc.insert(1, "world");
    bobWs.send({ type: "ops", ops: bobOfflineConcurrentOps });
    assert.equal(aliceDoc.toString(), "[hello]");
    assert.equal(bobDoc.toString(), "[world]");

    // Alice reconnects with her replicaId and performs bidirectional DVV delta sync
    const aliceWs2 = await openWs<ServerRoomMessage>(
      aliceJar,
      `/api/notes/${note.id}/ws?replicaId=${aliceWelcome.replicaId}`,
    );
    aliceWs2.send({ type: "sync", syncState: aliceDoc.getSyncState() });
    const aliceReWelcome = (await aliceWs2.nextWhere((m) => m.type === "welcome")) as Extract<
      ServerRoomMessage,
      { type: "welcome" }
    >;
    // Server delta ships ONLY Bob's 5 ops (not Alice's base "[]")
    assert.equal(aliceReWelcome.delta.length, 5);
    aliceDoc.applyDelta(aliceReWelcome.delta);

    // Alice pushes ONLY her 5 offline ops to NoteRoom
    const aliceDelta = aliceDoc.exportDelta(aliceReWelcome.serverSyncState);
    assert.equal(aliceDelta.length, 5);
    aliceWs2.send({ type: "ops", ops: aliceDelta });

    const bobGotAliceDelta = (await bobWs.nextWhere((m) => m.type === "ops")) as Extract<
      ServerRoomMessage,
      { type: "ops" }
    >;
    bobDoc.applyRemoteOps(bobGotAliceDelta.ops);

    // Exact bit-for-bit Fugue tree convergence & zero character interleaving!
    assert.equal(FugueDoc.treesEqual(aliceDoc, bobDoc), true);
    assert.ok(
      aliceDoc.toString() === "[helloworld]" || aliceDoc.toString() === "[worldhello]",
      `Unexpected interleaved text: ${aliceDoc.toString()}`,
    );
    // Anchored cursor stays valid & pinned right after '['
    assert.equal(aliceDoc.resolveAnchor(aliceAnchor), 1);

    // 5. Local-only collaborative Undo: Alice undoes "hello" -> Bob keeps "world"!
    const undoOps = aliceDoc.undo();
    aliceWs2.send({ type: "ops", ops: undoOps });
    const bobGotUndo = (await bobWs.nextWhere((m) => m.type === "ops")) as Extract<
      ServerRoomMessage,
      { type: "ops" }
    >;
    bobDoc.applyRemoteOps(bobGotUndo.ops);
    assert.equal(aliceDoc.toString(), "[world]");
    assert.equal(bobDoc.toString(), "[world]");
    assert.equal(FugueDoc.treesEqual(aliceDoc, bobDoc), true);

    // 6. Offline role downgrade to viewer -> NoteRoom rejects Bob's offline ops & rolls back!
    bobWs.close();
    const downgradeRes = await api(aliceJar, `/api/notes/${note.id}/members`, {
      method: "POST",
      body: JSON.stringify({ email: "bob@example.com", role: "viewer" }),
    });
    assert.equal(downgradeRes.status, 200);

    // Bob types offline while downgraded
    const bobIllegalOps: FugueOp[] = bobDoc.insert(6, "!");
    const bobWs2 = await openWs<ServerRoomMessage>(
      bobJar,
      `/api/notes/${note.id}/ws?replicaId=${bobWelcome.replicaId}`,
    );
    bobWs2.send({ type: "sync", syncState: bobDoc.getSyncState() });
    await bobWs2.nextWhere((m) => m.type === "welcome");
    bobWs2.send({ type: "ops", ops: bobIllegalOps });
    const rejected = (await bobWs2.nextWhere((m) => m.type === "rejected")) as Extract<
      ServerRoomMessage,
      { type: "rejected" }
    >;
    assert.equal(rejected.myRole, "viewer");

    // Server canonical text is strictly untouched ("[world]")
    const stateRes = await api(aliceJar, `/api/notes/${note.id}`);
    const stateData = (await stateRes.json()) as { text: string };
    assert.equal(stateData.text, "[world]");

    // 7. Never-ownerless invariant: cannot demote or remove last owner
    const demoteLastOwner = await api(aliceJar, `/api/notes/${note.id}/members`, {
      method: "POST",
      body: JSON.stringify({ email: "alice@example.com", role: "editor" }),
    });
    assert.equal(demoteLastOwner.status, 400);
    const removeLastOwner = await api(
      aliceJar,
      `/api/notes/${note.id}/members/${encodeURIComponent("alice@example.com")}`,
      { method: "DELETE" },
    );
    assert.equal(removeLastOwner.status, 400);

    aliceWs2.close();
    bobWs2.close();

    // 8. Durable Object persistence across restart!
    await mf.dispose();
    mf = make();

    const afterRestart = await api(aliceJar, `/api/notes/${note.id}`);
    assert.equal(afterRestart.status, 200);
    const persisted = (await afterRestart.json()) as { note: NoteSummary; text: string };
    assert.equal(persisted.text, "[world]");
    assert.equal(persisted.note.title, "Design Doc");
    assert.equal(persisted.note.members.find((m) => m.email === "bob@example.com")?.role, "viewer");
  } finally {
    await mf.dispose();
    rmSync(dir, { recursive: true, force: true });
  }
});
