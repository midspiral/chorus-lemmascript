import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { FugueDoc, type FugueOp } from "fugue-lemmascript";
import { convertV4MiniflareOptions, Miniflare, type WebSocket } from "miniflare";
import type { IndexServerMessage, NoteSummary, ServerRoomMessage } from "../src/protocol.js";
import { RoomClient } from "../src/roomClient.js";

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

  get(name: string): string | undefined {
    return this.cookies.get(name);
  }

  set(name: string, value: string) {
    this.cookies.set(name, value);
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

test("real Worker + SQLite Durable Objects: server-side OTP security, unique replica IDs (edit-before-welcome & duplicate tab), op ownership, DVV sync, undo, anchors, revocation, and restart persistence", async () => {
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

    // 1. Server-side OTP security:
    //    (a) Cookie payload contains ONLY opaque challengeId (no codeHash, no salt, no code!)
    const startAlice = await api(aliceJar, "/api/auth/start", {
      method: "POST",
      body: JSON.stringify({ email: "alice@example.com" }),
    });
    assert.equal(startAlice.status, 200);
    const { devCode: aliceCode } = (await startAlice.json()) as { devCode: string };
    const savedOtpCookie = aliceJar.get("chorus_otp")!;
    assert.ok(savedOtpCookie);
    const decodedPayload = JSON.parse(
      Buffer.from(savedOtpCookie.split(".")[0], "base64url").toString("utf8"),
    ) as Record<string, unknown>;
    assert.equal(decodedPayload.k, "otp");
    assert.equal(typeof decodedPayload.challengeId, "string");
    assert.equal("codeHash" in decodedPayload, false, "OTP cookie MUST NOT contain codeHash!");
    assert.equal("salt" in decodedPayload, false, "OTP cookie MUST NOT contain salt!");
    assert.equal(JSON.stringify(decodedPayload).includes(aliceCode), false);

    //    (b) Cross-browser OTP replay rejected
    const replay = await api(attackerJar, "/api/auth/verify", {
      method: "POST",
      body: JSON.stringify({ code: aliceCode }),
    });
    assert.equal(replay.status, 401);

    //    (c) Valid verify succeeds, AND replaying the exact same cookie + code fails (single-use!)
    const verifyAlice = await api(aliceJar, "/api/auth/verify", {
      method: "POST",
      body: JSON.stringify({ code: aliceCode }),
    });
    assert.equal(verifyAlice.status, 200);

    const replayJar = new CookieJar();
    replayJar.set("chorus_otp", savedOtpCookie);
    const secondUse = await api(replayJar, "/api/auth/verify", {
      method: "POST",
      body: JSON.stringify({ code: aliceCode }),
    });
    assert.equal(secondUse.status, 401, "Consumed OTP challenge must not be reusable!");

    //    (d) Attempt cap (5 wrong guesses invalidates challenge even for correct code!)
    const bruteJar = new CookieJar();
    const bruteStart = await api(bruteJar, "/api/auth/start", {
      method: "POST",
      body: JSON.stringify({ email: "brute@example.com" }),
    });
    const { devCode: bruteCode } = (await bruteStart.json()) as { devCode: string };
    const bruteOtpCookie = bruteJar.get("chorus_otp")!;
    const wrongCode = bruteCode === "000000" ? "111111" : "000000";
    for (let i = 0; i < 4; i++) {
      const r = await api(bruteJar, "/api/auth/verify", {
        method: "POST",
        body: JSON.stringify({ code: wrongCode }),
      });
      assert.equal(r.status, 401);
    }
    const fifth = await api(bruteJar, "/api/auth/verify", {
      method: "POST",
      body: JSON.stringify({ code: wrongCode }),
    });
    assert.equal(fifth.status, 429);
    // Re-presenting saved cookie with the CORRECT code must now fail!
    bruteJar.set("chorus_otp", bruteOtpCookie);
    const afterCap = await api(bruteJar, "/api/auth/verify", {
      method: "POST",
      body: JSON.stringify({ code: bruteCode }),
    });
    assert.equal(afterCap.status, 401);

    //    (e) Per-email send rate limit (max 5 codes / 10 min)
    const rateJar = new CookieJar();
    for (let i = 0; i < 5; i++) {
      const r = await api(rateJar, "/api/auth/start", {
        method: "POST",
        body: JSON.stringify({ email: "rate@example.com" }),
      });
      assert.equal(r.status, 200);
    }
    const sixthSend = await api(rateJar, "/api/auth/start", {
      method: "POST",
      body: JSON.stringify({ email: "rate@example.com" }),
    });
    assert.equal(sixthSend.status, 429);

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

    // 3. Reviewer regression: "Edit before welcome" (Alice has "hello" as replica 2;
    //    brand-new Bob types "BOB" BEFORE receiving `welcome` -> must converge to "BOBhello", NEVER "BOBlo"!)
    const aliceClient = new RoomClient(null);
    const aliceWs = await openWs<ServerRoomMessage>(aliceJar, `/api/notes/${note.id}/ws`);
    aliceWs.send({ type: "sync", syncState: aliceClient.getSyncStateForHandshake() });
    const aliceWelcome = (await aliceWs.nextWhere((m) => m.type === "welcome")) as Extract<
      ServerRoomMessage,
      { type: "welcome" }
    >;
    aliceClient.onWelcome(aliceWelcome);
    assert.equal(aliceClient.getAssignedReplicaId(), 2);

    const { opsToSend: helloOps } = aliceClient.insert(0, "hello");
    aliceWs.send({ type: "ops", ops: helloOps });
    // Barrier so NoteRoom persists "hello"
    aliceWs.send({ type: "sync", syncState: aliceClient.getSyncStateForHandshake() });
    await aliceWs.nextWhere((m) => m.type === "welcome");

    // Brand-new Bob edits BEFORE connecting / receiving welcome!
    const bobClient = new RoomClient(null);
    const preWelcome = bobClient.insert(0, "BOB");
    assert.equal(preWelcome.opsToSend.length, 0);
    assert.equal(bobClient.getText(), "BOB");

    const bobWs = await openWs<ServerRoomMessage>(bobJar, `/api/notes/${note.id}/ws`);
    bobWs.send({ type: "sync", syncState: bobClient.getSyncStateForHandshake() });
    const bobWelcome = (await bobWs.nextWhere((m) => m.type === "welcome")) as Extract<
      ServerRoomMessage,
      { type: "welcome" }
    >;
    assert.equal(bobWelcome.replicaId, 3);
    const { opsToSend: bobReIdedOps } = bobClient.onWelcome(bobWelcome);
    assert.equal(bobReIdedOps.length, 3);
    assert.ok(
      bobReIdedOps.every((op) => op.tag === "insert" && op.id.replica === 3),
      "Re-IDed pre-welcome ops must carry server-assigned replicaId 3!",
    );
    bobWs.send({ type: "ops", ops: bobReIdedOps });

    const aliceGotBob = (await aliceWs.nextWhere((m) => m.type === "ops")) as Extract<
      ServerRoomMessage,
      { type: "ops" }
    >;
    aliceClient.onRemoteOps(aliceGotBob.ops);

    assert.equal(aliceClient.getText(), "BOBhello");
    assert.equal(bobClient.getText(), "BOBhello");
    assert.equal(FugueDoc.treesEqual(aliceClient.getDoc(), bobClient.getDoc()), true);

    // 4. Reviewer regression: Duplicated tab copying sessionStorage + Op replica-ID spoofing
    const bobTab2 = RoomClient.load(bobClient.save());
    assert.equal(bobTab2.getAssignedReplicaId(), 3);
    bobTab2.insert(8, "!");
    // Tab 2 requests replicaId=3 while bobWs (tab 1) STILL holds 3 -> server MUST issue fresh replicaId=4!
    const bobTab2Ws = await openWs<ServerRoomMessage>(
      bobJar,
      `/api/notes/${note.id}/ws?replicaId=3`,
    );
    bobTab2Ws.send({ type: "sync", syncState: bobTab2.getSyncStateForHandshake() });
    const tab2Welcome = (await bobTab2Ws.nextWhere((m) => m.type === "welcome")) as Extract<
      ServerRoomMessage,
      { type: "welcome" }
    >;
    assert.equal(tab2Welcome.replicaId, 4, "Duplicate tab must receive fresh replicaId 4!");
    const { opsToSend: tab2Ops } = bobTab2.onWelcome(tab2Welcome);
    bobTab2Ws.send({ type: "ops", ops: tab2Ops });

    const aliceGotTab2 = (await aliceWs.nextWhere((m) => m.type === "ops")) as Extract<
      ServerRoomMessage,
      { type: "ops" }
    >;
    const bob1GotTab2 = (await bobWs.nextWhere((m) => m.type === "ops")) as Extract<
      ServerRoomMessage,
      { type: "ops" }
    >;
    aliceClient.onRemoteOps(aliceGotTab2.ops);
    bobClient.onRemoteOps(bob1GotTab2.ops);
    assert.equal(aliceClient.getText(), "BOBhello!");
    assert.equal(FugueDoc.treesEqual(aliceClient.getDoc(), bobTab2.getDoc()), true);

    // Replica spoofing check: Bob tab 2 (replica 4) tries to inject an op stamped with Alice's replica 2
    const spoofOp: FugueOp = {
      tag: "insert",
      id: { replica: 2, counter: 999 },
      parent: { replica: 0, counter: 0 },
      side: "right",
      value: "Z",
    };
    bobTab2Ws.send({ type: "ops", ops: [spoofOp] });
    const spoofRej = (await bobTab2Ws.nextWhere((m) => m.type === "rejected")) as Extract<
      ServerRoomMessage,
      { type: "rejected" }
    >;
    assert.ok(spoofRej.reason.includes("Replica ID mismatch"));

    // Oversized batch check (> 4,000 ops must be rejected, not silently dropped!)
    const hugeOps: FugueOp[] = Array.from({ length: 4001 }, (_, i) => ({
      tag: "insert" as const,
      id: { replica: 4, counter: 100 + i },
      parent: { replica: 0, counter: 0 },
      side: "right" as const,
      value: "a",
    }));
    bobTab2Ws.send({ type: "ops", ops: hugeOps });
    const hugeRej = (await bobTab2Ws.nextWhere((m) => m.type === "rejected")) as Extract<
      ServerRoomMessage,
      { type: "rejected" }
    >;
    assert.ok(hugeRej.reason.includes("too large"));
    bobTab2Ws.close();

    // 5. Offline DVV merge + Anchored caret stability + Collaborative Undo
    const aliceAnchor = aliceClient.createAnchor(3, "right"); // right after "BOB"
    aliceWs.close();
    aliceClient.onDisconnect();
    aliceClient.insert(3, " ");
    const { opsToSend: bobSuffix } = bobClient.insert(9, "?");
    bobWs.send({ type: "ops", ops: bobSuffix });

    const aliceWs2 = await openWs<ServerRoomMessage>(
      aliceJar,
      `/api/notes/${note.id}/ws?replicaId=${aliceClient.getAssignedReplicaId()}`,
    );
    aliceWs2.send({ type: "sync", syncState: aliceClient.getSyncStateForHandshake() });
    const aliceReWelcome = (await aliceWs2.nextWhere((m) => m.type === "welcome")) as Extract<
      ServerRoomMessage,
      { type: "welcome" }
    >;
    assert.equal(aliceReWelcome.replicaId, 2);
    assert.equal(aliceReWelcome.delta.length, 1);
    const { opsToSend: aliceDelta } = aliceClient.onWelcome(aliceReWelcome);
    assert.equal(aliceDelta.length, 1);
    aliceWs2.send({ type: "ops", ops: aliceDelta });
    const bobGotSpace = (await bobWs.nextWhere((m) => m.type === "ops")) as Extract<
      ServerRoomMessage,
      { type: "ops" }
    >;
    bobClient.onRemoteOps(bobGotSpace.ops);
    assert.equal(aliceClient.getText(), "BOB hello!?");
    assert.equal(bobClient.getText(), "BOB hello!?");
    assert.equal(aliceClient.resolveAnchor(aliceAnchor), 3);

    // Collaborative undo: Alice undoes " " -> Bob keeps "?"!
    const { opsToSend: undoOps } = aliceClient.undo();
    aliceWs2.send({ type: "ops", ops: undoOps });
    const bobGotUndo = (await bobWs.nextWhere((m) => m.type === "ops")) as Extract<
      ServerRoomMessage,
      { type: "ops" }
    >;
    bobClient.onRemoteOps(bobGotUndo.ops);
    assert.equal(aliceClient.getText(), "BOBhello!?");
    assert.equal(bobClient.getText(), "BOBhello!?");

    // 6. Durable Object restart persistence!
    aliceWs2.close();
    bobWs.close();
    await mf.dispose();
    mf = make();

    const afterRestart = await api(aliceJar, `/api/notes/${note.id}`);
    assert.equal(afterRestart.status, 200);
    const persisted = (await afterRestart.json()) as { note: NoteSummary; text: string };
    assert.equal(persisted.text, "BOBhello!?");
  } finally {
    await mf.dispose();
    rmSync(dir, { recursive: true, force: true });
  }
});
