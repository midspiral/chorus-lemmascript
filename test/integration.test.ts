import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { FugueDoc, type FugueOp } from "fugue-lemmascript";
import { convertV4MiniflareOptions, Miniflare, type WebSocket } from "miniflare";
import type { IndexServerMessage, NoteSummary, ServerRoomMessage } from "../src/protocol.js";
import { chunkOps, RoomClient } from "../src/roomClient.js";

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

  drain() {
    this.queue.length = 0;
  }

  close() {
    try {
      this.ws.close(1000, "done");
    } catch {
      // ignore
    }
  }
}

test("real Worker + SQLite Durable Objects: OTP security & per-IP limits, RBAC 401/403/last-owner, all 4 RoomClient regressions, node-cap deletes, caret remap, undo, and restart persistence", async () => {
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

  async function signIn(jar: CookieJar, email: string, ip = "198.51.100.1") {
    const startRes = await api(jar, "/api/auth/start", {
      method: "POST",
      headers: { "CF-Connecting-IP": ip },
      body: JSON.stringify({ email }),
    });
    assert.equal(startRes.status, 200);
    const { devCode } = (await startRes.json()) as { devCode?: string };
    assert.ok(devCode && /^\d{6}$/.test(devCode));

    const verifyRes = await api(jar, "/api/auth/verify", {
      method: "POST",
      headers: { "CF-Connecting-IP": ip },
      body: JSON.stringify({ code: devCode }),
    });
    assert.equal(verifyRes.status, 200);
    return devCode;
  }

  async function sendAndAck(ws: WsInbox<ServerRoomMessage>, rc: RoomClient, ops: FugueOp[]) {
    ws.send({ type: "ops", ops });
    const ack = (await ws.nextWhere((m) => m.type === "ack")) as Extract<
      ServerRoomMessage,
      { type: "ack" }
    >;
    rc.onAck(ack.keys);
    return ack;
  }

  try {
    const aliceJar = new CookieJar();
    const bobJar = new CookieJar();
    const attackerJar = new CookieJar();

    // 1. Unauthenticated request returns 401
    const unauthNotes = await api(new CookieJar(), "/api/notes");
    assert.equal(unauthNotes.status, 401);

    // 2. Server-side OTP security:
    //    (a) Cookie payload contains ONLY opaque challengeId (no codeHash, no salt, no code!)
    const startAlice = await api(aliceJar, "/api/auth/start", {
      method: "POST",
      headers: { "CF-Connecting-IP": "198.51.100.10" },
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
      headers: { "CF-Connecting-IP": "198.51.100.11" },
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

    //    (d2) Cross-challenge per-email failed-attempt cap (10 total failed attempts / 10 min):
    //         5 more wrong attempts on a 2nd challenge reach 10 total -> 3rd challenge is locked (429)!
    const bruteStart2 = await api(bruteJar, "/api/auth/start", {
      method: "POST",
      headers: { "CF-Connecting-IP": "198.51.100.12" },
      body: JSON.stringify({ email: "brute@example.com" }),
    });
    assert.equal(bruteStart2.status, 200);
    const { devCode: bruteCode2 } = (await bruteStart2.json()) as { devCode: string };
    const wrongCode2 = bruteCode2 === "000000" ? "111111" : "000000";
    for (let i = 0; i < 4; i++) {
      const r = await api(bruteJar, "/api/auth/verify", {
        method: "POST",
        body: JSON.stringify({ code: wrongCode2 }),
      });
      assert.equal(r.status, 401);
    }
    const tenthFailed = await api(bruteJar, "/api/auth/verify", {
      method: "POST",
      body: JSON.stringify({ code: wrongCode2 }),
    });
    assert.equal(tenthFailed.status, 429);

    // Even a brand-new 3rd challenge for brute@example.com is blocked from verification until window resets
    const bruteStart3 = await api(bruteJar, "/api/auth/start", {
      method: "POST",
      headers: { "CF-Connecting-IP": "198.51.100.13" },
      body: JSON.stringify({ email: "brute@example.com" }),
    });
    assert.equal(bruteStart3.status, 200);
    const { devCode: bruteCode3 } = (await bruteStart3.json()) as { devCode: string };
    const blockedThird = await api(bruteJar, "/api/auth/verify", {
      method: "POST",
      body: JSON.stringify({ code: bruteCode3 }),
    });
    assert.equal(blockedThird.status, 429);

    //    (e) Per-(IP, email) rate limit isolates victim from an attacker IP!
    const attackerRateJar = new CookieJar();
    for (let i = 0; i < 5; i++) {
      const r = await api(attackerRateJar, "/api/auth/start", {
        method: "POST",
        headers: { "CF-Connecting-IP": "203.0.113.50" },
        body: JSON.stringify({ email: "victim@example.com" }),
      });
      assert.equal(r.status, 200);
    }
    const sixthFromAttacker = await api(attackerRateJar, "/api/auth/start", {
      method: "POST",
      headers: { "CF-Connecting-IP": "203.0.113.50" },
      body: JSON.stringify({ email: "victim@example.com" }),
    });
    assert.equal(sixthFromAttacker.status, 429);

    // Victim signing in from their own IP MUST STILL SUCCEED (no cross-IP lockout DoS!)
    const victimJar = new CookieJar();
    const victimOwnIp = await api(victimJar, "/api/auth/start", {
      method: "POST",
      headers: { "CF-Connecting-IP": "198.51.100.77" },
      body: JSON.stringify({ email: "victim@example.com" }),
    });
    assert.equal(victimOwnIp.status, 200);

    //    (f) Per-IP global rate limit (20 requests / 10 min across emails -> 21st returns 429)
    const spamJar = new CookieJar();
    for (let i = 0; i < 20; i++) {
      const r = await api(spamJar, "/api/auth/start", {
        method: "POST",
        headers: { "CF-Connecting-IP": "203.0.113.99" },
        body: JSON.stringify({ email: `target${i}@example.com` }),
      });
      assert.equal(r.status, 200);
    }
    const twentyFirstFromSpamIp = await api(spamJar, "/api/auth/start", {
      method: "POST",
      headers: { "CF-Connecting-IP": "203.0.113.99" },
      body: JSON.stringify({ email: "target20@example.com" }),
    });
    assert.equal(twentyFirstFromSpamIp.status, 429);

    await signIn(bobJar, "bob@example.com", "198.51.100.20");

    // 3. Restored RBAC checks: uninvited Bob gets 403 on HTTP & WS, last-owner cannot demote/remove self
    const bobIndexWs = await openWs<IndexServerMessage>(bobJar, "/api/index/ws");
    const initialBobList = await bobIndexWs.nextWhere((m) => m.type === "notes");
    assert.equal(initialBobList.notes.length, 0);

    const createRes = await api(aliceJar, "/api/notes", {
      method: "POST",
      body: JSON.stringify({ title: "Design Doc" }),
    });
    assert.equal(createRes.status, 201);
    const note = (await createRes.json()) as NoteSummary;

    const bobForbiddenGet = await api(bobJar, `/api/notes/${note.id}`);
    assert.equal(bobForbiddenGet.status, 403);
    const bobForbiddenWs = await mf.dispatchFetch(
      `http://127.0.0.1:8787/api/notes/${note.id}/ws`,
      { headers: { Upgrade: "websocket", Cookie: bobJar.header() } },
    );
    assert.equal(bobForbiddenWs.status, 403);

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

    // 4. Edit before welcome + pre-welcome caret anchor preservation!
    const aliceClient = new RoomClient();
    const aliceWs = await openWs<ServerRoomMessage>(aliceJar, `/api/notes/${note.id}/ws`);
    aliceWs.send({ type: "sync", syncState: aliceClient.getSyncStateForHandshake() });
    const aliceWelcome = (await aliceWs.nextWhere((m) => m.type === "welcome")) as Extract<
      ServerRoomMessage,
      { type: "welcome" }
    >;
    aliceClient.onWelcome(aliceWelcome);
    assert.equal(aliceClient.getAssignedReplicaId(), 2);

    const { opsToSend: helloOps } = aliceClient.insert(0, "hello");
    await sendAndAck(aliceWs, aliceClient, helloOps);

    // Brand-new Bob edits BEFORE connecting / receiving welcome, with caret inside "BOB" (after "B")
    const bobClient = new RoomClient();
    const preWelcome = bobClient.insert(0, "BOB");
    assert.equal(preWelcome.opsToSend.length, 0);
    const preAnchor = bobClient.createAnchor(1, "right"); // right after first 'B'

    const bobWs = await openWs<ServerRoomMessage>(bobJar, `/api/notes/${note.id}/ws`);
    bobWs.send({ type: "sync", syncState: bobClient.getSyncStateForHandshake() });
    const bobWelcome = (await bobWs.nextWhere((m) => m.type === "welcome")) as Extract<
      ServerRoomMessage,
      { type: "welcome" }
    >;
    assert.equal(bobWelcome.replicaId, 3);
    const { opsToSend: bobReIdedOps, remapAnchor } = bobClient.onWelcome(bobWelcome);
    assert.equal(bobReIdedOps.length, 3);
    assert.ok(
      bobReIdedOps.every((op) => op.tag === "insert" && op.id.replica === 3),
      "Re-IDed pre-welcome ops must carry server-assigned replicaId 3!",
    );
    // Remapped anchor stays pinned right after 'B' (offset 6 in "helloBOB"), NEVER jumped to end (8)!
    assert.equal(bobClient.getText(), "helloBOB");
    assert.equal(bobClient.resolveAnchor(remapAnchor(preAnchor)), 6);

    await sendAndAck(bobWs, bobClient, bobReIdedOps);
    const aliceGotBob = (await aliceWs.nextWhere((m) => m.type === "ops")) as Extract<
      ServerRoomMessage,
      { type: "ops" }
    >;
    aliceClient.onRemoteOps(aliceGotBob.ops);

    assert.equal(aliceClient.getText(), "helloBOB");
    assert.equal(bobClient.getText(), "helloBOB");
    assert.equal(FugueDoc.treesEqual(aliceClient.getDoc(), bobClient.getDoc()), true);

    // 5. Blocking Bug #1 regression: Cloned tab when first tab closes BEFORE clone connects!
    //    `bobTab2` loads `bobClient.save()` (replicaId MUST be null), `bobClient` closes first,
    //    BOTH tabs edit offline -> BOTH get distinct fresh replicaIds and converge bit-for-bit!
    const bobTab2 = RoomClient.load(bobClient.save());
    assert.equal(bobTab2.getAssignedReplicaId(), null, "Cloned tab must NEVER restore replicaId!");

    bobWs.close();
    bobClient.onDisconnect();
    bobClient.insert(8, "X");
    bobTab2.insert(8, "P");

    const bobTab2Ws = await openWs<ServerRoomMessage>(bobJar, `/api/notes/${note.id}/ws`);
    bobTab2Ws.send({ type: "sync", syncState: bobTab2.getSyncStateForHandshake() });
    const tab2Welcome = (await bobTab2Ws.nextWhere((m) => m.type === "welcome")) as Extract<
      ServerRoomMessage,
      { type: "welcome" }
    >;
    assert.equal(tab2Welcome.replicaId, 4, "Clone must get fresh replicaId 4 even after tab1 closed!");
    const { opsToSend: tab2Ops } = bobTab2.onWelcome(tab2Welcome);
    await sendAndAck(bobTab2Ws, bobTab2, tab2Ops);
    const aliceGotP = (await aliceWs.nextWhere((m) => m.type === "ops")) as Extract<
      ServerRoomMessage,
      { type: "ops" }
    >;
    aliceClient.onRemoteOps(aliceGotP.ops);

    const bobWs2 = await openWs<ServerRoomMessage>(bobJar, `/api/notes/${note.id}/ws`);
    bobWs2.send({ type: "sync", syncState: bobClient.getSyncStateForHandshake() });
    const bobReWelcome = (await bobWs2.nextWhere((m) => m.type === "welcome")) as Extract<
      ServerRoomMessage,
      { type: "welcome" }
    >;
    assert.equal(bobReWelcome.replicaId, 5, "Reconnecting tab1 must get fresh replicaId 5!");
    const { opsToSend: bobXOps } = bobClient.onWelcome(bobReWelcome);
    await sendAndAck(bobWs2, bobClient, bobXOps);
    const aliceGotX = (await aliceWs.nextWhere((m) => m.type === "ops")) as Extract<
      ServerRoomMessage,
      { type: "ops" }
    >;
    const tab2GotX = (await bobTab2Ws.nextWhere((m) => m.type === "ops")) as Extract<
      ServerRoomMessage,
      { type: "ops" }
    >;
    aliceClient.onRemoteOps(aliceGotX.ops);
    bobTab2.onRemoteOps(tab2GotX.ops);

    assert.equal(aliceClient.getText(), "helloBOBPX");
    assert.equal(FugueDoc.treesEqual(aliceClient.getDoc(), bobClient.getDoc()), true);
    assert.equal(FugueDoc.treesEqual(aliceClient.getDoc(), bobTab2.getDoc()), true);
    bobTab2Ws.close();

    // 6. Blocking Bug #2 regression: Silent connection drop loses NO in-flight edits!
    //    `bobClient` is connected, underlying WS dies silently, Bob types " world" while
    //    still thinking `connected === true`, then disconnects and reconnects -> preserved!
    bobWs2.close();
    const { opsToSend: lostInFlight } = bobClient.insert(10, " world");
    assert.equal(lostInFlight.length, 6, "In-flight edit while connected produces opsToSend");
    bobClient.onDisconnect();

    const bobWs3 = await openWs<ServerRoomMessage>(bobJar, `/api/notes/${note.id}/ws`);
    bobWs3.send({ type: "sync", syncState: bobClient.getSyncStateForHandshake() });
    const bobDropWelcome = (await bobWs3.nextWhere((m) => m.type === "welcome")) as Extract<
      ServerRoomMessage,
      { type: "welcome" }
    >;
    const { opsToSend: recoveredOps } = bobClient.onWelcome(bobDropWelcome);
    assert.equal(recoveredOps.length, 6, "All 6 in-flight chars must survive silent drop!");
    await sendAndAck(bobWs3, bobClient, recoveredOps);
    const aliceGotWorld = (await aliceWs.nextWhere((m) => m.type === "ops")) as Extract<
      ServerRoomMessage,
      { type: "ops" }
    >;
    aliceClient.onRemoteOps(aliceGotWorld.ops);
    assert.equal(aliceClient.getText(), "helloBOBPX world");
    assert.equal(bobClient.getText(), "helloBOBPX world");

    // 6b. Reload-before-ack regression: Bob sends "!" which reaches the server,
    //     but Bob reloads from sessionStorage BEFORE receiving `ack` -> MUST stay "!" (never "!!")!
    const { opsToSend: unackedBang } = bobClient.insert(bobClient.getDoc().length, "!");
    const snapshotBeforeAck = bobClient.save();
    bobWs3.send({ type: "ops", ops: unackedBang });
    // Wait until server commits & broadcasts "!" to Alice (Bob ignores his own ack and reloads!)
    const aliceGotUnackedBang = (await aliceWs.nextWhere((m) => m.type === "ops")) as Extract<
      ServerRoomMessage,
      { type: "ops" }
    >;
    aliceClient.onRemoteOps(aliceGotUnackedBang.ops);
    assert.equal(aliceClient.getText(), "helloBOBPX world!");
    bobWs3.close();

    const bobReloaded = RoomClient.load(snapshotBeforeAck);
    const bobWsReload = await openWs<ServerRoomMessage>(bobJar, `/api/notes/${note.id}/ws`);
    bobWsReload.send({ type: "sync", syncState: bobReloaded.getSyncStateForHandshake() });
    const reloadWelcome = (await bobWsReload.nextWhere((m) => m.type === "welcome")) as Extract<
      ServerRoomMessage,
      { type: "welcome" }
    >;
    const { opsToSend: reloadResend } = bobReloaded.onWelcome(reloadWelcome);
    assert.equal(reloadResend.length, 0, "Already-committed op must NOT be re-sent after reload!");
    assert.equal(bobReloaded.getText(), "helloBOBPX world!");
    assert.equal(FugueDoc.treesEqual(aliceClient.getDoc(), bobReloaded.getDoc()), true);

    // Undo the "!" cleanly so the remaining tests continue from "helloBOBPX world"
    const { opsToSend: delReloadBang } = bobReloaded.delete(bobReloaded.getDoc().length - 1, 1);
    await sendAndAck(bobWsReload, bobReloaded, delReloadBang);
    const aliceGotDelBang = (await aliceWs.nextWhere((m) => m.type === "ops")) as Extract<
      ServerRoomMessage,
      { type: "ops" }
    >;
    aliceClient.onRemoteOps(aliceGotDelBang.ops);
    assert.equal(aliceClient.getText(), "helloBOBPX world");
    // Continue section 7 using the reloaded Bob client/socket
    const bobWs3Next = bobWsReload;

    // 7. Blocking Bug #3 regression: Offline delete NEVER deletes Alice's concurrent text!
    //    Bob goes offline and deletes "hello" (index 0..5); Alice prepends "ALICE " ->
    //    must converge to "ALICE BOBPX world" (Alice's text completely intact!).
    bobWs3Next.close();
    bobReloaded.onDisconnect();
    bobReloaded.delete(0, 5); // deletes "hello"

    const { opsToSend: alicePrefixOps } = aliceClient.insert(0, "ALICE ");
    await sendAndAck(aliceWs, aliceClient, alicePrefixOps);

    const bobWs4 = await openWs<ServerRoomMessage>(bobJar, `/api/notes/${note.id}/ws`);
    bobWs4.send({ type: "sync", syncState: bobReloaded.getSyncStateForHandshake() });
    const bobDelWelcome = (await bobWs4.nextWhere((m) => m.type === "welcome")) as Extract<
      ServerRoomMessage,
      { type: "welcome" }
    >;
    const { opsToSend: bobDelOps } = bobReloaded.onWelcome(bobDelWelcome);
    assert.equal(bobDelOps.length, 5);
    assert.ok(bobDelOps.every((op) => op.tag === "delete"));
    await sendAndAck(bobWs4, bobReloaded, bobDelOps);

    const aliceGotDel = (await aliceWs.nextWhere((m) => m.type === "ops")) as Extract<
      ServerRoomMessage,
      { type: "ops" }
    >;
    aliceClient.onRemoteOps(aliceGotDel.ops);

    assert.equal(aliceClient.getText(), "ALICE BOBPX world");
    assert.equal(bobReloaded.getText(), "ALICE BOBPX world");
    assert.equal(FugueDoc.treesEqual(aliceClient.getDoc(), bobReloaded.getDoc()), true);

    // 8. Blocking Bug #4 regression: Missing causal parent rejected (never buffered as orphan)
    //    + replica spoofing + oversized batch + rollback clears replicaId so reconnect gets fresh ID!
    const bobRepBeforeRej = bobReloaded.getAssignedReplicaId()!;
    const orphanOp: FugueOp = {
      tag: "insert",
      id: { replica: bobRepBeforeRej, counter: 500 },
      parent: { replica: 999, counter: 999 },
      side: "right",
      value: "?",
    };
    bobWs4.send({ type: "ops", ops: [orphanOp] });
    const orphanRej = (await bobWs4.nextWhere((m) => m.type === "rejected")) as Extract<
      ServerRoomMessage,
      { type: "rejected" }
    >;
    assert.ok(orphanRej.reason.includes("Missing causal parent"));

    const spoofOp: FugueOp = {
      tag: "insert",
      id: { replica: 2, counter: 999 },
      parent: { replica: 0, counter: 0 },
      side: "right",
      value: "Z",
    };
    bobWs4.send({ type: "ops", ops: [spoofOp] });
    const spoofRej = (await bobWs4.nextWhere((m) => m.type === "rejected")) as Extract<
      ServerRoomMessage,
      { type: "rejected" }
    >;
    assert.ok(spoofRej.reason.includes("Replica ID mismatch"));

    const hugeOps: FugueOp[] = Array.from({ length: 4001 }, (_, i) => ({
      tag: "insert" as const,
      id: { replica: bobRepBeforeRej, counter: 100 + i },
      parent: { replica: 0, counter: 0 },
      side: "right" as const,
      value: "a",
    }));
    bobWs4.send({ type: "ops", ops: hugeOps });
    const hugeRej = (await bobWs4.nextWhere((m) => m.type === "rejected")) as Extract<
      ServerRoomMessage,
      { type: "rejected" }
    >;
    assert.ok(hugeRej.reason.includes("too large"));

    // Client handles rollback -> clears replicaId & disconnects -> reconnect gets strictly fresh ID!
    bobReloaded.onRejected(orphanRej);
    assert.equal(bobReloaded.getAssignedReplicaId(), null);
    assert.equal(bobReloaded.isConnected(), false);
    bobWs4.close();

    const bobWs5 = await openWs<ServerRoomMessage>(bobJar, `/api/notes/${note.id}/ws`);
    bobWs5.send({ type: "sync", syncState: bobReloaded.getSyncStateForHandshake() });
    const bobAfterRejWelcome = (await bobWs5.nextWhere((m) => m.type === "welcome")) as Extract<
      ServerRoomMessage,
      { type: "welcome" }
    >;
    assert.ok(bobAfterRejWelcome.replicaId > bobRepBeforeRej);
    bobReloaded.onWelcome(bobAfterRejWelcome);

    // 9. Collaborative Undo + Anchored Caret + Durable Object restart persistence
    const aliceAnchor = aliceClient.createAnchor(5, "right"); // after "ALICE"
    const { opsToSend: bangOps } = aliceClient.insert(5, "!");
    await sendAndAck(aliceWs, aliceClient, bangOps);
    const bobGotBang = (await bobWs5.nextWhere((m) => m.type === "ops")) as Extract<
      ServerRoomMessage,
      { type: "ops" }
    >;
    bobReloaded.onRemoteOps(bobGotBang.ops);
    assert.equal(aliceClient.getText(), "ALICE! BOBPX world");
    assert.equal(aliceClient.resolveAnchor(aliceAnchor), 5);

    const { opsToSend: undoOps } = aliceClient.undo();
    await sendAndAck(aliceWs, aliceClient, undoOps);
    const bobGotUndo = (await bobWs5.nextWhere((m) => m.type === "ops")) as Extract<
      ServerRoomMessage,
      { type: "ops" }
    >;
    bobReloaded.onRemoteOps(bobGotUndo.ops);
    assert.equal(aliceClient.getText(), "ALICE BOBPX world");
    assert.equal(bobReloaded.getText(), "ALICE BOBPX world");

    // 9b. Emoji code-point sync + UTF-16 caret preservation (fugue-lemmascript@468d414)
    const { opsToSend: emojiOps } = aliceClient.insert(aliceClient.getDoc().length, " 🚀");
    assert.equal(emojiOps.length, 2, "Space + 🚀 must be 2 code-point ops");
    await sendAndAck(aliceWs, aliceClient, emojiOps);
    const bobGotEmoji = (await bobWs5.nextWhere((m) => m.type === "ops")) as Extract<
      ServerRoomMessage,
      { type: "ops" }
    >;
    bobReloaded.onRemoteOps(bobGotEmoji.ops);
    assert.equal(aliceClient.getText(), "ALICE BOBPX world 🚀");
    assert.equal(bobReloaded.getText(), "ALICE BOBPX world 🚀");
    // Caret right after "🚀" in UTF-16 is length 21, which maps to node offset 20 and back to 21!
    const utf16End = aliceClient.getText().length;
    const emojiEndAnchor = aliceClient.createAnchor(aliceClient.utf16ToOffset(utf16End), "right");
    assert.equal(aliceClient.offsetToUtf16(aliceClient.resolveAnchor(emojiEndAnchor)), utf16End);

    // 9c. Server rejects left-of-root insert in multi-op batch & ignores malformed syncState
    const badBatchWs = await openWs<ServerRoomMessage>(aliceJar, `/api/notes/${note.id}/ws`);
    badBatchWs.send({
      type: "sync",
      syncState: { vv: { bad: 1 }, dots: ["not-a-dot"], deleted: [] },
    });
    const probeClient = new RoomClient();
    badBatchWs.send({ type: "sync", syncState: probeClient.getSyncStateForHandshake() });
    const badBatchWelcome = (await badBatchWs.nextWhere((m) => m.type === "welcome")) as Extract<
      ServerRoomMessage,
      { type: "welcome" }
    >;
    probeClient.onWelcome(badBatchWelcome);
    const repId = badBatchWelcome.replicaId;
    badBatchWs.send({
      type: "ops",
      ops: [
        {
          tag: "insert",
          id: { replica: repId, counter: 1 },
          parent: { replica: 0, counter: 0 },
          side: "left",
          value: "x",
        },
        {
          tag: "insert",
          id: { replica: repId, counter: 2 },
          parent: { replica: repId, counter: 1 },
          side: "right",
          value: "y",
        },
      ],
    });
    const badBatchRej = (await badBatchWs.nextWhere((m) => m.type === "rejected")) as Extract<
      ServerRoomMessage,
      { type: "rejected" }
    >;
    assert.equal(badBatchRej.reason, "Invalid CRDT operation.");
    // Drain any queued presence messages from before closing so 9d strictly observes the close broadcast!
    aliceWs.drain();
    badBatchWs.close();

    // 9d. Closing a socket immediately excludes the departing peer from broadcasted presence
    const presAfterClose = (await aliceWs.nextWhere(
      (m) => m.type === "presence",
    )) as Extract<ServerRoomMessage, { type: "presence" }>;
    assert.equal(
      presAfterClose.peers.some((p) => p.replicaId === repId),
      false,
      "Closed peer must be excluded immediately from presence broadcast",
    );

    // 9e. Local undo/redo returns exact UTF-16 caretAnchor (ASCII mid-string + emoji)
    const caretClient = new RoomClient();
    caretClient.applyLocalText("hello world");
    caretClient.applyLocalText("hello! world");
    const undoMid = caretClient.undo();
    assert.equal(caretClient.getText(), "hello world");
    assert.ok(undoMid.caretAnchor);
    assert.equal(caretClient.offsetToUtf16(caretClient.resolveAnchor(undoMid.caretAnchor)), 5);
    const redoMid = caretClient.redo();
    assert.equal(caretClient.getText(), "hello! world");
    assert.ok(redoMid.caretAnchor);
    assert.equal(caretClient.offsetToUtf16(caretClient.resolveAnchor(redoMid.caretAnchor)), 6);

    const emojiCaretClient = new RoomClient();
    emojiCaretClient.applyLocalText("abc");
    emojiCaretClient.applyLocalText("😀abc");
    const emojiUndo = emojiCaretClient.undo();
    assert.equal(emojiCaretClient.getText(), "abc");
    assert.ok(emojiUndo.caretAnchor);
    assert.equal(
      emojiCaretClient.offsetToUtf16(emojiCaretClient.resolveAnchor(emojiUndo.caretAnchor)),
      0,
    );
    const emojiRedo = emojiCaretClient.redo();
    assert.equal(emojiCaretClient.getText(), "😀abc");
    assert.ok(emojiRedo.caretAnchor);
    assert.equal(
      emojiCaretClient.offsetToUtf16(emojiCaretClient.resolveAnchor(emojiRedo.caretAnchor)),
      2,
    );

    // 9f-fuzz. Multi-step undo/redo fuzz test (600 randomized runs + exact Delete-twice regression)
    // Exact regression: "hi there" -> Delete twice at index 0 -> Ctrl+Z twice -> MUST be "hi there" (never "ih there"!)
    const delTwice = new RoomClient();
    delTwice.insert(0, "hi there");
    delTwice.delete(0, 1);
    delTwice.delete(0, 1);
    assert.equal(delTwice.getText(), " there");
    delTwice.undo();
    assert.equal(delTwice.getText(), "i there");
    delTwice.undo();
    assert.equal(delTwice.getText(), "hi there");
    delTwice.redo();
    assert.equal(delTwice.getText(), "i there");
    delTwice.redo();
    assert.equal(delTwice.getText(), " there");

    // 600-run seeded multi-step undo/redo fuzz test against an exact history-stack oracle
    let seed = 0x51a7f00d;
    const rand = (n: number) => {
      seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
      return seed % n;
    };
    const alphabet = ["a", "b", "c", "d", " ", "x", "y", "z"];
    for (let run = 0; run < 600; run++) {
      const rc = new RoomClient();
      const history: string[] = [""];
      let cursor = 0;
      const steps = 12 + rand(12);
      for (let step = 0; step < steps; step++) {
        const curText = history[cursor];
        const opKind = rand(5);
        if (opKind === 0 && cursor > 0) {
          rc.undo();
          cursor -= 1;
        } else if (opKind === 1 && cursor < history.length - 1) {
          rc.redo();
          cursor += 1;
        } else if (opKind === 2 && curText.length > 0) {
          const pos = rand(curText.length);
          const count = 1 + rand(Math.min(3, curText.length - pos));
          rc.delete(pos, count);
          const next = curText.slice(0, pos) + curText.slice(pos + count);
          history.splice(cursor + 1, history.length, next);
          cursor += 1;
        } else if (opKind === 3 && curText.length > 0) {
          // Selection replacement via applyLocalText
          const pos = rand(curText.length);
          const count = 1 + rand(Math.min(3, curText.length - pos));
          const ins = alphabet[rand(alphabet.length)] + alphabet[rand(alphabet.length)];
          const next = curText.slice(0, pos) + ins + curText.slice(pos + count);
          if (next !== curText) {
            rc.applyLocalText(next);
            history.splice(cursor + 1, history.length, next);
            cursor += 1;
          }
        } else {
          const pos = rand(curText.length + 1);
          const len = 1 + rand(3);
          let ins = "";
          for (let k = 0; k < len; k++) ins += alphabet[rand(alphabet.length)];
          rc.insert(pos, ins);
          const next = curText.slice(0, pos) + ins + curText.slice(pos);
          history.splice(cursor + 1, history.length, next);
          cursor += 1;
        }
        assert.equal(
          rc.getText(),
          history[cursor],
          `Undo/redo fuzz mismatch on run ${run}, step ${step}`,
        );
      }
      // Unwind all the way back to "" and redo all the way forward
      while (cursor > 0) {
        rc.undo();
        cursor -= 1;
        assert.equal(rc.getText(), history[cursor], `Unwind mismatch on run ${run}`);
      }
      while (cursor < history.length - 1) {
        rc.redo();
        cursor += 1;
        assert.equal(rc.getText(), history[cursor], `Replay mismatch on run ${run}`);
      }
    }

    // 9f. Undo/redo survives reconnect AND offline re-IDing!
    const undoNoteRes = await api(aliceJar, "/api/notes", {
      method: "POST",
      body: JSON.stringify({ title: "Undo Reconnect Note" }),
    });
    const undoNote = (await undoNoteRes.json()) as NoteSummary;
    const uClient = new RoomClient();
    const uWs1 = await openWs<ServerRoomMessage>(aliceJar, `/api/notes/${undoNote.id}/ws`);
    uWs1.send({ type: "sync", syncState: uClient.getSyncStateForHandshake() });
    uClient.onWelcome(
      (await uWs1.nextWhere((m) => m.type === "welcome")) as Extract<
        ServerRoomMessage,
        { type: "welcome" }
      >,
    );
    await sendAndAck(uWs1, uClient, uClient.insert(0, "hello").opsToSend);
    await sendAndAck(uWs1, uClient, uClient.insert(5, "!").opsToSend);
    // Disconnect and reconnect with a brand-new replicaId -> undo MUST still work!
    uWs1.close();
    uClient.onDisconnect();
    uClient.insert(6, " offline");
    const uWs2 = await openWs<ServerRoomMessage>(aliceJar, `/api/notes/${undoNote.id}/ws`);
    uWs2.send({ type: "sync", syncState: uClient.getSyncStateForHandshake() });
    const uWelcome2 = (await uWs2.nextWhere((m) => m.type === "welcome")) as Extract<
      ServerRoomMessage,
      { type: "welcome" }
    >;
    const { opsToSend: remappedOffline } = uClient.onWelcome(uWelcome2);
    await sendAndAck(uWs2, uClient, remappedOffline);
    assert.equal(uClient.getText(), "hello! offline");
    assert.equal(uClient.canUndo(), true);
    // Undo offline edit (whose IDs were remapped during onWelcome!)
    await sendAndAck(uWs2, uClient, uClient.undo().opsToSend);
    assert.equal(uClient.getText(), "hello!");
    // Undo pre-disconnect edit "!"
    await sendAndAck(uWs2, uClient, uClient.undo().opsToSend);
    assert.equal(uClient.getText(), "hello");
    // Redo "!"
    await sendAndAck(uWs2, uClient, uClient.redo().opsToSend);
    assert.equal(uClient.getText(), "hello!");
    uWs2.close();

    // 9g. Live duplicate tab dropping unsynced draft prevents "hi there there" doubling!
    const cloneNoteRes = await api(aliceJar, "/api/notes", {
      method: "POST",
      body: JSON.stringify({ title: "Clone Draft Note" }),
    });
    const cloneNote = (await cloneNoteRes.json()) as NoteSummary;
    const origTab = new RoomClient();
    const origWs = await openWs<ServerRoomMessage>(aliceJar, `/api/notes/${cloneNote.id}/ws`);
    origWs.send({ type: "sync", syncState: origTab.getSyncStateForHandshake() });
    origTab.onWelcome(
      (await origWs.nextWhere((m) => m.type === "welcome")) as Extract<
        ServerRoomMessage,
        { type: "welcome" }
      >,
    );
    await sendAndAck(origWs, origTab, origTab.insert(0, "hi").opsToSend);
    origWs.close();
    origTab.onDisconnect();
    origTab.insert(2, " there");
    // Cloned tab sees original tab's Web Lock held -> loads with `dropUnsynced: true`!
    const clonedTab = RoomClient.load(origTab.save(), { dropUnsynced: true });
    assert.equal(clonedTab.getText(), "hi");
    const origWs2 = await openWs<ServerRoomMessage>(aliceJar, `/api/notes/${cloneNote.id}/ws`);
    origWs2.send({ type: "sync", syncState: origTab.getSyncStateForHandshake() });
    const origOps = origTab.onWelcome(
      (await origWs2.nextWhere((m) => m.type === "welcome")) as Extract<
        ServerRoomMessage,
        { type: "welcome" }
      >,
    ).opsToSend;
    await sendAndAck(origWs2, origTab, origOps);
    const clonedWs = await openWs<ServerRoomMessage>(aliceJar, `/api/notes/${cloneNote.id}/ws`);
    clonedWs.send({ type: "sync", syncState: clonedTab.getSyncStateForHandshake() });
    const clonedOps = clonedTab.onWelcome(
      (await clonedWs.nextWhere((m) => m.type === "welcome")) as Extract<
        ServerRoomMessage,
        { type: "welcome" }
      >,
    ).opsToSend;
    assert.equal(clonedOps.length, 0);
    assert.equal(origTab.getText(), "hi there");
    assert.equal(clonedTab.getText(), "hi there");
    origWs2.close();
    clonedWs.close();

    // 9h. Large 4,500-char live paste & 4,500-char offline edit sent in 1,000-op chunks!
    const pasteNoteRes = await api(aliceJar, "/api/notes", {
      method: "POST",
      body: JSON.stringify({ title: "Large Paste Note" }),
    });
    const pasteNote = (await pasteNoteRes.json()) as NoteSummary;
    const pasteClient = new RoomClient();
    const pasteWs = await openWs<ServerRoomMessage>(aliceJar, `/api/notes/${pasteNote.id}/ws`);
    pasteWs.send({ type: "sync", syncState: pasteClient.getSyncStateForHandshake() });
    pasteClient.onWelcome(
      (await pasteWs.nextWhere((m) => m.type === "welcome")) as Extract<
        ServerRoomMessage,
        { type: "welcome" }
      >,
    );
    const { opsToSend: livePasteOps } = pasteClient.insert(0, "p".repeat(4500));
    const pasteChunks = chunkOps(livePasteOps);
    assert.equal(pasteChunks.length, 5);
    for (const chunk of pasteChunks) {
      await sendAndAck(pasteWs, pasteClient, chunk);
    }
    assert.equal(pasteClient.getText().length, 4500);
    // Now paste another 4,500 chars OFFLINE and reconnect with chunked welcome flush!
    pasteWs.close();
    pasteClient.onDisconnect();
    pasteClient.insert(4500, "q".repeat(4500));
    const pasteWs2 = await openWs<ServerRoomMessage>(aliceJar, `/api/notes/${pasteNote.id}/ws`);
    pasteWs2.send({ type: "sync", syncState: pasteClient.getSyncStateForHandshake() });
    const { opsToSend: offlinePasteOps } = pasteClient.onWelcome(
      (await pasteWs2.nextWhere((m) => m.type === "welcome")) as Extract<
        ServerRoomMessage,
        { type: "welcome" }
      >,
    );
    assert.equal(offlinePasteOps.length, 4500);
    for (const chunk of chunkOps(offlinePasteOps)) {
      await sendAndAck(pasteWs2, pasteClient, chunk);
    }
    const pasteServerRes = await api(aliceJar, `/api/notes/${pasteNote.id}`);
    assert.equal(pasteServerRes.status, 200);
    const pasteServerData = (await pasteServerRes.json()) as { text: string };
    assert.equal(pasteServerData.text.length, 9000);
    pasteWs2.close();

    // 10. Large-document scale (12,000 nodes, zero stack overflow) + deletes allowed at cap!
    const capRes = await api(aliceJar, "/api/notes", {
      method: "POST",
      body: JSON.stringify({ title: "Cap Note" }),
    });
    const capNote = (await capRes.json()) as NoteSummary;
    const capClient = new RoomClient();
    const capWs = await openWs<ServerRoomMessage>(aliceJar, `/api/notes/${capNote.id}/ws`);
    capWs.send({ type: "sync", syncState: capClient.getSyncStateForHandshake() });
    const capWelcome = (await capWs.nextWhere((m) => m.type === "welcome")) as Extract<
      ServerRoomMessage,
      { type: "welcome" }
    >;
    capClient.onWelcome(capWelcome);

    // Root sentinel is 1 node -> insert 11,999 chars across 4 batches (well past old 3,000-char cliff!)
    for (const chunkLen of [3000, 3000, 3000, 2999]) {
      const { opsToSend: chunkOps } = capClient.insert(capClient.getDoc().length, "x".repeat(chunkLen));
      await sendAndAck(capWs, capClient, chunkOps);
    }
    assert.equal(capClient.getDoc().nodeCount, 12000);

    // GET /api/notes/:id succeeds at 12,000 nodes (never 500 stack overflow!)
    const capGet = await api(aliceJar, `/api/notes/${capNote.id}`);
    assert.equal(capGet.status, 200);
    const capData = (await capGet.json()) as { text: string };
    assert.equal(capData.text.length, 11999);

    // One more insert MUST be rejected (exceeds 12,000 nodes)
    const { opsToSend: overOps } = capClient.insert(0, "y");
    capWs.send({ type: "ops", ops: overOps });
    const capRej = (await capWs.nextWhere((m) => m.type === "rejected")) as Extract<
      ServerRoomMessage,
      { type: "rejected" }
    >;
    assert.ok(capRej.reason.includes("12000-node limit"));
    capClient.onRejected(capRej);
    capWs.close();

    // Reconnect and DELETE 10 characters at 12,000 nodes -> MUST SUCCEED!
    const capWs2 = await openWs<ServerRoomMessage>(aliceJar, `/api/notes/${capNote.id}/ws`);
    capWs2.send({ type: "sync", syncState: capClient.getSyncStateForHandshake() });
    const capWelcome2 = (await capWs2.nextWhere((m) => m.type === "welcome")) as Extract<
      ServerRoomMessage,
      { type: "welcome" }
    >;
    capClient.onWelcome(capWelcome2);
    const { opsToSend: delAtCapOps } = capClient.delete(0, 10);
    await sendAndAck(capWs2, capClient, delAtCapOps);
    assert.equal(capClient.getText().length, 11989);
    capWs2.close();

    // 11. Durable Object restart persistence (both normal + 12,000-node large note)!
    aliceWs.close();
    bobWs5.close();
    await mf.dispose();
    mf = make();

    const afterRestart = await api(aliceJar, `/api/notes/${note.id}`);
    assert.equal(afterRestart.status, 200);
    const persisted = (await afterRestart.json()) as { note: NoteSummary; text: string };
    assert.equal(persisted.text, "ALICE BOBPX world 🚀");

    const largeAfterRestart = await api(aliceJar, `/api/notes/${capNote.id}`);
    assert.equal(largeAfterRestart.status, 200);
    const persistedLarge = (await largeAfterRestart.json()) as { text: string };
    assert.equal(persistedLarge.text.length, 11989);
  } finally {
    await mf.dispose();
    rmSync(dir, { recursive: true, force: true });
  }
});
