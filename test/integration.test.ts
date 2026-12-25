import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { chunkOps, FugueDoc, SyncClient, type FugueOp } from "fugue-lemmascript";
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

test("real Worker + SQLite Durable Objects: OTP security & per-IP limits, RBAC 401/403/last-owner, SyncClient/SyncRoom sync, clones without Web Locks, replica_owners spoofing, node-cap deletes, caret, undo, and restart persistence", async () => {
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

  async function sendAndAck(ws: WsInbox<ServerRoomMessage>, rc: SyncClient, ops: FugueOp[]) {
    ws.send({ type: "ops", ops });
    const ack = (await ws.nextWhere((m) => m.type === "ack")) as Extract<
      ServerRoomMessage,
      { type: "ack" }
    >;
    const { needsResync } = rc.onAck(ack.keys);
    assert.equal(needsResync, false);
    return ack;
  }

  async function handshake(ws: WsInbox<ServerRoomMessage>, rc: SyncClient) {
    ws.send(rc.createHelloMessage());
    const welcome = (await ws.nextWhere((m) => m.type === "welcome")) as Extract<
      ServerRoomMessage,
      { type: "welcome" }
    >;
    const res = rc.onWelcome(welcome);
    assert.equal(res.mismatch, null);
    return { welcome, ...res };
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

    // 4. Edit before welcome + pre-welcome caret anchor preservation (zero remapping!)
    const aliceClient = new SyncClient({ roomId: note.id });
    const aliceWs = await openWs<ServerRoomMessage>(aliceJar, `/api/notes/${note.id}/ws`);
    await handshake(aliceWs, aliceClient);

    const { opsToSend: helloOps } = aliceClient.insert(0, "hello");
    await sendAndAck(aliceWs, aliceClient, helloOps);

    // Brand-new Bob edits BEFORE connecting / receiving welcome, with caret inside "BOB" (after "B")
    const bobClient = new SyncClient({ roomId: note.id });
    assert.notEqual(bobClient.getReplicaId(), aliceClient.getReplicaId());
    const preWelcome = bobClient.insert(0, "BOB");
    assert.equal(preWelcome.opsToSend.length, 0);
    const preAnchor = bobClient.createAnchor(1, "right"); // right after first 'B'

    const bobWs = await openWs<ServerRoomMessage>(bobJar, `/api/notes/${note.id}/ws`);
    const { opsToSend: bobPreOps } = await handshake(bobWs, bobClient);
    assert.equal(bobPreOps.length, 3);
    assert.ok(
      bobPreOps.every((op) => op.tag === "insert" && op.id.replica === bobClient.getReplicaId()),
      "Pre-welcome ops keep Bob's immutable 52-bit replicaId!",
    );

    // Anchor stays pinned right after 'B' automatically without any remapping!
    const merged4 = bobClient.getText();
    assert.ok(
      merged4 === "helloBOB" || merged4 === "BOBhello",
      `Expected non-interleaved merge, got ${JSON.stringify(merged4)}`,
    );
    assert.equal(bobClient.resolveAnchor(preAnchor), merged4.indexOf("BOB") + 1);

    await sendAndAck(bobWs, bobClient, bobPreOps);
    const aliceGotBob = (await aliceWs.nextWhere((m) => m.type === "ops")) as Extract<
      ServerRoomMessage,
      { type: "ops" }
    >;
    aliceClient.onRemoteOps(aliceGotBob.ops);

    assert.equal(aliceClient.getText(), merged4);
    assert.equal(bobClient.getText(), merged4);
    assert.equal(FugueDoc.treesEqual(aliceClient.getDoc(), bobClient.getDoc()), true);

    // 5. Cloned tab WITHOUT Web Locks: `bobTab2` loads `bobClient.save()` -> mints a brand-new
    //    52-bit replicaId for new edits even if tab1 closes before clone connects!
    const bobTab2 = SyncClient.load(bobClient.save(), { roomId: note.id });
    assert.notEqual(
      bobTab2.getReplicaId(),
      bobClient.getReplicaId(),
      "Cloned tab must mint a fresh 52-bit replicaId!",
    );

    bobWs.close();
    bobClient.onDisconnect();
    bobClient.insert(bobClient.getDoc().length, "X");
    bobTab2.insert(bobTab2.getDoc().length, "P");

    const bobTab2Ws = await openWs<ServerRoomMessage>(bobJar, `/api/notes/${note.id}/ws`);
    const { opsToSend: tab2Ops } = await handshake(bobTab2Ws, bobTab2);
    await sendAndAck(bobTab2Ws, bobTab2, tab2Ops);
    const aliceGotP = (await aliceWs.nextWhere((m) => m.type === "ops")) as Extract<
      ServerRoomMessage,
      { type: "ops" }
    >;
    aliceClient.onRemoteOps(aliceGotP.ops);

    const bobWs2 = await openWs<ServerRoomMessage>(bobJar, `/api/notes/${note.id}/ws`);
    const { opsToSend: bobXOps } = await handshake(bobWs2, bobClient);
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

    const merged5 = aliceClient.getText();
    assert.ok(
      merged5 === `${merged4}PX` || merged5 === `${merged4}XP`,
      `Unexpected cloned-tab merge: ${JSON.stringify(merged5)}`,
    );
    assert.equal(FugueDoc.treesEqual(aliceClient.getDoc(), bobClient.getDoc()), true);
    assert.equal(FugueDoc.treesEqual(aliceClient.getDoc(), bobTab2.getDoc()), true);
    bobTab2Ws.close();

    // 6. Silent connection drop loses NO in-flight edits!
    //    `bobClient` is connected, underlying WS dies silently, Bob types " world" while
    //    still thinking `connected === true`, then disconnects and reconnects -> preserved!
    bobWs2.close();
    const { opsToSend: lostInFlight } = bobClient.insert(bobClient.getDoc().length, " world");
    assert.equal(lostInFlight.length, 6, "In-flight edit while connected produces opsToSend");
    bobClient.onDisconnect();

    const bobWs3 = await openWs<ServerRoomMessage>(bobJar, `/api/notes/${note.id}/ws`);
    const { opsToSend: recoveredOps } = await handshake(bobWs3, bobClient);
    assert.equal(recoveredOps.length, 6, "All 6 in-flight chars must survive silent drop!");
    await sendAndAck(bobWs3, bobClient, recoveredOps);
    const aliceGotWorld = (await aliceWs.nextWhere((m) => m.type === "ops")) as Extract<
      ServerRoomMessage,
      { type: "ops" }
    >;
    aliceClient.onRemoteOps(aliceGotWorld.ops);
    const merged6 = `${merged5} world`;
    assert.equal(aliceClient.getText(), merged6);
    assert.equal(bobClient.getText(), merged6);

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
    assert.equal(aliceClient.getText(), `${merged6}!`);
    bobWs3.close();

    const bobReloaded = SyncClient.load(snapshotBeforeAck, { roomId: note.id });
    const bobWsReload = await openWs<ServerRoomMessage>(bobJar, `/api/notes/${note.id}/ws`);
    const { opsToSend: reloadResend } = await handshake(bobWsReload, bobReloaded);
    assert.equal(reloadResend.length, 0, "Already-committed op must NOT be re-sent after reload!");
    assert.equal(bobReloaded.getText(), `${merged6}!`);
    assert.equal(FugueDoc.treesEqual(aliceClient.getDoc(), bobReloaded.getDoc()), true);

    // Delete the "!" cleanly so the remaining tests continue from `merged6`
    const { opsToSend: delReloadBang } = bobReloaded.delete(bobReloaded.getDoc().length - 1, 1);
    await sendAndAck(bobWsReload, bobReloaded, delReloadBang);
    const aliceGotDelBang = (await aliceWs.nextWhere((m) => m.type === "ops")) as Extract<
      ServerRoomMessage,
      { type: "ops" }
    >;
    aliceClient.onRemoteOps(aliceGotDelBang.ops);
    assert.equal(aliceClient.getText(), merged6);
    const bobWs3Next = bobWsReload;

    // 7. Offline delete NEVER deletes Alice's concurrent text!
    //    Bob goes offline and deletes "hello"; Alice prepends "ALICE " ->
    //    must converge with Alice's text completely intact!
    bobWs3Next.close();
    bobReloaded.onDisconnect();
    const helloIdx = bobReloaded.getText().indexOf("hello");
    assert.ok(helloIdx >= 0);
    bobReloaded.delete(helloIdx, 5); // deletes "hello"

    const { opsToSend: alicePrefixOps } = aliceClient.insert(0, "ALICE ");
    await sendAndAck(aliceWs, aliceClient, alicePrefixOps);

    const bobWs4 = await openWs<ServerRoomMessage>(bobJar, `/api/notes/${note.id}/ws`);
    const { opsToSend: bobDelOps } = await handshake(bobWs4, bobReloaded);
    assert.equal(bobDelOps.length, 5);
    assert.ok(bobDelOps.every((op) => op.tag === "delete"));
    await sendAndAck(bobWs4, bobReloaded, bobDelOps);

    const aliceGotDel = (await aliceWs.nextWhere((m) => m.type === "ops")) as Extract<
      ServerRoomMessage,
      { type: "ops" }
    >;
    aliceClient.onRemoteOps(aliceGotDel.ops);

    const merged7 = `ALICE ${merged6.replace("hello", "")}`;
    assert.equal(aliceClient.getText(), merged7);
    assert.equal(bobReloaded.getText(), merged7);
    assert.equal(FugueDoc.treesEqual(aliceClient.getDoc(), bobReloaded.getDoc()), true);

    // 8. Missing causal parent rejected + cross-user replica ownership spoofing rejected
    //    + oversized batch rejected + post-rejection resyncHello on SAME socket preserves counter floor!
    const bobRepBeforeRej = bobReloaded.getReplicaId();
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
    assert.equal(orphanRej.reason, "non-causal or conflicting ops");

    // Batch A #7: trailing op sent before a fresh `hello` is fenced by SyncRoom!
    bobWs4.send({ type: "ops", ops: [orphanOp] });
    const fencedRej = (await bobWs4.nextWhere((m) => m.type === "rejected")) as Extract<
      ServerRoomMessage,
      { type: "rejected" }
    >;
    assert.equal(fencedRej.reason, "session awaiting resync after rejection");

    // Fresh `hello` clears the session fence before testing cross-user spoofing
    bobWs4.send(bobReloaded.createHelloMessage());
    await bobWs4.nextWhere((m) => m.type === "welcome");

    // Cross-user spoofing: Bob forging an insert using Alice's 52-bit replicaId MUST be rejected!
    const spoofOp: FugueOp = {
      tag: "insert",
      id: { replica: aliceClient.getReplicaId(), counter: 999 },
      parent: { replica: 0, counter: 0 },
      side: "right",
      value: "Z",
    };
    bobWs4.send({ type: "ops", ops: [spoofOp] });
    const spoofRej = (await bobWs4.nextWhere((m) => m.type === "rejected")) as Extract<
      ServerRoomMessage,
      { type: "rejected" }
    >;
    assert.equal(spoofRej.reason, "replica ownership mismatch");

    // Fresh `hello` clears the session fence before testing batch-size rejection
    bobWs4.send(bobReloaded.createHelloMessage());
    await bobWs4.nextWhere((m) => m.type === "welcome");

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
    assert.equal(hugeRej.reason, "batch size limit (4000 ops) exceeded");

    // Client handles rollback -> sends resyncHello on the SAME open socket -> stays synced!
    const rb = bobReloaded.onRejected(hugeRej);
    assert.equal(rb.ignored, false);
    assert.equal(bobReloaded.isConnected(), false);
    assert.equal(bobReloaded.isAwaitingResync(), true);
    bobWs4.send(rb.resyncHello);
    const resyncWelcome = (await bobWs4.nextWhere((m) => m.type === "welcome")) as Extract<
      ServerRoomMessage,
      { type: "welcome" }
    >;
    const wAfterRej = bobReloaded.onWelcome(resyncWelcome);
    assert.equal(wAfterRej.mismatch, null);
    assert.equal(bobReloaded.isConnected(), true);
    const bobWs5 = bobWs4;

    // 9. Collaborative Undo + Anchored Caret
    const aliceAnchor = aliceClient.createAnchor(5, "right"); // after "ALICE"
    const { opsToSend: bangOps } = aliceClient.insert(5, "!");
    await sendAndAck(aliceWs, aliceClient, bangOps);
    const bobGotBang = (await bobWs5.nextWhere((m) => m.type === "ops")) as Extract<
      ServerRoomMessage,
      { type: "ops" }
    >;
    bobReloaded.onRemoteOps(bobGotBang.ops);
    assert.equal(aliceClient.getText(), `ALICE!${merged7.slice(5)}`);
    assert.equal(aliceClient.resolveAnchor(aliceAnchor), 5);

    const { opsToSend: undoOps } = aliceClient.undo();
    await sendAndAck(aliceWs, aliceClient, undoOps);
    const bobGotUndo = (await bobWs5.nextWhere((m) => m.type === "ops")) as Extract<
      ServerRoomMessage,
      { type: "ops" }
    >;
    bobReloaded.onRemoteOps(bobGotUndo.ops);
    assert.equal(aliceClient.getText(), merged7);
    assert.equal(bobReloaded.getText(), merged7);

    // 9b. Emoji code-point sync + UTF-16 caret preservation
    const { opsToSend: emojiOps } = aliceClient.insert(aliceClient.getDoc().length, " 🚀");
    assert.equal(emojiOps.length, 2, "Space + 🚀 must be 2 code-point ops");
    await sendAndAck(aliceWs, aliceClient, emojiOps);
    const bobGotEmoji = (await bobWs5.nextWhere((m) => m.type === "ops")) as Extract<
      ServerRoomMessage,
      { type: "ops" }
    >;
    bobReloaded.onRemoteOps(bobGotEmoji.ops);
    const finalMainText = `${merged7} 🚀`;
    assert.equal(aliceClient.getText(), finalMainText);
    assert.equal(bobReloaded.getText(), finalMainText);
    const utf16End = aliceClient.getText().length;
    const emojiEndAnchor = aliceClient.createAnchor(aliceClient.utf16ToOffset(utf16End), "right");
    assert.equal(aliceClient.offsetToUtf16(aliceClient.resolveAnchor(emojiEndAnchor)), utf16End);

    // 9c. Server rejects left-of-root insert in multi-op batch & ignores malformed hello syncState
    const badBatchWs = await openWs<ServerRoomMessage>(aliceJar, `/api/notes/${note.id}/ws`);
    badBatchWs.send({
      type: "hello",
      syncState: { vv: { bad: 1 }, dots: ["not-a-dot"], deleted: [] },
    });
    const probeClient = new SyncClient({ roomId: note.id });
    await handshake(badBatchWs, probeClient);
    const presenceBeforeClose = (await badBatchWs.nextWhere(
      (m) => m.type === "presence",
    )) as Extract<ServerRoomMessage, { type: "presence" }>;
    assert.equal(presenceBeforeClose.peers.length, 3);

    const repId = probeClient.getReplicaId();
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
    assert.equal(badBatchRej.reason, "invalid ops payload");
    // Drain any queued presence messages from before closing so 9d strictly observes the close broadcast!
    aliceWs.drain();
    badBatchWs.close();

    // 9d. Closing a socket immediately excludes the departing peer from broadcasted presence
    const presAfterClose = (await aliceWs.nextWhere(
      (m) => m.type === "presence",
    )) as Extract<ServerRoomMessage, { type: "presence" }>;
    assert.equal(
      presAfterClose.peers.length,
      2,
      "Closed peer must be excluded immediately from presence broadcast (3 -> 2 peers)",
    );

    // 9e. Local undo/redo returns exact UTF-16 caretAnchor (ASCII mid-string + emoji)
    const caretClient = new SyncClient({ roomId: "local-caret" });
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

    const emojiCaretClient = new SyncClient({ roomId: "local-emoji" });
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
    const delTwice = new SyncClient({ roomId: "local-del" });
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
      const rc = new SyncClient({ roomId: `fuzz-${run}` });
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

    // 9f. Undo/redo survives reconnect automatically (zero op remapping)!
    const undoNoteRes = await api(aliceJar, "/api/notes", {
      method: "POST",
      body: JSON.stringify({ title: "Undo Reconnect Note" }),
    });
    const undoNote = (await undoNoteRes.json()) as NoteSummary;
    const uClient = new SyncClient({ roomId: undoNote.id });
    const uWs1 = await openWs<ServerRoomMessage>(aliceJar, `/api/notes/${undoNote.id}/ws`);
    await handshake(uWs1, uClient);
    await sendAndAck(uWs1, uClient, uClient.insert(0, "hello").opsToSend);
    await sendAndAck(uWs1, uClient, uClient.insert(5, "!").opsToSend);
    uWs1.close();
    uClient.onDisconnect();
    uClient.insert(6, " offline");
    const uWs2 = await openWs<ServerRoomMessage>(aliceJar, `/api/notes/${undoNote.id}/ws`);
    const { opsToSend: offlineUndoOps } = await handshake(uWs2, uClient);
    await sendAndAck(uWs2, uClient, offlineUndoOps);
    assert.equal(uClient.getText(), "hello! offline");
    assert.equal(uClient.canUndo(), true);
    await sendAndAck(uWs2, uClient, uClient.undo().opsToSend);
    assert.equal(uClient.getText(), "hello!");
    await sendAndAck(uWs2, uClient, uClient.undo().opsToSend);
    assert.equal(uClient.getText(), "hello");
    await sendAndAck(uWs2, uClient, uClient.redo().opsToSend);
    assert.equal(uClient.getText(), "hello!");
    uWs2.close();

    // 9g. Live duplicate tab WITHOUT Web Locks keeps offline draft and NEVER doubles text!
    //     BOTH tabs connect and send the copied offline draft concurrently -> "hi there" (never "hi there there")!
    const cloneNoteRes = await api(aliceJar, "/api/notes", {
      method: "POST",
      body: JSON.stringify({ title: "Clone Draft Note" }),
    });
    const cloneNote = (await cloneNoteRes.json()) as NoteSummary;
    const origTab = new SyncClient({ roomId: cloneNote.id });
    const origWs = await openWs<ServerRoomMessage>(aliceJar, `/api/notes/${cloneNote.id}/ws`);
    await handshake(origWs, origTab);
    await sendAndAck(origWs, origTab, origTab.insert(0, "hi").opsToSend);
    origWs.close();
    origTab.onDisconnect();
    origTab.insert(2, " there");

    // Cloned tab loads FULL snapshot (keeping unsynced " there" — NO Web Locks!)
    const clonedTab = SyncClient.load(origTab.save(), { roomId: cloneNote.id });
    assert.equal(clonedTab.getText(), "hi there");

    // BOTH tabs connect and BOTH send their copy of " there" concurrently before server sees either!
    const origWs2 = await openWs<ServerRoomMessage>(aliceJar, `/api/notes/${cloneNote.id}/ws`);
    const clonedWs = await openWs<ServerRoomMessage>(aliceJar, `/api/notes/${cloneNote.id}/ws`);
    const origHand = await handshake(origWs2, origTab);
    const clonedHand = await handshake(clonedWs, clonedTab);
    assert.equal(origHand.opsToSend.length, 6);
    assert.equal(clonedHand.opsToSend.length, 6);
    await sendAndAck(origWs2, origTab, origHand.opsToSend);
    await sendAndAck(clonedWs, clonedTab, clonedHand.opsToSend);
    assert.equal(origTab.getText(), "hi there");
    assert.equal(clonedTab.getText(), "hi there");
    const cloneCheck = (await (await api(aliceJar, `/api/notes/${cloneNote.id}`)).json()) as {
      text: string;
    };
    assert.equal(cloneCheck.text, "hi there");
    origWs2.close();
    clonedWs.close();

    // 9h. Large 4,500-char live paste & 4,500-char offline edit sent in 1,000-op chunks!
    const pasteNoteRes = await api(aliceJar, "/api/notes", {
      method: "POST",
      body: JSON.stringify({ title: "Large Paste Note" }),
    });
    const pasteNote = (await pasteNoteRes.json()) as NoteSummary;
    const pasteClient = new SyncClient({ roomId: pasteNote.id });
    const pasteWs = await openWs<ServerRoomMessage>(aliceJar, `/api/notes/${pasteNote.id}/ws`);
    await handshake(pasteWs, pasteClient);
    const { chunks: pasteChunks } = pasteClient.insert(0, "p".repeat(4500));
    assert.equal(pasteChunks.length, 5);
    for (const chunk of pasteChunks) {
      await sendAndAck(pasteWs, pasteClient, chunk);
    }
    assert.equal(pasteClient.getText().length, 4500);
    // Paste another 4,500 chars OFFLINE and reconnect with chunked welcome flush!
    pasteWs.close();
    pasteClient.onDisconnect();
    pasteClient.insert(4500, "q".repeat(4500));
    const pasteWs2 = await openWs<ServerRoomMessage>(aliceJar, `/api/notes/${pasteNote.id}/ws`);
    const { chunks: offlinePasteChunks } = await handshake(pasteWs2, pasteClient);
    assert.equal(offlinePasteChunks.length, 5);
    for (const chunk of offlinePasteChunks) {
      await sendAndAck(pasteWs2, pasteClient, chunk);
    }
    const pasteServerRes = await api(aliceJar, `/api/notes/${pasteNote.id}`);
    assert.equal(pasteServerRes.status, 200);
    const pasteServerData = (await pasteServerRes.json()) as { text: string };
    assert.equal(pasteServerData.text.length, 9000);
    pasteWs2.close();

    // 10. Large-document scale (12,000 nodes, SQLite batch rows) + deletes allowed at cap
    //     + rejected recovery text preserved in document order!
    const capRes = await api(aliceJar, "/api/notes", {
      method: "POST",
      body: JSON.stringify({ title: "Cap Note" }),
    });
    const capNote = (await capRes.json()) as NoteSummary;
    const capClient = new SyncClient({ roomId: capNote.id });
    const capWs = await openWs<ServerRoomMessage>(aliceJar, `/api/notes/${capNote.id}/ws`);
    await handshake(capWs, capClient);

    // Root sentinel is 1 node -> insert 11,999 chars across 4 batches
    for (const chunkLen of [3000, 3000, 3000, 2999]) {
      const { opsToSend: batchOps } = capClient.insert(
        capClient.getDoc().length,
        "x".repeat(chunkLen),
      );
      for (const c of chunkOps(batchOps, 3000)) {
        await sendAndAck(capWs, capClient, c);
      }
    }
    assert.equal(capClient.getNodeCount(), 12000);

    // GET /api/notes/:id succeeds at 12,000 nodes
    const capGet = await api(aliceJar, `/api/notes/${capNote.id}`);
    assert.equal(capGet.status, 200);
    const capData = (await capGet.json()) as { text: string };
    assert.equal(capData.text.length, 11999);

    // One more insert MUST be rejected (exceeds 12,000 nodes) and recovery text preserved!
    const { opsToSend: overOps } = capClient.insert(0, "y");
    capWs.send({ type: "ops", ops: overOps });
    const capRej = (await capWs.nextWhere((m) => m.type === "rejected")) as Extract<
      ServerRoomMessage,
      { type: "rejected" }
    >;
    assert.equal(capRej.reason, "document size limit (12000 nodes) exceeded");
    const capRb = capClient.onRejected(capRej);
    assert.equal(capRb.rejectedText, "y");
    assert.equal(capClient.getRejectedRecoveryText(), "y");

    // Resync on the SAME open socket
    capWs.send(capRb.resyncHello);
    const capResyncW = (await capWs.nextWhere((m) => m.type === "welcome")) as Extract<
      ServerRoomMessage,
      { type: "welcome" }
    >;
    assert.equal(capClient.onWelcome(capResyncW).mismatch, null);

    // P1 #3: At 12,000-node cap, replacing 1,000 chars with "B" stays in ONE atomic message (1,001 <= 4,000)!
    // Server rejects atomically -> ALL 11,999 chars survive & recovery holds "B"!
    capClient.clearRejectedRecoveryText();
    const repAtCap = capClient.replace(0, 1_000, "B");
    assert.equal(repAtCap.chunks.length, 1, "1,001-op replacement must stay in one atomic message!");
    capWs.send({ type: "ops", ops: repAtCap.chunks[0] });
    const repCapRej = (await capWs.nextWhere((m) => m.type === "rejected")) as Extract<
      ServerRoomMessage,
      { type: "rejected" }
    >;
    assert.equal(repCapRej.reason, "document size limit (12000 nodes) exceeded");
    const repCapRb = capClient.onRejected(repCapRej);
    assert.equal(repCapRb.rejectedText, "B");
    assert.equal(capClient.getText().length, 11_999);
    capWs.send(repCapRb.resyncHello);
    const capResyncW2 = (await capWs.nextWhere((m) => m.type === "welcome")) as Extract<
      ServerRoomMessage,
      { type: "welcome" }
    >;
    assert.equal(capClient.onWelcome(capResyncW2).mismatch, null);

    // Now DELETE 10 characters at 12,000 nodes -> MUST SUCCEED!
    const { opsToSend: delAtCapOps } = capClient.delete(0, 10);
    await sendAndAck(capWs, capClient, delAtCapOps);
    assert.equal(capClient.getText().length, 11989);
    capWs.close();

    // 11. Durable Object restart persistence (SQLite fugue_batches + replica_owners)!
    aliceWs.close();
    bobWs5.close();
    await mf.dispose();
    mf = make();

    const afterRestart = await api(aliceJar, `/api/notes/${note.id}`);
    assert.equal(afterRestart.status, 200);
    const persisted = (await afterRestart.json()) as { note: NoteSummary; text: string };
    assert.equal(persisted.text, finalMainText);

    const largeAfterRestart = await api(aliceJar, `/api/notes/${capNote.id}`);
    assert.equal(largeAfterRestart.status, 200);
    const persistedLarge = (await largeAfterRestart.json()) as { text: string };
    assert.equal(persistedLarge.text.length, 11989);

    // Cross-user replica ownership MUST still block Bob from spoofing Alice's replicaId AFTER DO restart!
    const bobPostRestartWs = await openWs<ServerRoomMessage>(bobJar, `/api/notes/${note.id}/ws`);
    const bobPostRestart = new SyncClient({ roomId: note.id });
    await handshake(bobPostRestartWs, bobPostRestart);
    bobPostRestartWs.send({
      type: "ops",
      ops: [
        {
          tag: "insert",
          id: { replica: aliceClient.getReplicaId(), counter: 9999 },
          parent: { replica: 0, counter: 0 },
          side: "right",
          value: "S",
        },
      ],
    });
    const postRestartSpoofRej = (await bobPostRestartWs.nextWhere(
      (m) => m.type === "rejected",
    )) as Extract<ServerRoomMessage, { type: "rejected" }>;
    assert.equal(postRestartSpoofRej.reason, "replica ownership mismatch");

    // 12. Multi-chunk viewer rejection recovery (4,500 chars > 4,000 maxOpsPerMessage) + live access revocation (1008)!
    const revNoteRes = await api(aliceJar, "/api/notes", {
      method: "POST",
      body: JSON.stringify({ title: "Viewer & Revoke Note" }),
    });
    const revNote = (await revNoteRes.json()) as NoteSummary;
    await api(aliceJar, `/api/notes/${revNote.id}/members`, {
      method: "POST",
      body: JSON.stringify({ email: "bob@example.com", role: "editor" }),
    });
    const bobRevClient = new SyncClient({ roomId: revNote.id });
    // Bob types 4,500 chars offline (including a delete!) before being downgraded to viewer
    bobRevClient.insert(0, "a".repeat(2200) + "DELETE_ME" + "b".repeat(2300));
    bobRevClient.delete(2200, 9); // visible unacked text is 2200 'a' + 2300 'b' (4,500 chars)
    await api(aliceJar, `/api/notes/${revNote.id}/members`, {
      method: "POST",
      body: JSON.stringify({ email: "bob@example.com", role: "viewer" }),
    });
    const bobRevWs = await openWs<ServerRoomMessage>(bobJar, `/api/notes/${revNote.id}/ws`);
    const { chunks: viewerChunks } = await handshake(bobRevWs, bobRevClient);
    assert.equal(viewerChunks.length, 5);
    for (const c of viewerChunks) {
      bobRevWs.send({ type: "ops", ops: c });
    }
    const rejects: Array<Extract<ServerRoomMessage, { type: "rejected" }>> = [];
    for (let i = 0; i < viewerChunks.length; i++) {
      rejects.push(
        (await bobRevWs.nextWhere((m) => m.type === "rejected")) as Extract<
          ServerRoomMessage,
          { type: "rejected" }
        >,
      );
    }
    const rb1 = bobRevClient.onRejected(rejects[0]);
    assert.equal(rb1.ignored, false);
    assert.equal(rb1.rejectedText, "a".repeat(2200) + "b".repeat(2300));
    // Subsequent chunk rejections MUST be ignored without clobbering recovery text!
    for (let i = 1; i < rejects.length; i++) {
      assert.equal(bobRevClient.onRejected(rejects[i]).ignored, true);
    }
    assert.equal(bobRevClient.getRejectedRecoveryText(), "a".repeat(2200) + "b".repeat(2300));
    // Resync on same socket succeeds
    bobRevWs.send(rb1.resyncHello);
    const revResyncW = (await bobRevWs.nextWhere((m) => m.type === "welcome")) as Extract<
      ServerRoomMessage,
      { type: "welcome" }
    >;
    assert.equal(bobRevClient.onWelcome(revResyncW).mismatch, null);
    assert.equal(bobRevClient.isConnected(), true);
    assert.equal(bobRevClient.getText(), "");

    // Now Alice revokes Bob while Bob is live -> Bob receives `{ type: "revoked" }` & reconnect gets 403!
    const revokeRes = await api(
      aliceJar,
      `/api/notes/${revNote.id}/members/${encodeURIComponent("bob@example.com")}`,
      { method: "DELETE" },
    );
    assert.equal(revokeRes.status, 200);
    const revMsg = (await bobRevWs.nextWhere((m) => m.type === "revoked")) as Extract<
      ServerRoomMessage,
      { type: "revoked" }
    >;
    assert.ok(revMsg.reason.includes("revoked"));
    const bobAfterRevokeWs = await mf.dispatchFetch(
      `http://127.0.0.1:8787/api/notes/${revNote.id}/ws`,
      { headers: { Upgrade: "websocket", Cookie: bobJar.header() } },
    );
    assert.equal(bobAfterRevokeWs.status, 403);
    bobRevWs.close();
    bobPostRestartWs.close();
  } finally {
    await mf.dispose();
    rmSync(dir, { recursive: true, force: true });
  }
});

test("legacy KV 'doc' snapshot migrates cleanly to SQLite fugue_batches and corrupt KV 'doc' never overwrites data", async () => {
  const dir = mkdtempSync(join(tmpdir(), "chorus-legacy-"));
  try {
    // 1. Seed a legacy v0.1 single-key KV ("meta" + "doc") note and a corrupt note using the same SQLite DO storage
    const legacyDoc = new FugueDoc(2);
    legacyDoc.insert(0, "Legacy 🚀 note!");
    legacyDoc.delete(6, 1); // delete space before 🚀
    legacyDoc.insert(6, " "); // re-insert space
    const legacySavedDoc = legacyDoc.save();
    assert.equal(legacyDoc.toString(), "Legacy 🚀 note!");

    const seederScript = `
      import { DurableObject } from "cloudflare:workers";
      export class NoteRoom extends DurableObject {
        async fetch(request) {
          const url = new URL(request.url);
          if (request.method === "GET" && url.pathname === "/inspect") {
            const doc = await this.ctx.storage.get("doc");
            const batches = this.ctx.storage.sql
              .exec("SELECT ops_json FROM fugue_batches ORDER BY seq")
              .toArray().map((row) => row.ops_json);
            return Response.json({ hasDoc: doc !== undefined, doc: doc ?? null, batchCount: batches.length, batches });
          }
          const body = await request.json();
          if (body.batch) {
            this.ctx.storage.sql.exec("CREATE TABLE fugue_batches (seq INTEGER PRIMARY KEY, ops_json TEXT NOT NULL)");
            this.ctx.storage.sql.exec("INSERT INTO fugue_batches (ops_json) VALUES (?)", body.batch);
          }
          await this.ctx.storage.put({ meta: body.meta, doc: body.doc });
          return new Response("ok");
        }
      }
      export class UserIndex extends DurableObject {
        async fetch() { return new Response("ok"); }
      }
      export default {
        async fetch(request, env) {
          const url = new URL(request.url);
          const id = url.searchParams.get("id");
          const stub = env.NOTE_ROOMS.get(env.NOTE_ROOMS.idFromName(id));
          return stub.fetch(request);
        }
      };
    `;

    const seederMf = new Miniflare({
      ...convertV4MiniflareOptions({
        name: "chorus-legacy-test",
        modules: true,
        script: seederScript,
        compatibilityDate: "2026-11-30",
        durableObjects: {
          NOTE_ROOMS: { className: "NoteRoom", useSQLite: true },
          USER_INDEX: { className: "UserIndex", useSQLite: true },
        },
        durableObjectsPersist: dir,
      }),
      resourcePersistencePath: dir,
    });

    const seedGood = await seederMf.dispatchFetch("http://127.0.0.1:8787/seed?id=nlegacy1", {
      method: "POST",
      body: JSON.stringify({
        meta: {
          id: "nlegacy1",
          title: "Legacy Note",
          members: { "alice@example.com": "owner" },
          nextReplicaId: 5,
          updatedAt: Date.now(),
          deleted: false,
        },
        doc: legacySavedDoc,
      }),
    });
    assert.equal(seedGood.status, 200);

    const seedCorrupt = await seederMf.dispatchFetch("http://127.0.0.1:8787/seed?id=ncorrupt1", {
      method: "POST",
      body: JSON.stringify({
        meta: {
          id: "ncorrupt1",
          title: "Corrupt Note",
          members: { "alice@example.com": "owner" },
          nextReplicaId: 2,
          updatedAt: Date.now(),
          deleted: false,
        },
        doc: "{not valid json!!!",
      }),
    });
    assert.equal(seedCorrupt.status, 200);

    // Wave 2: valid JSON legacy KV snapshot with a missing parent (leaves unresolved pending op!)
    const orphanDocJson = JSON.stringify({
      version: 1,
      replicaId: 2,
      counter: 1,
      ops: [
        {
          tag: "insert",
          id: { replica: 2, counter: 1 },
          parent: { replica: 99, counter: 1 },
          side: "right",
          value: "x",
        },
      ],
      pending: [],
    });
    const seedOrphan = await seederMf.dispatchFetch("http://127.0.0.1:8787/seed?id=norphan1", {
      method: "POST",
      body: JSON.stringify({
        meta: {
          id: "norphan1",
          title: "Orphan Legacy Note",
          members: { "alice@example.com": "owner" },
          nextReplicaId: 3,
          updatedAt: Date.now(),
          deleted: false,
        },
        doc: orphanDocJson,
      }),
    });
    assert.equal(seedOrphan.status, 200);

    // The first insert is (2, 1) in both stores, but KV says "L" and SQLite says "X".
    const conflictingBatch = JSON.stringify(new FugueDoc(2).insert(0, "X"));
    const seedConflict = await seederMf.dispatchFetch("http://127.0.0.1:8787/seed?id=nconflict1", {
      method: "POST",
      body: JSON.stringify({
        meta: {
          id: "nconflict1",
          title: "Conflicting Legacy Note",
          members: { "alice@example.com": "owner" },
          updatedAt: Date.now(),
          deleted: false,
        },
        doc: legacySavedDoc,
        batch: conflictingBatch,
      }),
    });
    assert.equal(seedConflict.status, 200);
    await seederMf.dispose();

    // 2. Boot the REAL upgraded production worker against the exact same DO persistence directory!
    const makeProd = () =>
      new Miniflare({
        ...convertV4MiniflareOptions({
          name: "chorus-legacy-test",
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

    let mf = makeProd();
    const jar = new CookieJar();
    const api = async (path: string, init: { method?: string; body?: string } = {}) => {
      const headers: Record<string, string> = {};
      if (jar.header()) headers["Cookie"] = jar.header();
      if (init.body) headers["Content-Type"] = "application/json";
      const res = await mf.dispatchFetch(`http://127.0.0.1:8787${path}`, { ...init, headers });
      jar.absorb(res);
      return res;
    };

    const startRes = await api("/api/auth/start", {
      method: "POST",
      body: JSON.stringify({ email: "alice@example.com" }),
    });
    const { devCode } = (await startRes.json()) as { devCode: string };
    assert.equal(
      (await api("/api/auth/verify", { method: "POST", body: JSON.stringify({ code: devCode }) }))
        .status,
      200,
    );

    // Good legacy note loads seamlessly with exact text & emoji!
    const goodRes = await api("/api/notes/nlegacy1");
    assert.equal(goodRes.status, 200);
    const goodData = (await goodRes.json()) as { text: string };
    assert.equal(goodData.text, "Legacy 🚀 note!");

    // Edit migrated note over WS using SyncClient
    const wsRes = await mf.dispatchFetch("http://127.0.0.1:8787/api/notes/nlegacy1/ws", {
      headers: { Upgrade: "websocket", Cookie: jar.header() },
    });
    assert.equal(wsRes.status, 101);
    const ws = new WsInbox<ServerRoomMessage>(wsRes.webSocket!);
    const client = new SyncClient({ roomId: "nlegacy1" });
    ws.send(client.createHelloMessage());
    const welcome = (await ws.nextWhere((m) => m.type === "welcome")) as Extract<
      ServerRoomMessage,
      { type: "welcome" }
    >;
    assert.equal(client.onWelcome(welcome).mismatch, null);
    assert.equal(client.getText(), "Legacy 🚀 note!");
    const { opsToSend } = client.insert(client.getDoc().length, " + v0.2");
    ws.send({ type: "ops", ops: opsToSend });
    await ws.nextWhere((m) => m.type === "ack");
    ws.close();

    // Corrupt note MUST return 500 (never silently replaced with an empty doc!)
    const corruptRes1 = await api("/api/notes/ncorrupt1");
    assert.equal(corruptRes1.status, 500);
    const corruptWs = await mf.dispatchFetch("http://127.0.0.1:8787/api/notes/ncorrupt1/ws", {
      headers: { Upgrade: "websocket", Cookie: jar.header() },
    });
    assert.equal(corruptWs.status, 500);

    // Wave 2: Legacy note with unresolved pending op MUST report 500 and NEVER delete KV "doc"!
    const orphanRes1 = await api("/api/notes/norphan1");
    assert.equal(orphanRes1.status, 500);
    const orphanWs = await mf.dispatchFetch("http://127.0.0.1:8787/api/notes/norphan1/ws", {
      headers: { Upgrade: "websocket", Cookie: jar.header() },
    });
    assert.equal(orphanWs.status, 500);
    const conflictStatus = (await api("/api/notes/nconflict1")).status;

    // Restart prod worker again -> migrated note persists in SQLite fugue_batches & corrupt/orphan stay 500!
    await mf.dispose();
    mf = makeProd();

    const goodAfterRestart = await api("/api/notes/nlegacy1");
    assert.equal(goodAfterRestart.status, 200);
    assert.equal(((await goodAfterRestart.json()) as { text: string }).text, "Legacy 🚀 note! + v0.2");

    const corruptAfterRestart = await api("/api/notes/ncorrupt1");
    assert.equal(corruptAfterRestart.status, 500);

    const orphanAfterRestart = await api("/api/notes/norphan1");
    assert.equal(orphanAfterRestart.status, 500);
    const conflictAfterRestart = (await api("/api/notes/nconflict1")).status;

    await mf.dispose();

    // Inspect raw durable storage directly to verify "doc" was retained intact for norphan1
    // (and deleted after successful migration for nlegacy1)!
    const inspectorMf = new Miniflare({
      ...convertV4MiniflareOptions({
        name: "chorus-legacy-test",
        modules: true,
        script: seederScript,
        compatibilityDate: "2026-11-30",
        durableObjects: {
          NOTE_ROOMS: { className: "NoteRoom", useSQLite: true },
          USER_INDEX: { className: "UserIndex", useSQLite: true },
        },
        durableObjectsPersist: dir,
      }),
      resourcePersistencePath: dir,
    });
    const inspOrphan = (await (
      await inspectorMf.dispatchFetch("http://127.0.0.1:8787/inspect?id=norphan1")
    ).json()) as { hasDoc: boolean; doc: string | null; batchCount: number };
    assert.equal(inspOrphan.hasDoc, true, "KV 'doc' MUST be retained when replay leaves pending ops!");
    assert.equal(inspOrphan.doc, orphanDocJson);
    assert.equal(inspOrphan.batchCount, 0, "Zero SQLite batches may be written on failed migration!");

    const inspLegacy = (await (
      await inspectorMf.dispatchFetch("http://127.0.0.1:8787/inspect?id=nlegacy1")
    ).json()) as { hasDoc: boolean; doc: string | null; batchCount: number };
    assert.equal(inspLegacy.hasDoc, false, "KV 'doc' should be deleted after clean migration");
    assert.ok(inspLegacy.batchCount >= 1);

    const conflict = (await (
      await inspectorMf.dispatchFetch("http://127.0.0.1:8787/inspect?id=nconflict1")
    ).json()) as { doc: string | null; batches: string[] };
    await inspectorMf.dispose();
    assert.equal(conflictStatus, 500, "A conflicting insert must block migration");
    assert.equal(conflictAfterRestart, 500);
    assert.equal(conflict.doc, legacySavedDoc);
    assert.deepEqual(conflict.batches, [conflictingBatch]);

    // Batch B: malformed JSON and malformed URL encoding return 400 (never 500!)
    const mfBad = makeProd();
    try {
      const badJsonRes = await mfBad.dispatchFetch("http://127.0.0.1:8787/api/notes/nlegacy1", {
        method: "PATCH",
        headers: { "Content-Type": "application/json", Cookie: jar.header() },
        body: "{bad json",
      });
      assert.equal(badJsonRes.status, 400, "Malformed JSON body must return 400");

      const badUriRes = await mfBad.dispatchFetch("http://127.0.0.1:8787/api/notes/%", {
        headers: { Cookie: jar.header() },
      });
      assert.equal(badUriRes.status, 400, "Malformed URI encoding must return 400");
    } finally {
      await mfBad.dispose();
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
