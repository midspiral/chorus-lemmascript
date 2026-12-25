/**
 * Real Headless Chromium (Playwright) E2E Regression Suite for `chorus-lemmascript`.
 *
 * Boots the REAL bundled Cloudflare Worker (`dist/worker/index.js`) + SPA (`dist/client`)
 * + SQLite `NoteRoom` & `UserIndex` Durable Objects in Miniflare over local HTTP/WebSocket,
 * and verifies all Wave 1 P1 fixes end-to-end in real Chromium:
 *   1. Selection-aware editing preserves Fugue non-interleaving ("cat " + "dog " before "apple")
 *   2. Selection-aware opposite deletions in "aa" merge to "" (never "a")
 *   3. Replacing 1,000 selected chars with "B" at the 12,000-node cap preserves all 11,999 chars & recovery "B"
 *      (and preflight recovery persists across note switches/reload until dismissed)
 *   4. Revoking an editor with unacknowledged text preserves author recovery across sidebar note switch & reload
 *      (without retaining the revoked note body)
 *   5. Stale initial HTTP GET /api/notes arriving after live WS updates never wipes an owner's offline deletion
 *   6. Access revoked while awaitingResync === true preserves BOTH previously rejected and in-resync text
 *   7. Access revoked after switching to another note rescues the removed note's draft and deletes its stored body
 *   8. Native browser Undo after select-all preserves a concurrent remote deletion ("abc" -> "ac", never "abc")
 *   9. Inverse sidebar race: delayed initial WS W1=[] followed by W2=[Note] after HTTP [Note] never wipes an offline deletion
 *  10. Newly created note deleted by another client disappears cleanly from the creator's sidebar
 *  11. Full sessionStorage + 4,906-char offline draft + revocation preserves ALL 4,906 characters across sidebar switch
 *  12. Revoke -> delay 403 -> restore -> append 5 chars -> switch -> revoke again recovers ALL 11 chars once
 *  13. Pre-v5 `chorus_room_v2_*` sessionStorage reload offers one-time author-only recovery without replaying provisional IDs
 */

import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { extname, join, resolve } from "node:path";
import { chromium } from "playwright-core";
import { convertV4MiniflareOptions, Miniflare, Response as MfResponse } from "miniflare";

const MIME = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".svg": "image/svg+xml",
  ".json": "application/json",
};

const WORKER_SCRIPT = resolve("dist/worker/index.js");
const CLIENT_DIR = resolve("dist/client");
if (!existsSync(WORKER_SCRIPT) || !existsSync(join(CLIENT_DIR, "index.html"))) {
  throw new Error("Run `npm run build` before `npm run test:browser`");
}

function findChromeExecutable() {
  const candidates = [
    process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH,
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
    "/usr/bin/google-chrome",
  ].filter(Boolean);
  for (const p of candidates) {
    if (existsSync(p)) return p;
  }
  return undefined;
}

const dir = mkdtempSync(join(tmpdir(), "chorus-browser-"));
const mf = new Miniflare({
  ...convertV4MiniflareOptions({
    name: "chorus-browser-test",
    modules: true,
    scriptPath: WORKER_SCRIPT,
    compatibilityDate: "2026-11-30",
    bindings: {
      DEV_AUTH: "local",
      AUTH_SECRET: "chorus-browser-test-secret-at-least-16-chars",
    },
    serviceBindings: {
      ASSETS(request) {
        const url = new URL(request.url);
        let target = join(CLIENT_DIR, url.pathname === "/" ? "index.html" : url.pathname);
        if (!existsSync(target) || statSync(target).isDirectory()) {
          target = join(CLIENT_DIR, "index.html");
        }
        return new MfResponse(readFileSync(target), {
          status: 200,
          headers: { "Content-Type": MIME[extname(target)] ?? "application/octet-stream" },
        });
      },
    },
    durableObjects: {
      NOTE_ROOMS: { className: "NoteRoom", useSQLite: true },
      USER_INDEX: { className: "UserIndex", useSQLite: true },
    },
    durableObjectsPersist: dir,
  }),
  host: "127.0.0.1",
  port: 0,
  resourcePersistencePath: dir,
});

const baseUrl = (await mf.ready).toString().replace(/\/$/, "");
const executablePath = findChromeExecutable();
const browser = await chromium.launch({
  headless: true,
  ...(executablePath ? { executablePath } : {}),
});

async function signInPage(page, email) {
  await page.goto(baseUrl);
  await page.locator('input[type="email"]').fill(email);
  await page.locator('button[type="submit"]').click();
  await page.getByRole("button", { name: "Fill" }).click();
  await page.getByRole("button", { name: "Sign in" }).click();
  await page.locator(".rail").waitFor({ state: "visible", timeout: 10_000 });
}

async function createAndShareNote(alicePage, title, bobEmail) {
  const created = await alicePage.evaluate(
    async ({ title, bobEmail }) => {
      const res = await fetch("/api/notes", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ title }),
      });
      const note = await res.json();
      if (bobEmail) {
        await fetch(`/api/notes/${encodeURIComponent(note.id)}/members`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ email: bobEmail, role: "editor" }),
        });
      }
      return note;
    },
    { title, bobEmail },
  );
  // Select the note in Alice's sidebar once UserIndex pushes it
  const row = alicePage.locator(".doc-row", { hasText: title }).first();
  await row.waitFor({ state: "visible", timeout: 10_000 });
  await row.click();
  try {
    await alicePage.waitForFunction(
      (expected) =>
        document.querySelectorAll("input.paper-title").length === 1 &&
        document.querySelector("input.paper-title")?.value === expected,
      title,
      { timeout: 10_000 },
    );
  } catch (err) {
    const diag = await alicePage.evaluate(() => ({
      titleInputs: Array.from(document.querySelectorAll("input.paper-title")).map((el) => el.value),
      rows: Array.from(document.querySelectorAll(".doc-row")).map((r) => ({
        text: r.textContent,
        active: r.classList.contains("active"),
      })),
    }));
    throw new Error(`createAndShareNote(${title}) failed: ${JSON.stringify(diag)}`, { cause: err });
  }
  await alicePage.locator('button[title*="Live sync connected"]').waitFor({ timeout: 10_000 });
  return created;
}

async function openNoteInSidebar(page, title) {
  const row = page.locator(".doc-row", { hasText: title }).first();
  await row.waitFor({ state: "visible", timeout: 10_000 });
  await row.click();
  await page.waitForFunction(
    (expected) => document.querySelector("input.paper-title")?.value === expected,
    title,
    { timeout: 10_000 },
  );
  await page.locator('button[title*="Live sync connected"]').waitFor({ timeout: 10_000 });
}

try {
  const ctxA = await browser.newContext();
  const ctxB = await browser.newContext();
  const pageA = await ctxA.newPage();
  const pageB = await ctxB.newPage();

  await signInPage(pageA, "alice@example.com");
  await signInPage(pageB, "bob@example.com");

  // ── Test 1 (P1 #1a): "apple" + concurrent "cat " and "dog " -> "cat dog apple" / "dog cat apple" ──
  {
    await createAndShareNote(pageA, "Non-Interleave Note", "bob@example.com");
    await openNoteInSidebar(pageB, "Non-Interleave Note");

    const taA = pageA.locator("textarea.paper-body");
    const taB = pageB.locator("textarea.paper-body");
    await taA.focus();
    await pageA.keyboard.type("apple");
    await pageB.waitForFunction(
      () => document.querySelector("textarea.paper-body")?.value === "apple",
      undefined,
      { timeout: 10_000 },
    );

    // Go offline on both clients so edits accumulate before merging
    await pageA.locator('button[title*="Live sync connected"]').click();
    await pageB.locator('button[title*="Live sync connected"]').click();

    await taA.focus();
    await pageA.evaluate(() => document.querySelector("textarea.paper-body").setSelectionRange(0, 0));
    for (const ch of "cat ") await pageA.keyboard.type(ch);
    assert.equal(await taA.inputValue(), "cat apple");

    await taB.focus();
    await pageB.evaluate(() => document.querySelector("textarea.paper-body").setSelectionRange(0, 0));
    for (const ch of "dog ") await pageB.keyboard.type(ch);
    assert.equal(await taB.inputValue(), "dog apple");

    // Reconnect both
    await pageA.locator('button[title*="Offline"]').click();
    await pageB.locator('button[title*="Offline"]').click();

    await pageA.waitForFunction(
      () => (document.querySelector("textarea.paper-body")?.value.length ?? 0) === "cat dog apple".length,
      undefined,
      { timeout: 10_000 },
    );
    await pageB.waitForFunction(
      () => (document.querySelector("textarea.paper-body")?.value.length ?? 0) === "cat dog apple".length,
      undefined,
      { timeout: 10_000 },
    );

    const valA = await taA.inputValue();
    const valB = await taB.inputValue();
    assert.equal(valA, valB);
    assert.ok(
      valA === "cat dog apple" || valA === "dog cat apple",
      `Chorus interleaved concurrent typing! Got ${JSON.stringify(valA)}`,
    );
    console.log("ok   chorus browser test 1: 'cat ' + 'dog ' before 'apple' merged without interleaving");
  }

  // ── Test 2 (P1 #1b): "aa" opposite deletions -> "" (never "a") ──
  {
    await createAndShareNote(pageA, "Opposite Delete Note", "bob@example.com");
    await openNoteInSidebar(pageB, "Opposite Delete Note");

    const taA = pageA.locator("textarea.paper-body");
    const taB = pageB.locator("textarea.paper-body");
    await taA.focus();
    await pageA.keyboard.type("aa");
    await pageB.waitForFunction(
      () => document.querySelector("textarea.paper-body")?.value === "aa",
      undefined,
      { timeout: 10_000 },
    );

    await pageA.locator('button[title*="Live sync connected"]').click();
    await pageB.locator('button[title*="Live sync connected"]').click();

    await taA.focus();
    await pageA.evaluate(() => document.querySelector("textarea.paper-body").setSelectionRange(1, 1));
    await pageA.keyboard.press("Backspace"); // deletes first 'a'
    assert.equal(await taA.inputValue(), "a");

    await taB.focus();
    await pageB.evaluate(() => document.querySelector("textarea.paper-body").setSelectionRange(2, 2));
    await pageB.keyboard.press("Backspace"); // deletes second 'a'
    assert.equal(await taB.inputValue(), "a");

    await pageA.locator('button[title*="Offline"]').click();
    await pageB.locator('button[title*="Offline"]').click();

    await pageA.waitForFunction(
      () => document.querySelector("textarea.paper-body")?.value === "",
      undefined,
      { timeout: 10_000 },
    );
    await pageB.waitForFunction(
      () => document.querySelector("textarea.paper-body")?.value === "",
      undefined,
      { timeout: 10_000 },
    );
    console.log("ok   chorus browser test 2: opposite Backspace deletions in 'aa' converged to ''");
  }

  // ── Test 3 (P1 #3): Selecting 1,000 chars and typing "B" at 12,000-node cap preserves all 11,999 chars! ──
  {
    const capNote = await createAndShareNote(pageA, "Cap Replace Note", null);
    const taA = pageA.locator("textarea.paper-body");
    await taA.focus();

    // Fill to 11,999 characters (12,000 CRDT nodes = root + 11,999) in 3 chunks via insertText
    for (const len of [4000, 4000, 3999]) {
      await pageA.keyboard.insertText("a".repeat(len));
      await new Promise((r) => setTimeout(r, 200));
    }
    await pageA.waitForFunction(
      () => document.querySelector("textarea.paper-body")?.value.length === 11999,
      undefined,
      { timeout: 10_000 },
    );
    // Wait until server durably persisted all 11,999 chars
    await pageA.waitForFunction(
      async (noteId) => {
        const res = await fetch(`/api/notes/${encodeURIComponent(noteId)}`);
        const data = await res.json();
        return data.text?.length === 11999;
      },
      capNote.id,
      { timeout: 15_000 },
    );

    // Select first 1,000 chars and type "B"
    await taA.focus();
    await pageA.evaluate(() =>
      document.querySelector("textarea.paper-body").setSelectionRange(0, 1000),
    );
    await pageA.keyboard.type("B");

    // Must preserve all 11,999 original chars, keep Undo available, and show recovery banner!
    assert.equal((await taA.inputValue()).length, 11999);
    await pageA.locator('[data-testid="rejected-draft-banner"]').waitFor({
      state: "visible",
      timeout: 5_000,
    });
    assert.equal(await pageA.getByRole("button", { name: "Undo" }).isVisible(), true);

    // Verify server ALSO still has all 11,999 chars (zero destructive deletes committed!)
    const serverLen = await pageA.evaluate(async (noteId) => {
      const res = await fetch(`/api/notes/${encodeURIComponent(noteId)}`);
      const data = await res.json();
      return data.text.length;
    }, capNote.id);
    assert.equal(serverLen, 11999);

    // Preflight recovery banner persists across note switch + return + reload until dismissed!
    await openNoteInSidebar(pageA, "Opposite Delete Note");
    await openNoteInSidebar(pageA, "Cap Replace Note");
    await pageA.locator('[data-testid="rejected-draft-banner"]').waitFor({
      state: "visible",
      timeout: 5_000,
    });
    await pageA.locator('[data-testid="rejected-draft-banner"]').getByRole("button", { name: "Dismiss" }).click();
    await pageA.locator('[data-testid="rejected-draft-banner"]').waitFor({
      state: "hidden",
      timeout: 5_000,
    });
    console.log("ok   chorus browser test 3: 1,000-char replacement at 12,000-node cap kept all 11,999 chars & persisted recovery 'B'");
  }

  // ── Test 4 (P1 #5): Revoking an editor with unacked text preserves author draft across sidebar switch & reload ──
  {
    // Give Bob a separate personal note so the sidebar automatically switches away upon revocation
    await createAndShareNote(pageB, "Bob Fallback Note", null);
    const sharedNote = await createAndShareNote(pageA, "Revoke Recovery Note", "bob@example.com");

    // Intercept Bob's NoteRoom WebSocket for `sharedNote` so Bob's outgoing `ops` stay unacknowledged
    await pageB.routeWebSocket(
      new RegExp(`/api/notes/${sharedNote.id}/ws`),
      (ws) => {
        const server = ws.connectToServer();
        ws.onMessage((msg) => {
          try {
            const parsed = JSON.parse(String(msg));
            if (parsed.type === "ops") {
              // Delay Bob's outgoing edit so it is still unacknowledged when Alice revokes him!
              return;
            }
          } catch {
            // pass through
          }
          server.send(msg);
        });
        server.onMessage((msg) => {
          ws.send(msg);
        });
      },
    );

    await openNoteInSidebar(pageB, "Revoke Recovery Note");
    const taA = pageA.locator("textarea.paper-body");
    const taB = pageB.locator("textarea.paper-body");
    await taA.focus();
    await pageA.keyboard.type("PRIVATE_BODY");
    await pageB.waitForFunction(
      () => document.querySelector("textarea.paper-body")?.value === "PRIVATE_BODY",
      undefined,
      { timeout: 10_000 },
    );

    // Bob types an unacknowledged draft (held by routeWebSocket above)
    await taB.focus();
    await pageB.evaluate(() => {
      const el = document.querySelector("textarea.paper-body");
      el.setSelectionRange(el.value.length, el.value.length);
    });
    await pageB.keyboard.type(" MY_UNSAVED_DRAFT");
    assert.equal(await taB.inputValue(), "PRIVATE_BODY MY_UNSAVED_DRAFT");

    // Alice revokes Bob's access -> triggers BOTH `{ type: "revoked" }` AND UserIndex sidebar switch!
    const revokeStatus = await pageA.evaluate(async (noteId) => {
      const res = await fetch(
        `/api/notes/${encodeURIComponent(noteId)}/members/${encodeURIComponent("bob@example.com")}`,
        { method: "DELETE" },
      );
      return res.status;
    }, sharedNote.id);
    assert.equal(revokeStatus, 200);

    // Wait for sidebar to remove "Revoke Recovery Note" and close active editor (NEVER auto-switch into another note!)
    await pageB.waitForFunction(
      () => document.querySelector("textarea.paper-body") === null,
      undefined,
      { timeout: 10_000 },
    );

    // Revoked draft recovery banner MUST still be visible in the unselected state!
    const revBanner = pageB.locator('[data-testid="revoked-draft-banner"]');
    await revBanner.waitFor({ state: "visible", timeout: 5_000 });

    // Verify stored recovery payload holds ONLY Bob's unsaved draft and NEVER retains PRIVATE_BODY!
    const storedDrafts = await pageB.evaluate(() => {
      const dump = {};
      for (let i = 0; i < sessionStorage.length; i++) {
        const k = sessionStorage.key(i);
        dump[k] = sessionStorage.getItem(k);
      }
      return dump;
    });
    const allStoredStr = JSON.stringify(storedDrafts);
    assert.equal(
      allStoredStr.includes("MY_UNSAVED_DRAFT"),
      true,
      `Expected MY_UNSAVED_DRAFT in sessionStorage recovery, got ${allStoredStr}`,
    );
    assert.equal(
      allStoredStr.includes("PRIVATE_BODY"),
      false,
      `Revoked note body MUST NOT be retained in sessionStorage! Got ${allStoredStr}`,
    );

    // Survives page reload until Bob explicitly dismisses it!
    await pageB.reload();
    await revBanner.waitFor({ state: "visible", timeout: 10_000 });
    await revBanner.getByRole("button", { name: "Dismiss" }).click();
    await revBanner.waitFor({ state: "hidden", timeout: 5_000 });
    console.log("ok   chorus browser test 4: revocation preserved author draft across sidebar switch & reload without keeping revoked body");
  }

  // ── Test 5 (Wave 1.1 #2a): Stale initial HTTP GET /api/notes must NOT wipe an owner's offline deletion ──
  {
    const ctxC = await browser.newContext();
    const pageC = await ctxC.newPage();

    let releaseStaleNotes;
    const staleNotesGate = new Promise((r) => {
      releaseStaleNotes = r;
    });
    let interceptedInitialList = false;

    await pageC.route("**/api/notes", async (route) => {
      if (route.request().method() === "GET" && !interceptedInitialList) {
        interceptedInitialList = true;
        // Fetch the authentic empty list from the server NOW, then hold it in flight
        const response = await route.fetch();
        await staleNotesGate;
        await route.fulfill({ response });
        return;
      }
      await route.continue();
    });

    await signInPage(pageC, "carol@example.com");

    // Create a note via the real UI button while the stale initial GET /api/notes is still in flight
    await pageC.getByRole("button", { name: "New note" }).first().click();
    await pageC.locator('button[title*="Live sync connected"]').waitFor({ timeout: 10_000 });

    const taC = pageC.locator("textarea.paper-body");
    await taC.focus();
    await pageC.keyboard.type("abc");
    const createdId = await pageC.evaluate(async () => {
      const res = await fetch("/api/notes");
      const data = await res.json();
      return data.notes[0].id;
    });
    await pageC.waitForFunction(
      async (noteId) => {
        const res = await fetch(`/api/notes/${encodeURIComponent(noteId)}`);
        const data = await res.json();
        return data.text === "abc";
      },
      createdId,
      { timeout: 10_000 },
    );

    // Go offline and delete 'b' -> "ac"
    await pageC.locator('button[title*="Live sync connected"]').click();
    await taC.focus();
    await pageC.evaluate(() => document.querySelector("textarea.paper-body").setSelectionRange(1, 2));
    await pageC.keyboard.press("Backspace");
    assert.equal(await taC.inputValue(), "ac");

    // Release the stale initial empty GET /api/notes response!
    releaseStaleNotes();
    await new Promise((r) => setTimeout(r, 250));
    assert.equal(await taC.inputValue(), "ac", "Stale initial HTTP /api/notes wiped local draft!");

    // Reload and reconnect: the offline deletion MUST survive and sync to "ac" (never "abc")!
    await pageC.unroute("**/api/notes");
    await pageC.reload();
    await pageC.locator('button[title*="Live sync connected"]').waitFor({ timeout: 10_000 });
    await pageC.waitForFunction(
      async (noteId) => {
        const res = await fetch(`/api/notes/${encodeURIComponent(noteId)}`);
        const data = await res.json();
        return data.text === "ac";
      },
      createdId,
      { timeout: 10_000 },
    );
    assert.equal(await taC.inputValue(), "ac");
    await ctxC.close();
    console.log("ok   chorus browser test 5: stale initial GET /api/notes preserved authorized owner's offline deletion ('ac')");
  }

  // ── Test 6 (Wave 1.1 #2b): Revocation while awaitingResync === true preserves BOTH FIRST and SECOND ──
  {
    const resyncNote = await createAndShareNote(pageA, "Revoke During Resync Note", "bob@example.com");
    await openNoteInSidebar(pageB, "Revoke During Resync Note");

    // Bob goes offline and types FIRST
    await pageB.locator('button[title*="Live sync connected"]').click();
    const taB = pageB.locator("textarea.paper-body");
    await taB.focus();
    await pageB.keyboard.type("FIRST");
    assert.equal(await taB.inputValue(), "FIRST");

    // Meanwhile Alice fills the note to 11,999 chars (12,000-node cap) so Bob's FIRST will be rejected
    const taA = pageA.locator("textarea.paper-body");
    await taA.focus();
    for (const len of [4000, 4000, 3999]) {
      await pageA.keyboard.insertText("z".repeat(len));
      await new Promise((r) => setTimeout(r, 200));
    }
    await pageA.waitForFunction(
      async (noteId) => {
        const res = await fetch(`/api/notes/${encodeURIComponent(noteId)}`);
        const data = await res.json();
        return data.text?.length === 11999;
      },
      resyncNote.id,
      { timeout: 15_000 },
    );

    // Intercept Bob's NoteRoom WS right before reconnecting: let the reconnect hello pass so
    // server rejects FIRST, then hold the subsequent resync hello so rc.awaitingResync stays true!
    let hellosSeen = 0;
    const wsTrace = [];
    await pageB.routeWebSocket(new RegExp(`/api/notes/${resyncNote.id}/ws`), (ws) => {
      wsTrace.push(`open@${Date.now()}`);
      const server = ws.connectToServer();
      ws.onMessage((msg) => {
        try {
          const parsed = JSON.parse(String(msg));
          wsTrace.push(`c->s:${parsed.type}`);
          if (parsed.type === "hello") {
            hellosSeen += 1;
            if (hellosSeen >= 2) {
              wsTrace.push("hold-hello");
              // Hold the resync hello so Bob remains in awaitingResync === true
              return;
            }
          }
        } catch {
          // pass through
        }
        server.send(msg);
      });
      server.onMessage((msg) => {
        try {
          const parsed = JSON.parse(String(msg));
          wsTrace.push(`s->c:${parsed.type}(len=${String(msg).length})`);
        } catch {
          // pass through
        }
        ws.send(msg);
      });
      ws.onClose((code) => wsTrace.push(`c-close:${code}`));
      server.onClose((code) => wsTrace.push(`s-close:${code}`));
    });

    // Bob reconnects -> FIRST is sent and rejected -> resync hello is held -> awaitingResync === true!
    await pageB.locator('button[title*="Offline"]').click();
    try {
      await pageB.locator('[data-testid="rejected-draft-banner"]').waitFor({
        state: "visible",
        timeout: 15_000,
      });
    } catch (err) {
      const uiDiag = await pageB.evaluate(() => ({
        title: document.querySelector("input.paper-title")?.value ?? null,
        taLen: document.querySelector("textarea.paper-body")?.value?.length ?? null,
        banners: Array.from(document.querySelectorAll(".inline-banner")).map((b) => b.textContent),
        syncBtn:
          document
            .querySelector('button[title*="sync"], button[title*="Offline"], button[title*="Connecting"]')
            ?.getAttribute("title") ?? null,
      }));
      throw new Error(
        `Test 6 rejected-draft-banner timeout: hellosSeen=${hellosSeen} wsTrace=${JSON.stringify(wsTrace)} ui=${JSON.stringify(uiDiag)}`,
        { cause: err },
      );
    }

    // Bob types SECOND while awaitingResync === true
    await taB.focus();
    await pageB.evaluate(() => {
      const el = document.querySelector("textarea.paper-body");
      el.setSelectionRange(el.value.length, el.value.length);
    });
    await pageB.keyboard.type("SECOND");

    // Alice revokes Bob while resync is still pending!
    const revokeStatus = await pageA.evaluate(async (noteId) => {
      const res = await fetch(
        `/api/notes/${encodeURIComponent(noteId)}/members/${encodeURIComponent("bob@example.com")}`,
        { method: "DELETE" },
      );
      return res.status;
    }, resyncNote.id);
    assert.equal(revokeStatus, 200);

    // Wait for sidebar switch and revoked-draft banner
    await pageB.waitForFunction(
      () => document.querySelector("input.paper-title")?.value !== "Revoke During Resync Note",
      undefined,
      { timeout: 10_000 },
    );
    const revBanner = pageB.locator('[data-testid="revoked-draft-banner"]').first();
    await revBanner.waitFor({ state: "visible", timeout: 5_000 });

    const storedAfterRevoke = await pageB.evaluate((noteId) => {
      const raw = sessionStorage.getItem("chorus_revoked_drafts_v1_bob@example.com") ?? "";
      const snap = sessionStorage.getItem(`chorus_sync_v5_${noteId}_bob@example.com`);
      return { raw, snap };
    }, resyncNote.id);
    assert.equal(storedAfterRevoke.snap, null, "Revoked note snapshot must be deleted from storage");
    assert.ok(
      storedAfterRevoke.raw.includes("FIRST") && storedAfterRevoke.raw.includes("SECOND"),
      `Expected BOTH FIRST and SECOND in revoked recovery, got ${storedAfterRevoke.raw}`,
    );
    assert.equal(
      storedAfterRevoke.raw.includes("zzzz"),
      false,
      "Revoked note published body must not appear in recovery storage",
    );

    await revBanner.getByRole("button", { name: "Dismiss" }).click();
    await pageB.locator('[data-testid="revoked-draft-banner"]').waitFor({
      state: "hidden",
      timeout: 5_000,
    });
    console.log("ok   chorus browser test 6: revocation during awaitingResync preserved BOTH 'FIRST' and 'SECOND'");
  }

  // ── Test 7 (Wave 1.1 #2c): Access revoked AFTER switching to another note rescues draft & clears snapshot ──
  {
    const switchedNote = await createAndShareNote(pageA, "Revoke After Switch Note", "bob@example.com");
    await openNoteInSidebar(pageB, "Revoke After Switch Note");

    const taA = pageA.locator("textarea.paper-body");
    const taB = pageB.locator("textarea.paper-body");
    await taA.focus();
    await pageA.keyboard.type("SECRET_SWITCH_BODY");
    await pageB.waitForFunction(
      () => document.querySelector("textarea.paper-body")?.value === "SECRET_SWITCH_BODY",
      undefined,
      { timeout: 10_000 },
    );

    // Bob goes offline, writes an offline draft on the shared note, then switches to his personal note!
    await pageB.locator('button[title*="Live sync connected"]').click();
    await taB.focus();
    await pageB.evaluate(() => {
      const el = document.querySelector("textarea.paper-body");
      el.setSelectionRange(el.value.length, el.value.length);
    });
    await pageB.keyboard.type(" SWITCH_OFFLINE_DRAFT");
    assert.equal(await taB.inputValue(), "SECRET_SWITCH_BODY SWITCH_OFFLINE_DRAFT");

    // Switch to Bob's fallback note and reconnect there (so selectedId !== switchedNote.id!)
    const fallbackRow = pageB.locator(".doc-row", { hasText: "Bob Fallback Note" }).first();
    await fallbackRow.click();
    await pageB.locator('button[title*="Offline"]').click();
    await pageB.locator('button[title*="Live sync connected"]').waitFor({ timeout: 10_000 });

    // Alice revokes Bob from the non-selected shared note!
    const revokeStatus = await pageA.evaluate(async (noteId) => {
      const res = await fetch(
        `/api/notes/${encodeURIComponent(noteId)}/members/${encodeURIComponent("bob@example.com")}`,
        { method: "DELETE" },
      );
      return res.status;
    }, switchedNote.id);
    assert.equal(revokeStatus, 200);

    // Bob MUST immediately see the revoked draft banner while still on Bob Fallback Note!
    const revBanner = pageB.locator('[data-testid="revoked-draft-banner"]').first();
    await revBanner.waitFor({ state: "visible", timeout: 10_000 });

    const storedAfterSwitchRevoke = await pageB.evaluate((noteId) => {
      const dump = {};
      for (let i = 0; i < sessionStorage.length; i++) {
        const k = sessionStorage.key(i);
        dump[k] = sessionStorage.getItem(k);
      }
      return {
        dumpStr: JSON.stringify(dump),
        snap: sessionStorage.getItem(`chorus_sync_v5_${noteId}_bob@example.com`),
      };
    }, switchedNote.id);
    assert.equal(storedAfterSwitchRevoke.snap, null, "Revoked note snapshot must be deleted after switch");
    assert.ok(
      storedAfterSwitchRevoke.dumpStr.includes("SWITCH_OFFLINE_DRAFT"),
      `Expected SWITCH_OFFLINE_DRAFT in recovery, got ${storedAfterSwitchRevoke.dumpStr}`,
    );
    assert.equal(
      storedAfterSwitchRevoke.dumpStr.includes("SECRET_SWITCH_BODY"),
      false,
      `Revoked note published body must not remain in sessionStorage! Got ${storedAfterSwitchRevoke.dumpStr}`,
    );

    await revBanner.getByRole("button", { name: "Dismiss" }).click();
    await pageB.locator('[data-testid="revoked-draft-banner"]').waitFor({
      state: "hidden",
      timeout: 5_000,
    });
    console.log("ok   chorus browser test 7: revocation after switching notes rescued draft and purged revoked body");
  }

  // ── Test 8 (Wave 1.1 #3): Native browser Undo after select-all preserves Bob's deletion -> "ac" ──
  {
    await createAndShareNote(pageA, "Native Undo Note", "bob@example.com");
    await openNoteInSidebar(pageB, "Native Undo Note");

    const taA = pageA.locator("textarea.paper-body");
    const taB = pageB.locator("textarea.paper-body");
    await taA.focus();
    await pageA.keyboard.type("abc");
    await pageB.waitForFunction(
      () => document.querySelector("textarea.paper-body")?.value === "abc",
      undefined,
      { timeout: 10_000 },
    );

    // Go offline on both clients
    await pageA.locator('button[title*="Live sync connected"]').click();
    await pageB.locator('button[title*="Live sync connected"]').click();

    // Alice types 'x' ("abcx"), selects all, and triggers browser-native Undo ("abc")
    await taA.focus();
    await pageA.evaluate(() => document.querySelector("textarea.paper-body").setSelectionRange(3, 3));
    await pageA.keyboard.type("x");
    assert.equal(await taA.inputValue(), "abcx");
    await pageA.evaluate(() => {
      const el = document.querySelector("textarea.paper-body");
      el.focus();
      el.setSelectionRange(0, el.value.length);
      document.execCommand("undo");
    });
    assert.equal(await taA.inputValue(), "abc");

    // Bob concurrently deletes 'b' ("ac")
    await taB.focus();
    await pageB.evaluate(() => document.querySelector("textarea.paper-body").setSelectionRange(2, 2));
    await pageB.keyboard.press("Backspace");
    assert.equal(await taB.inputValue(), "ac");

    // Reconnect both and verify convergence to "ac" (NEVER "abc"!)
    await pageA.locator('button[title*="Offline"]').click();
    await pageB.locator('button[title*="Offline"]').click();
    await pageA.waitForFunction(
      () => document.querySelector("textarea.paper-body")?.value === "ac",
      undefined,
      { timeout: 10_000 },
    );
    await pageB.waitForFunction(
      () => document.querySelector("textarea.paper-body")?.value === "ac",
      undefined,
      { timeout: 10_000 },
    );
    assert.equal(await taA.inputValue(), "ac");
    assert.equal(await taB.inputValue(), "ac");
    console.log("ok   chorus browser test 8: native browser Undo after select-all preserved Bob's deletion -> 'ac'");
  }

  // ── Test 9 (Wave 1.2 #2a): Inverse sidebar race — initial WS W1=[] + W2=[Note] after HTTP [Note] preserves offline deletion ──
  {
    const ctxD = await browser.newContext();
    const pageD = await ctxD.newPage();

    let holdIndexWs = true;
    const heldIndexFrames = [];
    let wsConnectedResolve;
    const wsConnected = new Promise((r) => {
      wsConnectedResolve = r;
    });
    let releaseHttpNotes;
    const httpNotesGate = new Promise((r) => {
      releaseHttpNotes = r;
    });
    let interceptedHttpNotes = false;
    let indexClientWs = null;

    await pageD.routeWebSocket(/\/api\/index\/ws/, (ws) => {
      indexClientWs = ws;
      const server = ws.connectToServer();
      server.onMessage((msg) => {
        wsConnectedResolve();
        if (holdIndexWs) {
          heldIndexFrames.push(() => ws.send(msg));
          return;
        }
        ws.send(msg);
      });
    });

    await pageD.route("**/api/notes", async (route) => {
      if (route.request().method() === "GET" && !interceptedHttpNotes) {
        interceptedHttpNotes = true;
        // Wait until WS has captured W1=[] AND Alice has shared the note so HTTP returns [Note]
        await httpNotesGate;
        await route.continue();
        return;
      }
      await route.continue();
    });

    await signInPage(pageD, "dave@example.com");
    await wsConnected; // W1 = { notes: [], rev: 0 } is now buffered in heldIndexFrames!

    // Alice creates & shares a note with Dave -> queues genuine W2 = { notes: [Note], rev: 1 } behind W1!
    const sharedNote = await createAndShareNote(pageA, "Inverse Race Note", "dave@example.com");
    const taA = pageA.locator("textarea.paper-body");
    await taA.focus();
    await pageA.keyboard.type("abc");
    await pageA.waitForFunction(
      async (noteId) => {
        const res = await fetch(`/api/notes/${encodeURIComponent(noteId)}`);
        const data = await res.json();
        return data.text === "abc";
      },
      sharedNote.id,
      { timeout: 10_000 },
    );

    // Wait briefly so W2 is definitely buffered right behind W1 on Dave's WS
    const startWait = Date.now();
    while (heldIndexFrames.length < 2 && Date.now() - startWait < 5_000) {
      await new Promise((r) => setTimeout(r, 25));
    }
    assert.ok(heldIndexFrames.length >= 2, `Expected W1 & W2 buffered, got ${heldIndexFrames.length}`);

    // Now release Dave's initial HTTP GET /api/notes -> returns [Inverse Race Note] ahead of W1 & W2!
    releaseHttpNotes();
    await openNoteInSidebar(pageD, "Inverse Race Note");
    await pageD.waitForFunction(
      () => document.querySelector("textarea.paper-body")?.value === "abc",
      undefined,
      { timeout: 10_000 },
    );

    // Dave goes offline and deletes 'b' -> "ac"
    await pageD.locator('button[title*="Live sync connected"]').click();
    const taD = pageD.locator("textarea.paper-body");
    await taD.focus();
    await pageD.evaluate(() => document.querySelector("textarea.paper-body").setSelectionRange(1, 2));
    await pageD.keyboard.press("Backspace");
    assert.equal(await taD.inputValue(), "ac");

    // Deliver BOTH genuine WebSocket frames W1=[] then W2=[Note] in their exact original order!
    holdIndexWs = false;
    for (const deliver of heldIndexFrames.splice(0)) deliver();
    await new Promise((r) => setTimeout(r, 300));
    assert.equal(
      await taD.inputValue(),
      "ac",
      "Delayed initial WS frame W1=[] wiped authorized editor's offline deletion!",
    );

    // Also test belt-and-suspenders: even an unversioned `{ type: "notes", notes: [] }` frame
    // MUST confirm 403/404 with NoteRoom before destroying the stored snapshot!
    indexClientWs.send(JSON.stringify({ type: "notes", notes: [] }));
    await new Promise((r) => setTimeout(r, 250));
    const snapStillIntact = await pageD.evaluate(
      (noteId) => sessionStorage.getItem(`chorus_sync_v5_${noteId}_dave@example.com`),
      sharedNote.id,
    );
    assert.ok(snapStillIntact, "Authorized note snapshot MUST NOT be destroyed without 403/404 confirmation!");
    indexClientWs.send(JSON.stringify({ type: "notes", notes: [sharedNote] }));
    await openNoteInSidebar(pageD, "Inverse Race Note").catch(() => {});
    await pageD.locator(".doc-row", { hasText: "Inverse Race Note" }).first().click();

    // Reconnect and verify Dave's deletion syncs cleanly to "ac" (NEVER "abc"!)
    await pageD.locator('button[title*="Offline"]').click();
    await pageD.locator('button[title*="Live sync connected"]').waitFor({ timeout: 10_000 });
    await pageA.waitForFunction(
      () => document.querySelector("textarea.paper-body")?.value === "ac",
      undefined,
      { timeout: 10_000 },
    );
    assert.equal(await taD.inputValue(), "ac");
    await ctxD.close();
    console.log("ok   chorus browser test 9: inverse sidebar race (W1=[] + W2=[Note] after HTTP) preserved offline deletion ('ac')");
  }

  // ── Test 10 (Wave 1.2 #2b): Newly created note deleted by another client disappears cleanly ──
  {
    const ctxE = await browser.newContext();
    const pageE1 = await ctxE.newPage();
    const pageE2 = await ctxE.newPage();

    // Drop the creation frame (list.length === 1) on pageE1's UserIndex WS to simulate a
    // reconnect/missed frame before pageE2 deletes the brand-new note!
    await pageE1.routeWebSocket(/\/api\/index\/ws/, (ws) => {
      const server = ws.connectToServer();
      server.onMessage((msg) => {
        try {
          const parsed = JSON.parse(String(msg));
          if (parsed.type === "notes" && Array.isArray(parsed.notes) && parsed.notes.length === 1) {
            return; // skip the creation WS frame on pageE1
          }
        } catch {
          // pass through
        }
        ws.send(msg);
      });
    });

    await signInPage(pageE1, "eve@example.com");
    await pageE2.goto(baseUrl);
    await pageE2.locator(".rail").waitFor({ state: "visible", timeout: 10_000 });

    // pageE1 creates a new note via the real UI button
    await pageE1.getByRole("button", { name: "New note" }).first().click();
    await pageE1.locator(".doc-row").first().waitFor({ state: "visible", timeout: 10_000 });

    // pageE2 deletes that note on the server
    const deletedStatus = await pageE2.evaluate(async () => {
      const listRes = await fetch("/api/notes");
      const { notes } = await listRes.json();
      const delRes = await fetch(`/api/notes/${encodeURIComponent(notes[0].id)}`, {
        method: "DELETE",
      });
      return delRes.status;
    });
    assert.equal(deletedStatus, 200);

    // pageE1 receives the empty list (rev 2) -> newly created note MUST vanish cleanly!
    await pageE1.waitForFunction(
      () => document.querySelectorAll(".doc-row").length === 0,
      undefined,
      { timeout: 10_000 },
    );
    await ctxE.close();
    console.log("ok   chorus browser test 10: newly created note deleted by another client disappeared cleanly");
  }

  // ── Test 11 (Wave 1.3 P1): Full sessionStorage + 4,906-char draft + revocation recovers ALL 4,906 chars! ──
  {
    await ctxB.grantPermissions(["clipboard-read", "clipboard-write"], { origin: baseUrl });
    const fullNote = await createAndShareNote(pageA, "Full Storage Revoke Note", "bob@example.com");
    await openNoteInSidebar(pageB, "Full Storage Revoke Note");

    // Bob goes offline so edits stay local and NoteRoom WS cannot send `{ type: "revoked" }`
    // (forcing removal to flow exclusively through UserIndex sidebar switch + async confirmation!)
    await pageB.locator('button[title*="Live sync connected"]').click();
    const taB = pageB.locator("textarea.paper-body");
    await taB.focus();

    // Type initial 6 chars (persisted to sessionStorage)
    await pageB.keyboard.type("SAVED6");
    assert.equal(await taB.inputValue(), "SAVED6");

    // Fill browser sessionStorage until QuotaExceededError so further saves fail!
    await pageB.evaluate(() => {
      let i = 0;
      const chunk = "Q".repeat(64 * 1024);
      while (true) {
        try {
          sessionStorage.setItem(`__quota_fill_${i++}`, chunk);
        } catch {
          break;
        }
      }
    });

    // Paste 4,900 more chars (cannot fit in full sessionStorage -> held in memory only!)
    const extra = "X".repeat(4_900);
    await pageB.keyboard.insertText(extra);
    assert.equal((await taB.inputValue()).length, 4_906);
    await pageB
      .getByText("Browser storage is full")
      .waitFor({ state: "visible", timeout: 5_000 });

    // Alice revokes Bob -> UserIndex pushes sidebar update WITHOUT Full Storage Revoke Note,
    // immediately switching Bob back to Bob Fallback Note while 403 confirmation is in flight!
    const revokeStatus = await pageA.evaluate(async (noteId) => {
      const res = await fetch(
        `/api/notes/${encodeURIComponent(noteId)}/members/${encodeURIComponent("bob@example.com")}`,
        { method: "DELETE" },
      );
      return res.status;
    }, fullNote.id);
    assert.equal(revokeStatus, 200);

    await pageB.waitForFunction(
      () => document.querySelector("input.paper-title")?.value !== "Full Storage Revoke Note",
      undefined,
      { timeout: 10_000 },
    );

    const revBanner = pageB.locator('[data-testid="revoked-draft-banner"]').first();
    await revBanner.waitFor({ state: "visible", timeout: 10_000 });
    await revBanner.getByRole("button", { name: "Copy unsaved text" }).click();
    await revBanner.getByRole("button", { name: "Copied!" }).waitFor({
      state: "visible",
      timeout: 5_000,
    });

    const copied = await pageB.evaluate(() => navigator.clipboard.readText());
    assert.equal(
      copied.length,
      4_906,
      `Expected ALL 4,906 draft characters recovered after storage filled, got ${copied.length}`,
    );
    assert.equal(copied, "SAVED6" + extra);

    // Clean up quota filler keys and dismiss banner
    await pageB.evaluate(() => {
      for (let i = sessionStorage.length - 1; i >= 0; i--) {
        const k = sessionStorage.key(i);
        if (k && k.startsWith("__quota_fill_")) sessionStorage.removeItem(k);
      }
    });
    await revBanner.getByRole("button", { name: "Dismiss" }).click();
    await pageB.locator('[data-testid="revoked-draft-banner"]').waitFor({
      state: "hidden",
      timeout: 5_000,
    });
    // Restore Bob back to Online for subsequent tests (re-select a note first since forced removal selects nothing)
    await pageB.locator(".doc-row", { hasText: "Bob Fallback Note" }).first().click();
    await pageB.locator('button[title*="Offline"]').click();
    await pageB.locator('button[title*="Live sync connected"]').waitFor({ timeout: 10_000 });
    console.log("ok   chorus browser test 11: full sessionStorage + revocation preserved ALL 4,906 draft characters");
  }

  // ── Test 12 (Wave 1.3 follow-up P2): Delayed 403 from first revocation cannot discard newer draft after restore ──
  {
    const repeatedNote = await createAndShareNote(pageA, "Repeated Removal Note", "bob@example.com");
    const taA = pageA.locator("textarea.paper-body");
    await taA.focus();
    await pageA.keyboard.type("PUBLISHED");

    await openNoteInSidebar(pageB, "Repeated Removal Note");
    await pageB.waitForFunction(
      () => document.querySelector("textarea.paper-body")?.value === "PUBLISHED",
      undefined,
      { timeout: 10_000 },
    );

    // Bob goes offline and writes a 6-char draft (" DRAFT")
    await pageB.locator('button[title*="Live sync connected"]').click();
    const taB = pageB.locator("textarea.paper-body");
    await taB.focus();
    await pageB.evaluate(() => {
      const el = document.querySelector("textarea.paper-body");
      el.setSelectionRange(el.value.length, el.value.length);
    });
    await pageB.keyboard.insertText(" DRAFT");
    assert.equal(await taB.inputValue(), "PUBLISHED DRAFT");

    // Hold the first authentic HTTP 403 confirmation response
    let releaseFirst403;
    const first403Gate = new Promise((r) => {
      releaseFirst403 = r;
    });
    let first403SeenResolve;
    const first403Seen = new Promise((r) => {
      first403SeenResolve = r;
    });
    await pageB.route(
      `**\/api/notes/${repeatedNote.id}`,
      async (route) => {
        if (route.request().method() === "GET") {
          const response = await route.fetch();
          first403SeenResolve(response.status());
          await first403Gate;
          await route.fulfill({ response });
          return;
        }
        await route.continue();
      },
      { times: 1 },
    );

    const revokeBob = async () => {
      const status = await pageA.evaluate(async (noteId) => {
        const res = await fetch(
          `/api/notes/${encodeURIComponent(noteId)}/members/${encodeURIComponent("bob@example.com")}`,
          { method: "DELETE" },
        );
        return res.status;
      }, repeatedNote.id);
      assert.equal(status, 200);
      await pageB
        .locator(".doc-row", { hasText: "Repeated Removal Note" })
        .waitFor({ state: "hidden", timeout: 10_000 });
    };

    try {
      // First revocation -> 403 confirmation is held in flight
      await revokeBob();
      assert.equal(await first403Seen, 403);

      // Restore Bob's access, append 5 more chars ("!NEW!"), switch away, then revoke again!
      const restoreStatus = await pageA.evaluate(async (noteId) => {
        const res = await fetch(`/api/notes/${encodeURIComponent(noteId)}/members`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ email: "bob@example.com", role: "editor" }),
        });
        return res.status;
      }, repeatedNote.id);
      assert.equal(restoreStatus, 200);

      await pageB.locator(".doc-row", { hasText: "Repeated Removal Note" }).first().click();
      assert.equal(await taB.inputValue(), "PUBLISHED DRAFT");
      await taB.focus();
      await pageB.evaluate(() => {
        const el = document.querySelector("textarea.paper-body");
        el.setSelectionRange(el.value.length, el.value.length);
      });
      await pageB.keyboard.insertText("!NEW!");
      assert.equal(await taB.inputValue(), "PUBLISHED DRAFT!NEW!");

      // Switch to Bob's personal note and revoke a second time
      await pageB.locator(".doc-row", { hasText: "Bob Fallback Note" }).first().click();
      await pageB.waitForFunction(
        () => document.querySelector("input.paper-title")?.value === "Bob Fallback Note",
        undefined,
        { timeout: 10_000 },
      );
      await revokeBob();
    } finally {
      releaseFirst403();
    }

    const revBanner = pageB.locator('[data-testid="revoked-draft-banner"]').first();
    await revBanner.waitFor({ state: "visible", timeout: 10_000 });
    const recoveryResult = await pageB.evaluate((noteId) => {
      const drafts = JSON.parse(
        sessionStorage.getItem("chorus_revoked_drafts_v1_bob@example.com") || "[]",
      );
      return {
        snapshot: sessionStorage.getItem(`chorus_sync_v5_${noteId}_bob@example.com`),
        texts: drafts.filter((d) => d.noteId === noteId).map((d) => d.text),
      };
    }, repeatedNote.id);
    assert.equal(recoveryResult.snapshot, null, "Revoked note snapshot must be deleted");
    assert.deepEqual(
      recoveryResult.texts,
      [" DRAFT!NEW!"],
      "Must recover all 11 draft characters once without losing '!NEW!'",
    );

    await revBanner.getByRole("button", { name: "Dismiss" }).click();
    await pageB.locator('[data-testid="revoked-draft-banner"]').waitFor({
      state: "hidden",
      timeout: 5_000,
    });
    // Restore Bob back to Online for subsequent tests
    await pageB.locator('button[title*="Offline"]').click();
    await pageB.locator('button[title*="Live sync connected"]').waitFor({ timeout: 10_000 });
    console.log("ok   chorus browser test 12: delayed 403 after restore preserved all 11 draft characters once");
  }

  // ── Test 13 (Wave 3): Pre-v5 `chorus_room_v2_*` reload offers one-time author-only recovery without replaying provisional IDs ──
  {
    const upgradeNote = await createAndShareNote(pageA, "Upgrade Recovery Note", null);
    const legacyKey = `chorus_room_v2_${upgradeNote.id}_alice@example.com`;
    const legacyPayload = JSON.stringify({
      version: 3,
      ownerTabId: "legacy-tab-1",
      committedOps: [
        {
          tag: "insert",
          id: { replica: 2, counter: 1 },
          parent: { replica: 0, counter: 0 },
          side: "right",
          value: "S",
        },
        {
          tag: "insert",
          id: { replica: 2, counter: 2 },
          parent: { replica: 2, counter: 1 },
          side: "right",
          value: "E",
        },
      ],
      unsyncedOps: [
        {
          tag: "insert",
          id: { replica: 999999999, counter: 1 },
          parent: { replica: 2, counter: 2 },
          side: "right",
          value: "O",
        },
        {
          tag: "insert",
          id: { replica: 999999999, counter: 2 },
          parent: { replica: 999999999, counter: 1 },
          side: "right",
          value: "K",
        },
      ],
    });

    await ctxA.grantPermissions(["clipboard-read", "clipboard-write"], { origin: baseUrl });
    await pageA.evaluate(
      ({ k, val }) => sessionStorage.setItem(k, val),
      { k: legacyKey, val: legacyPayload },
    );

    // Reload tab onto the upgraded v5 app -> MUST recover ONLY "OK" (never "SE" committed body, never upload provisional 999999999!)
    await pageA.reload();
    const legacyBanner = pageA.locator('[data-testid="legacy-upgrade-draft-banner"]').first();
    await legacyBanner.waitFor({ state: "visible", timeout: 10_000 });
    await legacyBanner.getByRole("button", { name: "Copy unsaved text" }).click();
    await legacyBanner.getByRole("button", { name: "Copied!" }).waitFor({
      state: "visible",
      timeout: 5_000,
    });
    const copied = await pageA.evaluate(() => navigator.clipboard.readText());
    assert.equal(copied, "OK", "Must recover ONLY the unsynced author text from pre-v5 snapshot");

    // Old `chorus_room_v2_*` key must be deleted immediately and server note must NOT have replayed provisional ops!
    const oldKeyAfter = await pageA.evaluate((k) => sessionStorage.getItem(k), legacyKey);
    assert.equal(oldKeyAfter, null, "Obsolete chorus_room_v2_* key must be removed after extraction");
    const serverState = await pageA.evaluate(async (noteId) => {
      const res = await fetch(`/api/notes/${encodeURIComponent(noteId)}`);
      return await res.json();
    }, upgradeNote.id);
    assert.equal(serverState.text, "", "Legacy provisional IDs must NEVER be blindly replayed to the server");

    // Dismiss clears the one-time banner permanently across reload
    await legacyBanner.getByRole("button", { name: "Dismiss" }).click();
    await legacyBanner.waitFor({ state: "hidden", timeout: 5_000 });
    await pageA.reload();
    await pageA.locator(".rail").waitFor({ state: "visible", timeout: 10_000 });
    assert.equal(await pageA.locator('[data-testid="legacy-upgrade-draft-banner"]').count(), 0);
    console.log("ok   chorus browser test 13: pre-v5 sessionStorage offered one-time author-only recovery without replaying provisional IDs");
  }

  // ── Test 14 (Batch A #1): Markdown preview with #, #tag, #### heading never hangs tab (including live peer edit) ──
  {
    const mdNote = await createAndShareNote(pageA, "Markdown Preview Note", "bob@example.com");
    await openNoteInSidebar(pageB, "Markdown Preview Note");

    // Bob switches to Markdown Preview while Alice starts typing "#", "#tag", "#### Deep", and "# Real Heading"
    await pageB.locator('button[title="Preview Markdown"]').click();
    await pageB.locator(".paper-empty, .paper-preview").first().waitFor({ state: "visible", timeout: 5_000 });

    const taA = pageA.locator("textarea.paper-body");
    await taA.focus();
    await pageA.keyboard.type("#\n#tag\n#### Deep\n# Real Heading");

    // Bob's preview MUST render cleanly without hanging the main thread!
    await pageB.waitForFunction(
      () => {
        const preview = document.querySelector(".paper-preview");
        if (!preview) return false;
        const text = preview.textContent ?? "";
        const h1 = preview.querySelector("h1")?.textContent ?? "";
        return text.includes("#tag") && text.includes("#### Deep") && h1 === "Real Heading";
      },
      undefined,
      { timeout: 10_000 },
    );
    // Switch Bob back to Edit mode so subsequent tests start cleanly in edit mode
    await pageB.locator('button[title="Edit"]').click();
    await pageB.locator("textarea.paper-body").waitFor({ state: "visible", timeout: 5_000 });
    console.log("ok   chorus browser test 14: markdown preview renders #, #tag, and #### without hanging tab");
  }

  // ── Test 15 (Batch A #2): Forced removal mid-typing NEVER leaks keystrokes into another note ──
  {
    const leakTarget = await createAndShareNote(pageB, "Other Shared Note", "alice@example.com");
    const privateNote = await createAndShareNote(pageA, "Revoke Mid-Type Note", "bob@example.com");
    await openNoteInSidebar(pageB, "Revoke Mid-Type Note");

    const taB = pageB.locator("textarea.paper-body");
    await taB.focus();
    await pageB.keyboard.type("my secret ");

    // Alice revokes Bob's access while Bob keeps typing!
    const revokePromise = pageA.evaluate(async (noteId) => {
      const res = await fetch(
        `/api/notes/${encodeURIComponent(noteId)}/members/${encodeURIComponent("bob@example.com")}`,
        { method: "DELETE" },
      );
      return res.status;
    }, privateNote.id);

    await pageB.keyboard.type("confidential remark about carol", { delay: 15 });
    assert.equal(await revokePromise, 200);

    // Bob's active editor MUST close cleanly (no note selected!)
    await pageB.waitForFunction(
      () => document.querySelector("textarea.paper-body") === null,
      undefined,
      { timeout: 10_000 },
    );

    // Verify ZERO characters leaked into Bob's other notes on the server!
    const leakState = await pageB.evaluate(async (noteId) => {
      const res = await fetch(`/api/notes/${encodeURIComponent(noteId)}`);
      return await res.json();
    }, leakTarget.id);
    assert.equal(
      leakState.text,
      "",
      `Keystrokes leaked into another note after revocation: ${JSON.stringify(leakState.text)}`,
    );

    // Dismiss any revoked draft banner from the mid-typing revocation
    const banners = pageB.locator('[data-testid="revoked-draft-banner"]');
    while ((await banners.count()) > 0) {
      await banners.first().getByRole("button", { name: "Dismiss" }).click();
    }
    console.log("ok   chorus browser test 15: forced removal mid-typing closes editor and leaks zero chars into other notes");
  }

  // ── Test 16 (Batch A #3): Share modal pinned to noteId prevents double-delete & co-owner retargeting ──
  {
    const keeper = await createAndShareNote(pageA, "Keep Safe Note", null);
    const victim1 = await createAndShareNote(pageA, "Delete Once Note", null);

    // Delay DELETE response slightly so UserIndex WS update arrives BEFORE HTTP DELETE resolves!
    await pageA.route(
      `**/api/notes/${victim1.id}`,
      async (route) => {
        if (route.request().method() === "DELETE") {
          const response = await route.fetch();
          await new Promise((r) => setTimeout(r, 120));
          await route.fulfill({ response });
          return;
        }
        await route.continue();
      },
      { times: 1 },
    );

    await openNoteInSidebar(pageA, "Delete Once Note");
    await pageA.getByRole("button", { name: "Share", exact: true }).click();
    const modal = pageA.locator(".modal-card");
    await modal.waitFor({ state: "visible", timeout: 5_000 });

    // Click Delete -> enters confirmation; rapidly click Confirm delete twice!
    await modal.getByRole("button", { name: "Delete" }).click();
    const confirmBtn = modal.getByRole("button", { name: "Confirm delete" });
    await confirmBtn.waitFor({ state: "visible", timeout: 5_000 });
    await confirmBtn.click();
    await modal.locator(".modal-danger button.danger").click({ force: true, timeout: 500 }).catch(() => {});

    await modal.waitFor({ state: "hidden", timeout: 10_000 });
    await new Promise((r) => setTimeout(r, 250));

    // Keeper note MUST still exist!
    const keeperStatus = await pageA.evaluate(async (noteId) => {
      const res = await fetch(`/api/notes/${encodeURIComponent(noteId)}`);
      return res.status;
    }, keeper.id);
    assert.equal(keeperStatus, 200, "Double-clicking delete MUST NOT delete a second note!");

    // Co-owner deletes note while Alice has Share modal open -> modal MUST close instead of retargeting!
    const coOwned = await createAndShareNote(pageA, "Co-Owned Delete Note", "bob@example.com");
    await pageA.evaluate(async (noteId) => {
      await fetch(`/api/notes/${encodeURIComponent(noteId)}/members`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: "bob@example.com", role: "owner" }),
      });
    }, coOwned.id);
    await openNoteInSidebar(pageA, "Co-Owned Delete Note");
    await pageA.getByRole("button", { name: "Share", exact: true }).click();
    await modal.waitFor({ state: "visible", timeout: 5_000 });
    assert.ok((await modal.locator("h3").textContent())?.includes("Co-Owned Delete Note"));

    // Bob (co-owner) deletes the note while Alice's modal is open
    const bobDelStatus = await pageB.evaluate(async (noteId) => {
      const res = await fetch(`/api/notes/${encodeURIComponent(noteId)}`, { method: "DELETE" });
      return res.status;
    }, coOwned.id);
    assert.equal(bobDelStatus, 200);

    // Alice's modal MUST close cleanly (never silently switch to Keep Safe Note!)
    await modal.waitFor({ state: "hidden", timeout: 10_000 });
    console.log("ok   chorus browser test 16: Share modal pinned to noteId prevents double-delete and co-owner retargeting");
  }

  // ── Test 17 (Batch B #6): Non-empty selection stays on "world" when peer inserts "big " before it ──
  {
    await createAndShareNote(pageA, "Selection Bias Note", "bob@example.com");
    await openNoteInSidebar(pageB, "Selection Bias Note");

    const taA = pageA.locator("textarea.paper-body");
    const taB = pageB.locator("textarea.paper-body");
    await taA.focus();
    await pageA.keyboard.insertText("hello world");
    await pageB.waitForFunction(
      () => document.querySelector("textarea.paper-body")?.value === "hello world",
      undefined,
      { timeout: 10_000 },
    );

    // Alice selects "world" [6, 11]
    await taA.focus();
    await pageA.evaluate(() => document.querySelector("textarea.paper-body").setSelectionRange(6, 11));

    // Bob inserts "big " right before "world" -> "hello big world"
    await taB.focus();
    await pageB.evaluate(() => document.querySelector("textarea.paper-body").setSelectionRange(6, 6));
    await pageB.keyboard.insertText("big ");
    await pageA.waitForFunction(
      () => document.querySelector("textarea.paper-body")?.value === "hello big world",
      undefined,
      { timeout: 10_000 },
    );

    const selected = await pageA.evaluate(() => {
      const el = document.querySelector("textarea.paper-body");
      return el.value.slice(el.selectionStart, el.selectionEnd);
    });
    assert.equal(selected, "world", `Selection expanded over peer's insert: ${JSON.stringify(selected)}`);

    await pageA.keyboard.insertText("earth");
    await pageB.waitForFunction(
      () => document.querySelector("textarea.paper-body")?.value === "hello big earth",
      undefined,
      { timeout: 10_000 },
    );
    console.log("ok   chorus browser test 17: non-empty selection stayed on 'world' when peer inserted 'big ' before it");
  }

  // ── Test 18 (Batch B #4 & #5): Queued typing coalesces under latency & shows 'Syncing edits…' until acked ──
  {
    const slowNote = await createAndShareNote(pageA, "Coalesce Syncing Note", null);
    let opsMsgCount = 0;
    await pageA.routeWebSocket(new RegExp(`/api/notes/${slowNote.id}/ws`), (ws) => {
      const server = ws.connectToServer();
      ws.onMessage((msg) => {
        try {
          const parsed = JSON.parse(String(msg));
          if (parsed.type === "ops") {
            opsMsgCount += 1;
            setTimeout(() => server.send(msg), 120);
            return;
          }
        } catch {
          // ignore
        }
        server.send(msg);
      });
      server.onMessage((msg) => ws.send(msg));
    });

    // Reconnect through the delayed WS route
    await pageA.locator('button[title*="Live sync connected"]').click();
    await pageA.locator('button[title*="Offline"]').click();
    await pageA.locator('button[title*="Live sync connected"]').waitFor({ timeout: 10_000 });

    const taA = pageA.locator("textarea.paper-body");
    await taA.focus();
    await pageA.keyboard.type("b".repeat(25), { delay: 5 });

    // Status button MUST show "Syncing edits…" while ops are unacked
    await pageA.locator('button[title*="Syncing edits"]').waitFor({ timeout: 3_000 });
    // And return to "Live sync connected" once acked
    await pageA.locator('button[title*="Live sync connected"]').waitFor({ timeout: 10_000 });

    const srv = await pageA.evaluate(async (id) => {
      const r = await fetch(`/api/notes/${encodeURIComponent(id)}`);
      return await r.json();
    }, slowNote.id);
    assert.equal(srv.text, "b".repeat(25));
    assert.ok(
      opsMsgCount <= 8,
      `Expected coalesced ops messages (<= 8 for 25 rapid keystrokes), sent ${opsMsgCount}`,
    );
    console.log(`ok   chorus browser test 18: 25 rapid keystrokes coalesced into ${opsMsgCount} msgs & showed 'Syncing edits…'`);
  }

  // ── Test 19 (Batch B Viewer Undo + Cap Undo): Downgraded viewer hides Undo; cap undo keeps undo stack ──
  {
    const roleNote = await createAndShareNote(pageA, "Viewer Undo Note", "bob@example.com");
    await openNoteInSidebar(pageB, "Viewer Undo Note");

    const taB = pageB.locator("textarea.paper-body");
    await taB.focus();
    await pageB.keyboard.type("hello");
    await pageB.locator('button[title*="Live sync connected"]').waitFor({ timeout: 10_000 });
    await pageB.getByRole("button", { name: "Undo", exact: true }).waitFor({ state: "visible", timeout: 5_000 });

    // Alice downgrades Bob to viewer -> Undo button MUST disappear!
    await pageA.evaluate(async (id) => {
      await fetch(`/api/notes/${encodeURIComponent(id)}/members`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: "bob@example.com", role: "viewer" }),
      });
    }, roleNote.id);
    await pageB.getByRole("button", { name: "Undo", exact: true }).waitFor({ state: "hidden", timeout: 10_000 });

    // Cap Undo preflight: fill note to 11,999 chars, delete 1 char, then fill back to 11,999 (12,000 nodes),
    // wait — deleting 1 char makes 11,998 visible / 12,000 total nodes -> undoing that delete needs +1 node (12,001 > 12,000)!
    const capUndoNote = await createAndShareNote(pageA, "Cap Undo Note", null);
    const taA = pageA.locator("textarea.paper-body");
    await taA.focus();
    for (const len of [4000, 4000, 3999]) {
      await pageA.keyboard.insertText("q".repeat(len));
      await new Promise((r) => setTimeout(r, 150));
    }
    await pageA.locator('button[title*="Live sync connected"]').waitFor({ timeout: 10_000 });
    await pageA.keyboard.press("Backspace");
    await pageA.locator('button[title*="Live sync connected"]').waitFor({ timeout: 10_000 });
    assert.equal((await taA.inputValue()).length, 11_998);

    // Click Undo -> preflight MUST block cleanly with notice and KEEP the Undo button (undo stack NOT wiped!)
    await pageA.getByRole("button", { name: "Undo", exact: true }).click();
    await pageA.getByText(/document size limit/i).waitFor({ state: "visible", timeout: 5_000 });
    assert.equal(await pageA.getByRole("button", { name: "Undo", exact: true }).isVisible(), true);
    assert.equal((await taA.inputValue()).length, 11_998);
    console.log("ok   chorus browser test 19: downgraded viewer hides Undo & undo at node cap preserves undo history");
  }

  // ── Test 20 (Batch B Title races): Renaming 2 notes within 100ms saves both; focused title updates on blur ──
  {
    const n1 = await createAndShareNote(pageA, "Title First", null);
    const n2 = await createAndShareNote(pageA, "Title Second", "bob@example.com");

    // Rename n1 then switch and rename n2 within 100ms (< 300ms debounce!)
    await openNoteInSidebar(pageA, "Title First");
    await pageA.locator("input.paper-title").fill("Title First Renamed");
    await openNoteInSidebar(pageA, "Title Second");
    await pageA.locator("input.paper-title").fill("Title Second Renamed");

    // Wait for both debounced PATCHes to settle and verify BOTH persisted on the server!
    await pageA.waitForFunction(
      async ({ id1, id2 }) => {
        const [r1, r2] = await Promise.all([
          fetch(`/api/notes/${encodeURIComponent(id1)}`).then((r) => r.json()),
          fetch(`/api/notes/${encodeURIComponent(id2)}`).then((r) => r.json()),
        ]);
        return r1.note?.title === "Title First Renamed" && r2.note?.title === "Title Second Renamed";
      },
      { id1: n1.id, id2: n2.id },
      { timeout: 10_000 },
    );

    // Bob opens n2 and focuses the title field WITHOUT typing; Alice renames it -> Bob blurs -> title updates!
    await openNoteInSidebar(pageB, "Title Second Renamed");
    await pageB.locator("input.paper-title").focus();
    await pageA.locator("input.paper-title").fill("Title Peer Updated");
    await pageA.waitForFunction(
      async (id) => {
        const r = await fetch(`/api/notes/${encodeURIComponent(id)}`).then((x) => x.json());
        return r.note?.title === "Title Peer Updated";
      },
      n2.id,
      { timeout: 10_000 },
    );
    await new Promise((r) => setTimeout(r, 200));
    await pageB.locator("input.paper-title").blur();
    await pageB.waitForFunction(
      () => document.querySelector("input.paper-title")?.value === "Title Peer Updated",
      undefined,
      { timeout: 5_000 },
    );
    console.log("ok   chorus browser test 20: rapid dual title renames both saved & peer rename applied cleanly on blur");
  }

  // ── Test 21 (Batch C Auth): Failed logout stays signed in; cross-tab logout & account switch sync cleanly ──
  {
    const authCtx = await browser.newContext();
    const tab1 = await authCtx.newPage();
    const tab2 = await authCtx.newPage();
    await signInPage(tab1, "frank@example.com");
    await createAndShareNote(tab1, "Frank Private Note", null);

    await tab2.goto(baseUrl);
    await tab2.locator(".rail-email", { hasText: "frank@example.com" }).waitFor({ timeout: 10_000 });

    // 1. Failed logout request MUST keep user signed in with an error notice (not pretend signed out!)
    await tab2.route("**/api/auth/logout", (route) => route.fulfill({ status: 500, body: '{"error":"boom"}' }), {
      times: 1,
    });
    await tab2.getByRole("button", { name: "Sign out" }).click();
    await tab2.getByText(/Sign out failed/i).waitFor({ state: "visible", timeout: 5_000 });
    assert.equal(await tab2.locator(".rail-email").textContent(), "frank@example.com");

    // 2. Real sign-out in tab2 immediately signs out tab1 too (closing its editor/WS!)
    await tab2.getByRole("button", { name: "Sign out" }).click();
    await tab2.locator('input[type="email"]').waitFor({ state: "visible", timeout: 10_000 });
    await tab1.locator('input[type="email"]').waitFor({ state: "visible", timeout: 10_000 });

    // 3. Sign tab1 back in as Frank, then switch account to Grace in tab2 -> tab1 MUST display Grace's email & notes!
    await signInPage(tab1, "frank@example.com");
    await tab2.locator(".rail-email", { hasText: "frank@example.com" }).waitFor({ timeout: 10_000 });
    // Sign out tab2 and sign in as Grace (switching cookie & broadcasting auth-changed)
    await tab2.getByRole("button", { name: "Sign out" }).click();
    await tab1.locator('input[type="email"]').waitFor({ state: "visible", timeout: 10_000 });
    await signInPage(tab2, "grace@example.com");
    await createAndShareNote(tab2, "Grace Private Note", null);
    await tab1.locator(".rail-email", { hasText: "grace@example.com" }).waitFor({ timeout: 10_000 });
    await tab1.locator(".doc-row", { hasText: "Grace Private Note" }).waitFor({ timeout: 10_000 });

    await authCtx.close();
    console.log("ok   chorus browser test 21: failed logout stays signed in; cross-tab logout & account switch sync cleanly");
  }

  await ctxA.close();
  await ctxB.close();
} finally {
  await browser.close();
  await mf.dispose();
  rmSync(dir, { recursive: true, force: true });
}
