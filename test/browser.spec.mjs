/**
 * Real Headless Chromium (Playwright) E2E Regression Suite for `chorus-lemmascript`.
 *
 * Boots the REAL bundled Cloudflare Worker (`dist/worker/index.js`) + SPA (`dist/client`)
 * + SQLite `NoteRoom` & `UserIndex` Durable Objects in Miniflare over local HTTP/WebSocket,
 * and verifies all Wave 1 P1 fixes end-to-end in real Chromium:
 *   1. Selection-aware editing preserves Fugue non-interleaving ("cat " + "dog " before "apple")
 *   2. Selection-aware opposite deletions in "aa" merge to "" (never "a")
 *   3. Replacing 1,000 selected chars with "B" at the 12,000-node cap preserves all 11,999 chars & recovery "B"
 *   4. Revoking an editor with unacknowledged text preserves author recovery across sidebar note switch & reload
 *      (without retaining the revoked note body)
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
  await alicePage.locator('button[title*="Live sync connected"]').waitFor({ timeout: 10_000 });
  return created;
}

async function openNoteInSidebar(page, title) {
  const row = page.locator(".doc-row", { hasText: title }).first();
  await row.waitFor({ state: "visible", timeout: 10_000 });
  await row.click();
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
    console.log("ok   chorus browser test 3: 1,000-char replacement at 12,000-node cap kept all 11,999 chars & recovery 'B'");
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

    // Wait for sidebar to remove "Revoke Recovery Note" and switch Bob back to "Bob Fallback Note"
    await pageB.waitForFunction(
      () => document.querySelector("input.paper-title")?.value === "Bob Fallback Note",
      undefined,
      { timeout: 10_000 },
    );

    // Revoked draft recovery banner MUST still be visible on Bob's switched note!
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

  await ctxA.close();
  await ctxB.close();
} finally {
  await browser.close();
  await mf.dispose();
  rmSync(dir, { recursive: true, force: true });
}
