import { DurableObject } from "cloudflare:workers";
import {
  chunkOps,
  FugueDoc,
  parseCursorAnchor,
  parseFugueOps,
  SyncRoom,
  type CursorAnchor,
  type FugueOp,
} from "fugue-lemmascript";
import {
  colorForEmail,
  isValidEmail,
  MAX_DOC_NODES,
  MAX_OPS_PER_MSG,
  type NoteMember,
  type NoteSummary,
  type PresencePeer,
  type Role,
  type ServerRoomMessage,
} from "../src/protocol";
import { resendConfigured, sendResendOtp, type ResendConfig } from "./resend";
import { authenticateEmailOtp, sendEmailOtp, stytchConfigured, type StytchConfig } from "./stytch";

export interface Env extends StytchConfig, ResendConfig {
  NOTE_ROOMS: DurableObjectNamespace<NoteRoom>;
  USER_INDEX: DurableObjectNamespace<UserIndex>;
  ASSETS: Fetcher;
  AUTH_SECRET?: string;
  DEV_AUTH?: string;
}

// Leaves headroom for a full 4,000-op atomic replacement (~480 KB JSON) under Cloudflare's 32 MiB WS limit
const MAX_BYTES = 1_000_000;
const OTP_TTL_SECONDS = 10 * 60;
const OTP_MAX_ATTEMPTS = 5;
const OTP_MAX_FAILED_PER_EMAIL = 10; // across ALL challenges for an email / 10 min
const OTP_RATE_LIMIT_PAIR_MAX = 5; // per (ip, email) / 10 min
const OTP_RATE_LIMIT_EMAIL_MAX = 15; // per email across all IPs / 10 min
const OTP_RATE_LIMIT_IP_MAX = 20; // per IP across all emails / 10 min
const OTP_RATE_LIMIT_WINDOW_MS = 10 * 60 * 1000;
const SESSION_TTL_SECONDS = 30 * 24 * 60 * 60;
const DEV_FALLBACK_SECRET = "chorus-local-dev-secret-not-for-production";

const encoder = new TextEncoder();

// ── HTTP & Crypto Helpers ───────────────────────────────────────────────────

function safeDecodeURIComponent(raw: string): string | null {
  try {
    return decodeURIComponent(raw);
  } catch {
    return null;
  }
}

function json(value: unknown, status = 200, cookies: string[] = []): Response {
  const headers = new Headers({
    "Content-Type": "application/json",
    "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
  });
  for (const c of cookies) headers.append("Set-Cookie", c);
  return new Response(JSON.stringify(value), { status, headers });
}

async function digestHex(value: string): Promise<string> {
  const hash = await crypto.subtle.digest("SHA-256", encoder.encode(value));
  return Array.from(new Uint8Array(hash), (b) => b.toString(16).padStart(2, "0")).join("");
}

function timingSafeEqualStr(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

function randomHex(byteLen = 16): string {
  const bytes = new Uint8Array(byteLen);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function randomSixDigitCode(): string {
  const bytes = new Uint32Array(1);
  crypto.getRandomValues(bytes);
  return String(bytes[0] % 1_000_000).padStart(6, "0");
}

function randomId(prefix = "n"): string {
  const alphabet = "abcdefghjkmnpqrstuvwxyz23456789";
  const bytes = new Uint8Array(10);
  crypto.getRandomValues(bytes);
  return prefix + Array.from(bytes, (b) => alphabet[b % alphabet.length]).join("");
}

function clientIp(request: Request): string {
  return (
    request.headers.get("CF-Connecting-IP")?.trim() ||
    request.headers.get("X-Forwarded-For")?.split(",")[0]?.trim() ||
    "loopback"
  );
}

function isLoopbackHost(hostname: string): boolean {
  return hostname === "localhost" || hostname === "127.0.0.1" || hostname === "[::1]";
}

function localDevAuth(request: Request, env: Env): boolean {
  return env.DEV_AUTH === "local" && isLoopbackHost(new URL(request.url).hostname);
}

function signingSecret(request: Request, env: Env): string | null {
  const s = env.AUTH_SECRET?.trim();
  if (s && s.length >= 16) return s;
  if (localDevAuth(request, env)) return DEV_FALLBACK_SECRET;
  return null;
}

function emailAuthProvider(
  request: Request,
  env: Env,
): "resend" | "stytch" | "development" | "unconfigured" {
  if (signingSecret(request, env) === null) return "unconfigured";
  if (resendConfigured(env)) return "resend";
  if (stytchConfigured(env)) return "stytch";
  if (localDevAuth(request, env)) return "development";
  return "unconfigured";
}

function emailAuthMode(request: Request, env: Env): "email" | "development" | "unconfigured" {
  const p = emailAuthProvider(request, env);
  return p === "resend" || p === "stytch" ? "email" : p;
}

function b64urlEncode(bytes: Uint8Array): string {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function b64urlDecodeBytes(input: string): Uint8Array<ArrayBuffer> | null {
  try {
    const padded = input.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((input.length + 3) % 4);
    const bin = atob(padded);
    const out = new Uint8Array(new ArrayBuffer(bin.length));
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  } catch {
    return null;
  }
}

async function importHmacKey(secret: string): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"],
  );
}

async function signToken(
  payload: Record<string, unknown>,
  secret: string,
  ttlSec: number,
): Promise<string> {
  const body = { ...payload, exp: Math.floor(Date.now() / 1000) + ttlSec };
  const data = b64urlEncode(encoder.encode(JSON.stringify(body)));
  const sig = new Uint8Array(
    await crypto.subtle.sign("HMAC", await importHmacKey(secret), encoder.encode(data)),
  );
  return `${data}.${b64urlEncode(sig)}`;
}

async function verifyToken(token: string, secret: string): Promise<Record<string, unknown> | null> {
  const dot = token.indexOf(".");
  if (dot <= 0) return null;
  const data = token.slice(0, dot);
  const sigBytes = b64urlDecodeBytes(token.slice(dot + 1));
  if (!sigBytes) return null;
  const ok = await crypto.subtle.verify(
    "HMAC",
    await importHmacKey(secret),
    sigBytes,
    encoder.encode(data),
  );
  if (!ok) return null;
  const rawBytes = b64urlDecodeBytes(data);
  if (!rawBytes) return null;
  try {
    const parsed = JSON.parse(new TextDecoder().decode(rawBytes)) as Record<string, unknown>;
    if (typeof parsed.exp !== "number" || parsed.exp <= Math.floor(Date.now() / 1000)) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

function cookieName(request: Request, name: string): string {
  const secure = new URL(request.url).protocol === "https:";
  return `${secure ? "__Host-" : ""}chorus_${name}`;
}

function readCookie(request: Request, name: string): string {
  const target = cookieName(request, name) + "=";
  const header = request.headers.get("Cookie");
  if (!header) return "";
  for (const part of header.split(";")) {
    const trimmed = part.trim();
    if (trimmed.startsWith(target)) return trimmed.slice(target.length);
  }
  return "";
}

function serializeCookie(
  request: Request,
  name: string,
  value: string,
  maxAgeSec: number,
): string {
  const secure = new URL(request.url).protocol === "https:";
  return `${cookieName(request, name)}=${value}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAgeSec}${secure ? "; Secure" : ""}`;
}

async function verifiedSessionEmail(request: Request, env: Env): Promise<string | null> {
  const secret = signingSecret(request, env);
  if (!secret) return null;
  const raw = readCookie(request, "session");
  if (!raw) return null;
  const payload = await verifyToken(raw, secret);
  if (!payload || payload.k !== "session" || typeof payload.email !== "string" || !payload.email) {
    return null;
  }
  return payload.email.trim().toLowerCase();
}

function normalizeEmail(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const clean = raw.trim().toLowerCase();
  return isValidEmail(clean) ? clean : null;
}

function parseRole(raw: unknown): Role | null {
  return raw === "owner" || raw === "editor" || raw === "viewer" ? raw : null;
}

// ── Durable Object 1: UserIndex (per-email sidebar + OTP + IP rate limits) ──

interface OtpChallenge {
  id: string;
  email: string;
  provider: "resend" | "stytch" | "development";
  salt: string;
  codeHash?: string;
  methodId?: string;
  expiresAt: number;
  attempts: number;
}

export class UserIndex extends DurableObject<Env> {
  private notes: Record<string, NoteSummary> = {};
  private rev = 0;
  private otpChallenges: Record<string, OtpChallenge> = {};
  private otpSendsByIp: Record<string, number[]> = {};
  private otpFailedAttempts: number[] = [];
  private ipRateHits: number[] = [];

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    ctx.blockConcurrencyWhile(async () => {
      const [savedNotes, savedRev, savedChallenges, savedSendsByIp, savedFailed, savedIpHits] =
        await Promise.all([
          ctx.storage.get<Record<string, NoteSummary>>("notes"),
          ctx.storage.get<number>("rev"),
          ctx.storage.get<Record<string, OtpChallenge>>("otpChallenges"),
          ctx.storage.get<Record<string, number[]>>("otpSendsByIp"),
          ctx.storage.get<number[]>("otpFailedAttempts"),
          ctx.storage.get<number[]>("ipRateHits"),
        ]);
      if (savedNotes) this.notes = savedNotes;
      if (typeof savedRev === "number") this.rev = savedRev;
      if (savedChallenges) this.otpChallenges = savedChallenges;
      if (savedSendsByIp) this.otpSendsByIp = savedSendsByIp;
      if (savedFailed) this.otpFailedAttempts = savedFailed;
      if (savedIpHits) this.ipRateHits = savedIpHits;
    });
  }

  private pruneExpiredOtp(now: number) {
    for (const [id, ch] of Object.entries(this.otpChallenges)) {
      if (ch.expiresAt <= now) delete this.otpChallenges[id];
    }
    for (const [ipKey, list] of Object.entries(this.otpSendsByIp)) {
      const fresh = list.filter((ts) => now - ts < OTP_RATE_LIMIT_WINDOW_MS);
      if (fresh.length === 0) delete this.otpSendsByIp[ipKey];
      else this.otpSendsByIp[ipKey] = fresh;
    }
    this.otpFailedAttempts = this.otpFailedAttempts.filter(
      (ts) => now - ts < OTP_RATE_LIMIT_WINDOW_MS,
    );
    this.ipRateHits = this.ipRateHits.filter((ts) => now - ts < OTP_RATE_LIMIT_WINDOW_MS);
  }

  private sortedNotes(): NoteSummary[] {
    return Object.values(this.notes).sort((a, b) => b.updatedAt - a.updatedAt);
  }

  private broadcastNotes() {
    const notes = this.sortedNotes();
    for (const ws of this.ctx.getWebSockets()) {
      let email: string | undefined;
      try {
        const att = ws.deserializeAttachment() as { email?: string } | null;
        if (att && typeof att.email === "string" && att.email.length > 0) {
          email = att.email;
        }
      } catch {
        // ignore
      }
      const payload = JSON.stringify({
        type: "notes",
        ...(email ? { email } : {}),
        notes,
        rev: this.rev,
      });
      try {
        ws.send(payload);
      } catch {
        try {
          ws.close(1011, "Connection interrupted");
        } catch {
          // ignore
        }
      }
    }
  }

  webSocketMessage() {
    // Server-push only
  }

  webSocketClose(ws: WebSocket, code: number) {
    try {
      ws.close(code === 1006 ? 1000 : code, "");
    } catch {
      // ignore
    }
  }

  webSocketError(ws: WebSocket) {
    try {
      ws.close(1011, "Connection interrupted");
    } catch {
      // ignore
    }
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);

    if (request.headers.get("Upgrade")?.toLowerCase() === "websocket") {
      if (this.ctx.getWebSockets().length >= 64) {
        return json({ error: "Too many open connections." }, 429);
      }
      const viewerEmail = (request.headers.get("X-Viewer-Email") || "").trim().toLowerCase();
      const pair = new WebSocketPair();
      const [client, server] = Object.values(pair);
      this.ctx.acceptWebSocket(server);
      if (viewerEmail) {
        server.serializeAttachment({ email: viewerEmail });
      }
      try {
        server.send(
          JSON.stringify({
            type: "notes",
            ...(viewerEmail ? { email: viewerEmail } : {}),
            notes: this.sortedNotes(),
            rev: this.rev,
          }),
        );
      } catch {
        // ignore
      }
      return new Response(null, { status: 101, webSocket: client });
    }

    // ── Per-IP Rate Limit Check (called on `ip:<hash>` DO instance BEFORE any email send) ──
    if (request.method === "POST" && url.pathname === "/auth/rate-ip") {
      return await this.ctx.blockConcurrencyWhile(async () => {
        const now = Date.now();
        this.pruneExpiredOtp(now);
        if (this.ipRateHits.length >= OTP_RATE_LIMIT_IP_MAX) {
          return json(
            { error: "Too many sign-in attempts from this network. Please wait a few minutes." },
            429,
          );
        }
        this.ipRateHits.push(now);
        await this.ctx.storage.put("ipRateHits", this.ipRateHits);
        return json({ ok: true });
      });
    }

    // ── Reserve (ip, email) + per-email rate limit slot BEFORE calling Stytch/Resend ──
    if (request.method === "POST" && url.pathname === "/auth/reserve") {
      const body = (await request.json()) as { ipKey: string };
      return await this.ctx.blockConcurrencyWhile(async () => {
        const now = Date.now();
        this.pruneExpiredOtp(now);
        const pairHits = this.otpSendsByIp[body.ipKey] ?? [];
        const totalEmailHits = Object.values(this.otpSendsByIp).reduce(
          (acc, arr) => acc + arr.length,
          0,
        );
        if (
          pairHits.length >= OTP_RATE_LIMIT_PAIR_MAX ||
          totalEmailHits >= OTP_RATE_LIMIT_EMAIL_MAX
        ) {
          return json(
            { error: "Too many verification codes requested. Please wait a few minutes." },
            429,
          );
        }
        this.otpSendsByIp[body.ipKey] = [...pairHits, now];
        await this.ctx.storage.put("otpSendsByIp", this.otpSendsByIp);
        return json({ ok: true });
      });
    }

    // ── Store Server-Side Salted OTP Challenge ───────────────────
    if (request.method === "POST" && url.pathname === "/auth/challenge") {
      const body = (await request.json()) as {
        email: string;
        provider: "resend" | "stytch" | "development";
        code?: string;
        methodId?: string;
      };
      return await this.ctx.blockConcurrencyWhile(async () => {
        const now = Date.now();
        this.pruneExpiredOtp(now);

        const id = randomHex(16);
        const salt = randomHex(16);
        const codeHash =
          typeof body.code === "string"
            ? await digestHex(`${salt}:${body.email}:${body.code}`)
            : undefined;

        this.otpChallenges[id] = {
          id,
          email: body.email,
          provider: body.provider,
          salt,
          codeHash,
          methodId: body.methodId,
          expiresAt: now + OTP_TTL_SECONDS * 1000,
          attempts: 0,
        };
        await this.ctx.storage.put("otpChallenges", this.otpChallenges);
        return json({ challengeId: id }, 201);
      });
    }

    // ── Server-side OTP Verification (single-use, attempt-capped) ──
    if (request.method === "POST" && url.pathname === "/auth/verify") {
      const body = (await request.json()) as {
        challengeId: string;
        email: string;
        code: string;
      };
      return await this.ctx.blockConcurrencyWhile(async () => {
        const now = Date.now();
        this.pruneExpiredOtp(now);

        if (this.otpFailedAttempts.length >= OTP_MAX_FAILED_PER_EMAIL) {
          this.otpChallenges = {};
          await this.ctx.storage.put({
            otpChallenges: this.otpChallenges,
            otpFailedAttempts: this.otpFailedAttempts,
          });
          return json(
            {
              error: "Too many failed verification attempts for this email. Please wait a few minutes.",
            },
            429,
          );
        }

        const ch = this.otpChallenges[body.challengeId];
        if (!ch || ch.email !== body.email || ch.expiresAt <= now) {
          await this.ctx.storage.put("otpChallenges", this.otpChallenges);
          return json({ error: "Verification code expired. Please request a new one." }, 401);
        }

        if (ch.attempts >= OTP_MAX_ATTEMPTS) {
          delete this.otpChallenges[body.challengeId];
          await this.ctx.storage.put("otpChallenges", this.otpChallenges);
          return json({ error: "Too many failed attempts. Please request a new code." }, 429);
        }

        ch.attempts += 1;

        let valid = false;
        if (ch.provider === "stytch") {
          const verified = await authenticateEmailOtp(
            this.env,
            ch.methodId || "",
            body.code,
            ch.email,
          );
          valid = Boolean(verified);
        } else if (ch.codeHash) {
          const candidate = await digestHex(`${ch.salt}:${ch.email}:${body.code}`);
          valid = timingSafeEqualStr(candidate, ch.codeHash);
        }

        if (!valid) {
          this.otpFailedAttempts.push(now);
          const emailLocked = this.otpFailedAttempts.length >= OTP_MAX_FAILED_PER_EMAIL;
          const exhausted = emailLocked || ch.attempts >= OTP_MAX_ATTEMPTS;
          if (emailLocked) {
            this.otpChallenges = {};
          } else if (exhausted) {
            delete this.otpChallenges[body.challengeId];
          }
          await this.ctx.storage.put({
            otpChallenges: this.otpChallenges,
            otpFailedAttempts: this.otpFailedAttempts,
          });
          return json(
            {
              error: emailLocked
                ? "Too many failed verification attempts for this email. Please wait a few minutes."
                : exhausted
                  ? "Too many failed attempts. Please request a new code."
                  : "Invalid verification code.",
            },
            exhausted ? 429 : 401,
          );
        }

        // Single-use: delete challenge immediately on success
        delete this.otpChallenges[body.challengeId];
        await this.ctx.storage.put("otpChallenges", this.otpChallenges);
        return json({ ok: true, email: ch.email });
      });
    }

    if (request.method === "GET" && url.pathname === "/notes") {
      const viewerEmail = (request.headers.get("X-Viewer-Email") || "").trim().toLowerCase();
      return json({
        ...(viewerEmail ? { email: viewerEmail } : {}),
        notes: this.sortedNotes(),
        rev: this.rev,
      });
    }

    if (request.method === "PUT" && url.pathname === "/upsert") {
      const summary = (await request.json()) as NoteSummary;
      await this.ctx.blockConcurrencyWhile(async () => {
        this.notes[summary.id] = summary;
        this.rev += 1;
        await this.ctx.storage.put({ notes: this.notes, rev: this.rev });
      });
      this.broadcastNotes();
      return json({ ok: true, rev: this.rev });
    }

    if (request.method === "DELETE" && url.pathname.startsWith("/notes/")) {
      const noteId = safeDecodeURIComponent(url.pathname.slice("/notes/".length));
      if (noteId === null) return json({ error: "Invalid URL encoding." }, 400);
      await this.ctx.blockConcurrencyWhile(async () => {
        if (noteId in this.notes) {
          delete this.notes[noteId];
          this.rev += 1;
          await this.ctx.storage.put({ notes: this.notes, rev: this.rev });
        }
      });
      this.broadcastNotes();
      return json({ ok: true, rev: this.rev });
    }

    return json({ error: "Not found" }, 404);
  }
}

// ── Durable Object 2: NoteRoom (per-note SyncRoom + SQLite batches + Hibernatable WS) ──

interface NoteMeta {
  id: string;
  title: string;
  members: Record<string, Role>;
  /** Legacy pre-v0.2 field retained as optional for backwards-compatible KV reads. */
  nextReplicaId?: number;
  updatedAt: number;
  deleted: boolean;
}

interface SocketAttachment {
  sid: string;
  email: string;
  color: string;
  anchor?: CursorAnchor;
}

interface SessionMeta {
  email: string;
  role: Role;
}

export class NoteRoom extends DurableObject<Env> {
  private meta: NoteMeta | null = null;
  private room: SyncRoom<SessionMeta> | null = null;
  private loaded = false;
  private loading: Promise<void> | null = null;
  private lastIndexSyncAt = 0;

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
  }

  private async ensureLoaded(): Promise<void> {
    if (this.loaded) return;
    if (!this.loading) {
      this.loading = (async () => {
        let loadErr: unknown = null;
        await this.ctx.blockConcurrencyWhile(async () => {
          try {
            this.ensureSchema();
            const savedMeta = await this.ctx.storage.get<NoteMeta>("meta");
            const savedLegacyDoc = await this.ctx.storage.get<string>("doc");
            if (savedMeta) {
              this.meta = savedMeta;
              if (!savedMeta.deleted) {
                const batches: FugueOp[][] = [];
                const batchRows = this.ctx.storage.sql
                  .exec("SELECT ops_json FROM fugue_batches ORDER BY seq ASC")
                  .toArray();
                for (const row of batchRows) {
                  const parsed = parseFugueOps(JSON.parse(String(row.ops_json)), {
                    maxOps: 500_000,
                    allowLegacySurrogate: true,
                  });
                  if (!parsed) {
                    throw new Error("Corrupt fugue_batches row in SQLite storage");
                  }
                  if (parsed.length > 0) batches.push(parsed);
                }
                const ownerRows = this.ctx.storage.sql
                  .exec("SELECT replica_id, owner_email FROM replica_owners")
                  .toArray();
                const owners: Array<[number, string]> = ownerRows.map((r) => [
                  Number(r.replica_id),
                  String(r.owner_email),
                ]);

                if (savedLegacyDoc !== undefined) {
                  if (typeof savedLegacyDoc !== "string") {
                    throw new Error("Corrupt legacy KV note snapshot");
                  }
                  const legacyDoc = FugueDoc.load(savedLegacyDoc, 1);
                  if (legacyDoc.pendingCount > 0) {
                    throw new Error(
                      `Legacy note snapshot has ${legacyDoc.pendingCount} unresolved pending operation(s)`,
                    );
                  }
                  const legacyOps = parseFugueOps(legacyDoc.getOpLog(), {
                    maxOps: 500_000,
                    allowLegacySurrogate: true,
                  });
                  if (!legacyOps) throw new Error("Corrupt operation in legacy note snapshot");
                  let opsToWrite: FugueOp[] = [];
                  if (batches.length === 0) {
                    opsToWrite = legacyOps;
                  } else if (legacyOps.length > 0) {
                    // Recovery if a previous migration committed SQLite rows but crashed before deleting "doc"
                    const existingRoom = this.createSyncRoom(savedMeta.id, batches, owners);
                    // Check shared insert IDs before discarding the KV copy.
                    const checked = existingRoom.getDoc().applyBatchChecked(legacyOps);
                    if (!checked.ok) throw new Error("Legacy note conflicts with stored operations");
                    opsToWrite = checked.applied;
                  }

                  const candidateBatches = opsToWrite.length > 0 ? [...batches, opsToWrite] : batches;
                  const migratedRoom = this.createSyncRoom(savedMeta.id, candidateBatches, owners);
                  if (migratedRoom.getDoc().pendingCount > 0) {
                    throw new Error(
                      `Migrated note left ${migratedRoom.getDoc().pendingCount} unresolved pending operation(s)`,
                    );
                  }

                  if (opsToWrite.length > 0) {
                    const chunks = chunkOps(opsToWrite, 2_000);
                    this.ctx.storage.transactionSync(() => {
                      for (const chunk of chunks) {
                        this.ctx.storage.sql.exec(
                          "INSERT INTO fugue_batches (ops_json) VALUES (?)",
                          JSON.stringify(chunk),
                        );
                      }
                    });
                  }
                  await this.ctx.storage.delete("doc");
                  this.room = migratedRoom;
                } else {
                  const loadedRoom = this.createSyncRoom(savedMeta.id, batches, owners);
                  if (loadedRoom.getDoc().pendingCount > 0) {
                    throw new Error(
                      `Stored note batches left ${loadedRoom.getDoc().pendingCount} unresolved pending operation(s)`,
                    );
                  }
                  this.room = loadedRoom;
                }

                // Re-register any open hibernated WebSockets on DO wakeup
                for (const ws of this.ctx.getWebSockets()) {
                  const att = this.getAttachment(ws);
                  if (!att) continue;
                  const role = savedMeta.members[att.email];
                  if (role) {
                    this.room.connect(att.sid, { email: att.email, role });
                  }
                }
              }
            }
            this.loaded = true;
          } catch (err) {
            // NEVER throw out of blockConcurrencyWhile (which aborts the DO gate) and
            // NEVER silently replace a failed doc load with an empty doc.
            this.meta = null;
            this.room = null;
            this.loaded = false;
            loadErr = err;
          }
        });
        if (loadErr !== null) {
          const detail = loadErr instanceof Error ? loadErr.message : String(loadErr);
          console.error("NoteRoom failed to load saved state:", detail);
          throw loadErr;
        }
      })().catch((err) => {
        this.loading = null;
        throw err;
      });
    }
    return this.loading;
  }

  private ensureSchema() {
    this.ctx.storage.sql.exec(
      "CREATE TABLE IF NOT EXISTS fugue_batches (seq INTEGER PRIMARY KEY, ops_json TEXT NOT NULL)",
    );
    this.ctx.storage.sql.exec(
      "CREATE TABLE IF NOT EXISTS replica_owners (replica_id INTEGER PRIMARY KEY, owner_email TEXT NOT NULL)",
    );
  }

  private createSyncRoom(
    roomId: string,
    batches: FugueOp[][] = [],
    owners: Array<[number, string]> = [],
  ): SyncRoom<SessionMeta> {
    return SyncRoom.fromOpBatches<SessionMeta>(batches, {
      roomId,
      maxNodes: MAX_DOC_NODES,
      maxOpsPerMessage: MAX_OPS_PER_MSG,
      canWrite: (_sid, sessionMeta) => {
        if (!sessionMeta || !this.meta || this.meta.deleted) return false;
        const role = this.meta.members[sessionMeta.email];
        return role === "owner" || role === "editor";
      },
      getOwnerId: (_sid, sessionMeta) => sessionMeta?.email,
      replicaOwners: owners,
    });
  }

  private memberList(): NoteMember[] {
    if (!this.meta) return [];
    const rank: Record<Role, number> = { owner: 0, editor: 1, viewer: 2 };
    return Object.entries(this.meta.members)
      .map(([email, role]) => ({ email, role }))
      .sort((a, b) => rank[a.role] - rank[b.role] || a.email.localeCompare(b.email));
  }

  private summaryFor(email: string): NoteSummary | null {
    if (!this.meta || this.meta.deleted) return null;
    const myRole = this.meta.members[email];
    if (!myRole) return null;
    return {
      id: this.meta.id,
      title: this.meta.title,
      myRole,
      members: this.memberList(),
      updatedAt: this.meta.updatedAt,
    };
  }

  private ownerCount(): number {
    if (!this.meta) return 0;
    return Object.values(this.meta.members).filter((r) => r === "owner").length;
  }

  private getAttachment(ws: WebSocket): SocketAttachment | null {
    try {
      const att = ws.deserializeAttachment() as Partial<SocketAttachment> | null;
      return att && typeof att.sid === "string" && typeof att.email === "string"
        ? (att as SocketAttachment)
        : null;
    } catch {
      return null;
    }
  }

  private activeSockets(exclude?: WebSocket): WebSocket[] {
    return this.ctx.getWebSockets().filter((ws) => {
      if (ws === exclude) return false;
      return ws.readyState !== WebSocket.CLOSING && ws.readyState !== WebSocket.CLOSED;
    });
  }

  private currentPeers(exclude?: WebSocket): PresencePeer[] {
    const peers: PresencePeer[] = [];
    for (const ws of this.activeSockets(exclude)) {
      const att = this.getAttachment(ws);
      if (att && this.meta && this.meta.members[att.email]) {
        peers.push({
          email: att.email,
          sessionId: att.sid,
          color: att.color,
          anchor: att.anchor,
        });
      }
    }
    return peers;
  }

  private sendWs(ws: WebSocket, msg: ServerRoomMessage) {
    try {
      ws.send(JSON.stringify(msg));
    } catch {
      try {
        ws.close(1011, "Connection interrupted");
      } catch {
        // ignore
      }
    }
  }

  private broadcastPresence(exclude?: WebSocket) {
    const sockets = this.activeSockets(exclude);
    const msg: ServerRoomMessage = { type: "presence", peers: this.currentPeers(exclude) };
    for (const ws of sockets) {
      this.sendWs(ws, msg);
    }
  }

  private broadcastMeta() {
    if (!this.meta) return;
    for (const ws of this.ctx.getWebSockets()) {
      const att = this.getAttachment(ws);
      if (!att) continue;
      const summary = this.summaryFor(att.email);
      if (summary) {
        this.sendWs(ws, { type: "meta", note: summary });
      }
    }
  }

  private async fetchWithRetry(
    stub: DurableObjectStub<UserIndex>,
    url: string,
    init?: RequestInit,
  ): Promise<Response | null> {
    for (let attempt = 0; attempt < 2; attempt++) {
      try {
        const res = await stub.fetch(url, init);
        if (res.ok) return res;
      } catch (err) {
        if (attempt === 1) {
          console.error("UserIndex sync failed after retry:", url, err);
        }
      }
    }
    return null;
  }

  private async syncUserIndexes(removedEmails: string[] = []): Promise<Record<string, number>> {
    if (!this.meta) return {};
    this.lastIndexSyncAt = Date.now();
    const revs: Record<string, number> = {};
    const tasks: Promise<unknown>[] = [];
    if (!this.meta.deleted) {
      for (const email of Object.keys(this.meta.members)) {
        const summary = this.summaryFor(email);
        if (!summary) continue;
        const stub = this.env.USER_INDEX.get(this.env.USER_INDEX.idFromName(email));
        tasks.push(
          this.fetchWithRetry(stub, "https://index/upsert", {
            method: "PUT",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(summary),
          }).then(async (res) => {
            if (!res) return;
            const data = (await res.json().catch(() => null)) as { rev?: number } | null;
            if (data && typeof data.rev === "number") revs[email] = data.rev;
          }),
        );
      }
    }
    for (const email of removedEmails) {
      const stub = this.env.USER_INDEX.get(this.env.USER_INDEX.idFromName(email));
      tasks.push(
        this.fetchWithRetry(stub, `https://index/notes/${encodeURIComponent(this.meta.id)}`, {
          method: "DELETE",
        }),
      );
    }
    await Promise.allSettled(tasks);
    return revs;
  }

  async webSocketMessage(ws: WebSocket, raw: string | ArrayBuffer) {
    if (typeof raw !== "string") return;
    const att = this.getAttachment(ws);
    if (!att) {
      try {
        ws.close(1012, "Protocol upgrade — reconnecting");
      } catch {
        // ignore
      }
      return;
    }
    try {
      await this.ensureLoaded();
    } catch {
      try {
        ws.close(1011, "Note storage error");
      } catch {
        // ignore
      }
      return;
    }
    if (!this.meta || this.meta.deleted || !this.room) {
      try {
        ws.close(1008, "Note unavailable");
      } catch {
        // ignore
      }
      return;
    }

    const myRole = this.meta.members[att.email];
    if (!myRole) {
      this.room.disconnect(att.sid);
      this.sendWs(ws, {
        type: "revoked",
        reason: "You no longer have access to this note.",
      });
      try {
        ws.close(1008, "Access revoked");
      } catch {
        // ignore
      }
      return;
    }

    // Idempotently ensure the woken hibernated socket is registered with its live role
    this.room.connect(att.sid, { email: att.email, role: myRole });

    if (raw.length > MAX_BYTES) {
      this.sendWs(ws, this.room.rejectSession(att.sid, "Message exceeds maximum payload size."));
      return;
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch {
      return;
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return;
    const msg = parsed as Record<string, unknown>;

    if (msg.type === "hello") {
      const res = await this.room.handleHelloAsync(att.sid, msg);
      if (!res.ok) return;
      const summary = this.summaryFor(att.email);
      if (!summary) return;
      this.sendWs(ws, { type: "meta", note: summary });
      this.sendWs(ws, { type: "presence", peers: this.currentPeers() });
      this.sendWs(ws, res.welcome);
      return;
    }

    if (msg.type === "cursor") {
      const anchor = parseCursorAnchor(msg.anchor);
      if (anchor) {
        ws.serializeAttachment({ ...att, anchor });
        this.broadcastPresence();
      }
      return;
    }

    if (msg.type === "ops") {
      const res = await this.room.handleOpsAsync(
        att.sid,
        msg.ops,
        (newlyApplied, { newReplicaOwners }) => {
          if (!this.meta || this.meta.deleted || !this.loaded) {
            throw new Error("Note unavailable");
          }
          this.ctx.storage.transactionSync(() => {
            this.ctx.storage.sql.exec(
              "INSERT INTO fugue_batches (ops_json) VALUES (?)",
              JSON.stringify(newlyApplied),
            );
            for (const [repId, ownerEmail] of newReplicaOwners) {
              this.ctx.storage.sql.exec(
                "INSERT OR IGNORE INTO replica_owners (replica_id, owner_email) VALUES (?, ?)",
                repId,
                ownerEmail,
              );
            }
          });
        },
      );

      if (!res.ok) {
        if (res.rejected) {
          this.sendWs(ws, res.rejected);
        } else if (res.shouldCloseSocket) {
          if (res.saveError) {
            console.error("NoteRoom failed to persist batch:", res.saveError);
          }
          this.sendWs(ws, {
            type: "error",
            message: "Could not save edits — reconnecting…",
          });
          try {
            ws.close(1011, "save failed");
          } catch {
            // ignore
          }
        }
        return;
      }

      this.sendWs(ws, res.ack);

      if (res.broadcast) {
        for (const peerWs of this.activeSockets(ws)) {
          const peerAtt = this.getAttachment(peerWs);
          if (peerAtt && this.meta && this.meta.members[peerAtt.email]) {
            this.sendWs(peerWs, res.broadcast);
          }
        }
      }

      if (res.persistedOps.length > 0 && this.meta && !this.meta.deleted) {
        const now = Date.now();
        this.meta.updatedAt = now;
        try {
          await this.ctx.storage.put("meta", this.meta);
        } catch (err) {
          console.error("NoteRoom failed to update meta.updatedAt:", err);
        }
        if (now - this.lastIndexSyncAt >= 5_000) {
          this.ctx.waitUntil(this.syncUserIndexes());
        }
      }
      return;
    }
  }

  webSocketClose(ws: WebSocket, code: number) {
    const att = this.getAttachment(ws);
    if (att) this.room?.disconnect(att.sid);
    try {
      ws.close(code === 1006 ? 1000 : code, "");
    } catch {
      // ignore
    }
    this.broadcastPresence(ws);
  }

  webSocketError(ws: WebSocket) {
    const att = this.getAttachment(ws);
    if (att) this.room?.disconnect(att.sid);
    try {
      ws.close(1011, "Connection interrupted");
    } catch {
      // ignore
    }
    this.broadcastPresence(ws);
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const viewerEmail = (request.headers.get("X-Viewer-Email") || "").trim().toLowerCase();

    try {
      await this.ensureLoaded();
    } catch {
      return json({ error: "Failed to load note state from durable storage." }, 500);
    }

    // ── WebSocket Upgrade (zero storage writes; SyncClient brings its own 52-bit replicaId) ──
    if (request.headers.get("Upgrade")?.toLowerCase() === "websocket") {
      const role = this.meta && !this.meta.deleted ? this.meta.members[viewerEmail] : undefined;
      if (!viewerEmail || !role || !this.room) {
        return json({ error: "Access denied." }, 403);
      }
      if (this.ctx.getWebSockets().length >= 128) {
        return json({ error: "Too many collaborators connected." }, 429);
      }

      const sid = randomHex(12);
      const pair = new WebSocketPair();
      const [client, server] = Object.values(pair);
      this.ctx.acceptWebSocket(server);
      const attachment: SocketAttachment = {
        sid,
        email: viewerEmail,
        color: colorForEmail(viewerEmail),
      };
      server.serializeAttachment(attachment);
      this.room.connect(sid, { email: viewerEmail, role });
      this.broadcastPresence();
      return new Response(null, { status: 101, webSocket: client });
    }

    const raw =
      request.method === "POST" || request.method === "PATCH" || request.method === "PUT"
        ? await request.text()
        : "";
    if (raw.length > MAX_BYTES) return json({ error: "Payload too large." }, 413);
    let body: Record<string, unknown> = {};
    if (raw) {
      try {
        const parsed = JSON.parse(raw) as unknown;
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
          return json({ error: "Invalid JSON object." }, 400);
        }
        body = parsed as Record<string, unknown>;
      } catch {
        return json({ error: "Invalid JSON." }, 400);
      }
    }

    // ── Create Note ──────────────────────────────────────────────
    if (request.method === "POST" && url.pathname === "/init") {
      if (!viewerEmail) return json({ error: "Authentication required." }, 401);
      const noteId = typeof body.id === "string" && body.id ? body.id : randomId("n");
      const title = typeof body.title === "string" ? body.title.slice(0, 200) : "Untitled";
      await this.ctx.blockConcurrencyWhile(async () => {
        if (this.meta && !this.meta.deleted) return;
        this.ensureSchema();
        this.ctx.storage.transactionSync(() => {
          this.ctx.storage.sql.exec("DELETE FROM fugue_batches");
          this.ctx.storage.sql.exec("DELETE FROM replica_owners");
        });
        this.meta = {
          id: noteId,
          title: title || "Untitled",
          members: { [viewerEmail]: "owner" },
          updatedAt: Date.now(),
          deleted: false,
        };
        this.room = this.createSyncRoom(noteId);
        await this.ctx.storage.put("meta", this.meta);
      });
      const revs = await this.syncUserIndexes();
      const summary = this.summaryFor(viewerEmail);
      return json(
        summary && typeof revs[viewerEmail] === "number"
          ? { ...summary, indexRev: revs[viewerEmail] }
          : summary,
        201,
      );
    }

    if (!this.meta || this.meta.deleted || !this.room) {
      return json({ error: "Note not found." }, 404);
    }

    const myRole = this.meta.members[viewerEmail];
    if (!myRole) {
      return json({ error: "Access denied." }, 403);
    }

    // ── Read Note Metadata + Snapshot ────────────────────────────
    if (request.method === "GET" && url.pathname === "/state") {
      return json({
        note: this.summaryFor(viewerEmail),
        text: this.room.getText(),
        syncState: this.room.getDoc().getSyncState(),
        ops: this.room.getOpLog(),
      });
    }

    // ── Rename Note (owner / editor) ─────────────────────────────
    if (request.method === "PATCH" && url.pathname === "/title") {
      if (myRole !== "owner" && myRole !== "editor") {
        return json({ error: "Only owners and editors can rename this note." }, 403);
      }
      const title = typeof body.title === "string" ? body.title.slice(0, 200) : "";
      await this.ctx.blockConcurrencyWhile(async () => {
        if (!this.meta) return;
        this.meta.title = title;
        this.meta.updatedAt = Date.now();
        await this.ctx.storage.put("meta", this.meta);
      });
      this.broadcastMeta();
      await this.syncUserIndexes();
      return json(this.summaryFor(viewerEmail));
    }

    // ── Invite / Update Member Role (owner only) ─────────────────
    if (request.method === "POST" && url.pathname === "/members") {
      if (myRole !== "owner") {
        return json({ error: "Only note owners can manage sharing." }, 403);
      }
      const targetEmail = normalizeEmail(body.email);
      const role = parseRole(body.role);
      if (!targetEmail || !role) {
        return json({ error: "Valid email and role (owner, editor, viewer) required." }, 400);
      }
      if (
        this.meta.members[targetEmail] === "owner" &&
        role !== "owner" &&
        this.ownerCount() <= 1
      ) {
        return json({ error: "Cannot demote the last owner of a note." }, 400);
      }
      await this.ctx.blockConcurrencyWhile(async () => {
        if (!this.meta) return;
        this.meta.members[targetEmail] = role;
        this.meta.updatedAt = Date.now();
        await this.ctx.storage.put("meta", this.meta);
      });
      for (const ws of this.ctx.getWebSockets()) {
        const att = this.getAttachment(ws);
        if (att && att.email === targetEmail) {
          this.room.updateSessionMeta(att.sid, { email: targetEmail, role });
        }
      }
      this.broadcastMeta();
      await this.syncUserIndexes();
      return json(this.summaryFor(viewerEmail));
    }

    // ── Revoke Member (owner only) ───────────────────────────────
    if (request.method === "DELETE" && url.pathname.startsWith("/members/")) {
      if (myRole !== "owner") {
        return json({ error: "Only note owners can remove collaborators." }, 403);
      }
      const decodedEmail = safeDecodeURIComponent(url.pathname.slice("/members/".length));
      if (decodedEmail === null) return json({ error: "Invalid URL encoding." }, 400);
      const targetEmail = normalizeEmail(decodedEmail);
      if (!targetEmail || !(targetEmail in this.meta.members)) {
        return json({ error: "Collaborator not found." }, 404);
      }
      if (this.meta.members[targetEmail] === "owner" && this.ownerCount() <= 1) {
        return json({ error: "Cannot remove the last owner of a note." }, 400);
      }
      await this.ctx.blockConcurrencyWhile(async () => {
        if (!this.meta) return;
        delete this.meta.members[targetEmail];
        this.meta.updatedAt = Date.now();
        await this.ctx.storage.put("meta", this.meta);
      });
      for (const ws of this.ctx.getWebSockets()) {
        const att = this.getAttachment(ws);
        if (att && att.email === targetEmail) {
          this.room.disconnect(att.sid);
          this.sendWs(ws, {
            type: "revoked",
            reason: "Your access to this note was revoked.",
          });
          try {
            ws.close(1008, "Access revoked");
          } catch {
            // ignore
          }
        }
      }
      this.broadcastMeta();
      this.broadcastPresence();
      await this.syncUserIndexes([targetEmail]);
      return json({
        ok: true,
        note: this.summaryFor(viewerEmail),
      });
    }

    // ── Delete Note (owner only) ─────────────────────────────────
    if (request.method === "DELETE" && url.pathname === "/delete") {
      if (myRole !== "owner") {
        return json({ error: "Only note owners can delete this note." }, 403);
      }
      const allMembers = Object.keys(this.meta.members);
      const deletedId = this.meta.id;
      await this.ctx.blockConcurrencyWhile(async () => {
        if (!this.meta) return;
        this.meta.deleted = true;
        this.meta.members = {};
        this.ctx.storage.transactionSync(() => {
          this.ctx.storage.sql.exec("DELETE FROM fugue_batches");
          this.ctx.storage.sql.exec("DELETE FROM replica_owners");
        });
        await this.ctx.storage.delete("doc");
        await this.ctx.storage.put("meta", this.meta);
        this.room = null;
      });
      for (const ws of this.ctx.getWebSockets()) {
        this.sendWs(ws, { type: "deleted", noteId: deletedId });
        try {
          ws.close(1000, "Note deleted");
        } catch {
          // ignore
        }
      }
      await this.syncUserIndexes(allMembers);
      return json({ ok: true });
    }

    return json({ error: "Not found." }, 404);
  }
}

// ── Worker HTTP & WebSocket Router ──────────────────────────────────────────

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);

    if (!url.pathname.startsWith("/api/")) {
      return env.ASSETS.fetch(request);
    }

    // ── Auth Routes (Server-side salted single-use OTP + per-IP & per-email rate limits) ──
    if (request.method === "GET" && url.pathname === "/api/auth/me") {
      const email = await verifiedSessionEmail(request, env);
      return json({ email, authMode: emailAuthMode(request, env) });
    }

    if (request.method === "POST" && url.pathname === "/api/auth/start") {
      const secret = signingSecret(request, env);
      const provider = emailAuthProvider(request, env);
      if (!secret || provider === "unconfigured") {
        return json({ error: "Email sign-in is not configured on this server." }, 503);
      }

      let body: Record<string, unknown> = {};
      try {
        body = (await request.json()) as Record<string, unknown>;
      } catch {
        return json({ error: "Invalid JSON." }, 400);
      }
      const email = normalizeEmail(body.email);
      if (!email) return json({ error: "Please enter a valid email address." }, 400);

      // 1. Check per-IP rate limit BEFORE sending any email (Stytch or Resend)
      const ipKey = await digestHex(clientIp(request));
      const ipStub = env.USER_INDEX.get(env.USER_INDEX.idFromName(`ip:${ipKey}`));
      const ipRateRes = await ipStub.fetch("https://index/auth/rate-ip", { method: "POST" });
      if (!ipRateRes.ok) {
        const errData = (await ipRateRes.json().catch(() => ({}))) as { error?: string };
        return json({ error: errData.error || "Too many requests." }, ipRateRes.status);
      }

      // 2. Check (ip, email) + per-email rate limits BEFORE calling Stytch/Resend
      const userStub = env.USER_INDEX.get(env.USER_INDEX.idFromName(email));
      const reserveRes = await userStub.fetch("https://index/auth/reserve", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ipKey }),
      });
      if (!reserveRes.ok) {
        const errData = (await reserveRes.json().catch(() => ({}))) as { error?: string };
        return json({ error: errData.error || "Too many requests." }, reserveRes.status);
      }

      // 3. Send email (Stytch/Resend) only AFTER passing all rate limits
      let code: string | undefined;
      let methodId: string | undefined;
      if (provider === "stytch") {
        try {
          ({ methodId } = await sendEmailOtp(env, email));
        } catch (err) {
          return json({ error: err instanceof Error ? err.message : "Failed to send code." }, 502);
        }
      } else {
        code = randomSixDigitCode();
        if (provider === "resend") {
          try {
            await sendResendOtp(env, email, code);
          } catch (err) {
            return json({ error: err instanceof Error ? err.message : "Failed to send code." }, 502);
          }
        }
      }

      // 4. Persist salted challenge server-side
      const chRes = await userStub.fetch("https://index/auth/challenge", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email, provider, code, methodId }),
      });
      if (!chRes.ok) {
        const errData = (await chRes.json().catch(() => ({}))) as { error?: string };
        return json({ error: errData.error || "Could not create challenge." }, chRes.status);
      }
      const { challengeId } = (await chRes.json()) as { challengeId: string };

      // Cookie carries ONLY an opaque server-side challengeId — NEVER a code or hash!
      const token = await signToken({ k: "otp", email, challengeId }, secret, OTP_TTL_SECONDS);
      return json(
        provider === "development"
          ? { ok: true, mode: "development", devCode: code }
          : { ok: true, mode: "email" },
        200,
        [serializeCookie(request, "otp", token, OTP_TTL_SECONDS)],
      );
    }

    if (request.method === "POST" && url.pathname === "/api/auth/verify") {
      const secret = signingSecret(request, env);
      if (!secret) return json({ error: "Auth not configured." }, 503);
      const otpCookie = readCookie(request, "otp");
      if (!otpCookie) return json({ error: "Please request a verification code first." }, 401);

      const challenge = await verifyToken(otpCookie, secret);
      if (
        !challenge ||
        challenge.k !== "otp" ||
        typeof challenge.email !== "string" ||
        typeof challenge.challengeId !== "string"
      ) {
        return json({ error: "Verification code expired. Please request a new one." }, 401);
      }

      let body: Record<string, unknown> = {};
      try {
        body = (await request.json()) as Record<string, unknown>;
      } catch {
        return json({ error: "Invalid JSON." }, 400);
      }
      const code = typeof body.code === "string" ? body.code.trim() : "";
      if (!/^\d{6}$/.test(code)) {
        return json({ error: "Enter the 6-digit verification code." }, 400);
      }

      const email = challenge.email.trim().toLowerCase();
      const userStub = env.USER_INDEX.get(env.USER_INDEX.idFromName(email));
      const verifyRes = await userStub.fetch("https://index/auth/verify", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ challengeId: challenge.challengeId, email, code }),
      });

      if (!verifyRes.ok) {
        const errData = (await verifyRes.json().catch(() => ({}))) as { error?: string };
        return json(
          { error: errData.error || "Invalid verification code." },
          verifyRes.status,
          verifyRes.status === 429 ? [serializeCookie(request, "otp", "", 0)] : [],
        );
      }

      const sessionToken = await signToken({ k: "session", email }, secret, SESSION_TTL_SECONDS);
      return json({ ok: true, email }, 200, [
        serializeCookie(request, "session", sessionToken, SESSION_TTL_SECONDS),
        serializeCookie(request, "otp", "", 0),
      ]);
    }

    if (request.method === "POST" && url.pathname === "/api/auth/logout") {
      return json({ ok: true }, 200, [
        serializeCookie(request, "session", "", 0),
        serializeCookie(request, "otp", "", 0),
      ]);
    }

    // ── Authenticated API & WebSockets ───────────────────────────
    const viewerEmail = await verifiedSessionEmail(request, env);
    if (!viewerEmail) {
      return json({ error: "Sign in with your email first." }, 401);
    }

    // Live per-user sidebar WebSocket
    if (url.pathname === "/api/index/ws") {
      const stub = env.USER_INDEX.get(env.USER_INDEX.idFromName(viewerEmail));
      const wsHeaders = new Headers(request.headers);
      wsHeaders.set("X-Viewer-Email", viewerEmail);
      return stub.fetch(new Request("https://index/ws", { headers: wsHeaders }));
    }

    // List notes
    if (request.method === "GET" && url.pathname === "/api/notes") {
      const stub = env.USER_INDEX.get(env.USER_INDEX.idFromName(viewerEmail));
      return stub.fetch("https://index/notes", {
        headers: { "X-Viewer-Email": viewerEmail },
      });
    }

    // Create note
    if (request.method === "POST" && url.pathname === "/api/notes") {
      let body: Record<string, unknown> = {};
      try {
        body = (await request.json()) as Record<string, unknown>;
      } catch {
        // default empty
      }
      const noteId = randomId("n");
      const stub = env.NOTE_ROOMS.get(env.NOTE_ROOMS.idFromName(noteId));
      return stub.fetch("https://room/init", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Viewer-Email": viewerEmail,
        },
        body: JSON.stringify({ id: noteId, title: body.title ?? "Untitled" }),
      });
    }

    // Note-scoped routes: /api/notes/:id[/...]
    const noteMatch = /^\/api\/notes\/([^/]+)(\/.*)?$/.exec(url.pathname);
    if (noteMatch) {
      const noteId = safeDecodeURIComponent(noteMatch[1]);
      if (noteId === null || noteId.length === 0) {
        return json({ error: "Invalid note ID encoding." }, 400);
      }
      const subpath = noteMatch[2] || "";
      const stub = env.NOTE_ROOMS.get(env.NOTE_ROOMS.idFromName(noteId));

      // Live NoteRoom WebSocket
      if (subpath === "/ws") {
        const wsHeaders = new Headers(request.headers);
        wsHeaders.set("X-Viewer-Email", viewerEmail);
        return stub.fetch(new Request("https://room/ws", { headers: wsHeaders }));
      }

      if (request.method === "GET" && subpath === "") {
        return stub.fetch("https://room/state", {
          headers: { "X-Viewer-Email": viewerEmail },
        });
      }

      if (request.method === "PATCH" && subpath === "") {
        return stub.fetch("https://room/title", {
          method: "PATCH",
          headers: {
            "Content-Type": "application/json",
            "X-Viewer-Email": viewerEmail,
          },
          body: await request.text(),
        });
      }

      if (request.method === "DELETE" && subpath === "") {
        return stub.fetch("https://room/delete", {
          method: "DELETE",
          headers: { "X-Viewer-Email": viewerEmail },
        });
      }

      if (request.method === "POST" && subpath === "/members") {
        return stub.fetch("https://room/members", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-Viewer-Email": viewerEmail,
          },
          body: await request.text(),
        });
      }

      const memberDel = /^\/members\/([^/]+)$/.exec(subpath);
      if (request.method === "DELETE" && memberDel) {
        if (safeDecodeURIComponent(memberDel[1]) === null) {
          return json({ error: "Invalid member email encoding." }, 400);
        }
        return stub.fetch(`https://room/members/${memberDel[1]}`, {
          method: "DELETE",
          headers: { "X-Viewer-Email": viewerEmail },
        });
      }
    }

    return json({ error: "Not found." }, 404);
  },
};
