import { DurableObject } from "cloudflare:workers";
import { FugueDoc, type CursorAnchor, type FugueOp, type SyncState } from "fugue-lemmascript";
import {
  colorForEmail,
  isValidEmail,
  type ClientRoomMessage,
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

const MAX_BYTES = 512_000;
const MAX_OPS_PER_MSG = 4_000;
const OTP_TTL_SECONDS = 10 * 60;
const SESSION_TTL_SECONDS = 30 * 24 * 60 * 60;
const DEV_FALLBACK_SECRET = "chorus-local-dev-secret-not-for-production";

const encoder = new TextEncoder();

// ── HTTP & Crypto Helpers ───────────────────────────────────────────────────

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

async function digest(value: string): Promise<string> {
  const hash = await crypto.subtle.digest("SHA-256", encoder.encode(value));
  return Array.from(new Uint8Array(hash), (b) => b.toString(16).padStart(2, "0")).join("");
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

function isValidFugueId(x: unknown): x is { replica: number; counter: number } {
  if (!x || typeof x !== "object") return false;
  const o = x as Record<string, unknown>;
  return (
    typeof o.replica === "number" &&
    Number.isInteger(o.replica) &&
    o.replica >= 0 &&
    typeof o.counter === "number" &&
    Number.isInteger(o.counter) &&
    o.counter >= 0
  );
}

function isValidFugueOp(x: unknown): x is FugueOp {
  if (!x || typeof x !== "object") return false;
  const o = x as Record<string, unknown>;
  if (o.tag === "insert") {
    return (
      isValidFugueId(o.id) &&
      o.id.replica > 0 &&
      o.id.counter > 0 &&
      isValidFugueId(o.parent) &&
      (o.side === "left" || o.side === "right") &&
      typeof o.value === "string" &&
      o.value.length === 1
    );
  }
  if (o.tag === "delete") {
    return isValidFugueId(o.target) && o.target.replica > 0 && o.target.counter > 0;
  }
  return false;
}

function isValidSyncState(x: unknown): x is SyncState {
  if (!x || typeof x !== "object") return false;
  const o = x as Record<string, unknown>;
  return (
    Boolean(o.vv) &&
    typeof o.vv === "object" &&
    Array.isArray(o.dots) &&
    Array.isArray(o.deleted)
  );
}

function isValidAnchor(x: unknown): x is CursorAnchor {
  if (!x || typeof x !== "object") return false;
  const o = x as Record<string, unknown>;
  return isValidFugueId(o.id) && (o.bias === "left" || o.bias === "right");
}

// ── Durable Object 1: UserIndex (per-email live sidebar index) ──────────────

export class UserIndex extends DurableObject<Env> {
  private notes: Record<string, NoteSummary> = {};

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    ctx.blockConcurrencyWhile(async () => {
      const saved = await ctx.storage.get<Record<string, NoteSummary>>("notes");
      if (saved) this.notes = saved;
    });
  }

  private sortedNotes(): NoteSummary[] {
    return Object.values(this.notes).sort((a, b) => b.updatedAt - a.updatedAt);
  }

  private broadcastNotes() {
    const payload = JSON.stringify({ type: "notes", notes: this.sortedNotes() });
    for (const ws of this.ctx.getWebSockets()) {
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
      const pair = new WebSocketPair();
      const [client, server] = Object.values(pair);
      this.ctx.acceptWebSocket(server);
      try {
        server.send(JSON.stringify({ type: "notes", notes: this.sortedNotes() }));
      } catch {
        // ignore
      }
      return new Response(null, { status: 101, webSocket: client });
    }

    if (request.method === "GET" && url.pathname === "/notes") {
      return json({ notes: this.sortedNotes() });
    }

    if (request.method === "PUT" && url.pathname === "/upsert") {
      const summary = (await request.json()) as NoteSummary;
      await this.ctx.blockConcurrencyWhile(async () => {
        this.notes[summary.id] = summary;
        await this.ctx.storage.put("notes", this.notes);
      });
      this.broadcastNotes();
      return json({ ok: true });
    }

    if (request.method === "DELETE" && url.pathname.startsWith("/notes/")) {
      const noteId = decodeURIComponent(url.pathname.slice("/notes/".length));
      await this.ctx.blockConcurrencyWhile(async () => {
        if (noteId in this.notes) {
          delete this.notes[noteId];
          await this.ctx.storage.put("notes", this.notes);
        }
      });
      this.broadcastNotes();
      return json({ ok: true });
    }

    return json({ error: "Not found" }, 404);
  }
}

// ── Durable Object 2: NoteRoom (per-note Fugue CRDT + Hibernatable WS) ──────

interface NoteMeta {
  id: string;
  title: string;
  members: Record<string, Role>;
  nextReplicaId: number;
  minReplicaByEmail?: Record<string, number>;
  updatedAt: number;
  deleted: boolean;
}

interface SocketAttachment {
  email: string;
  replicaId: number;
  color: string;
  anchor?: CursorAnchor;
}

export class NoteRoom extends DurableObject<Env> {
  private meta: NoteMeta | null = null;
  private doc: FugueDoc = new FugueDoc(1);

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    ctx.blockConcurrencyWhile(async () => {
      const savedMeta = await ctx.storage.get<NoteMeta>("meta");
      const savedDoc = await ctx.storage.get<string>("doc");
      if (savedMeta) this.meta = savedMeta;
      if (savedDoc) {
        try {
          this.doc = FugueDoc.load(savedDoc, 1);
        } catch {
          this.doc = new FugueDoc(1);
        }
      }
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
      const att = ws.deserializeAttachment() as SocketAttachment | null;
      return att && typeof att.email === "string" ? att : null;
    } catch {
      return null;
    }
  }

  private currentPeers(): PresencePeer[] {
    const peers: PresencePeer[] = [];
    for (const ws of this.ctx.getWebSockets()) {
      const att = this.getAttachment(ws);
      if (att && this.meta && this.meta.members[att.email]) {
        peers.push({
          email: att.email,
          replicaId: att.replicaId,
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

  private broadcastPresence() {
    const msg: ServerRoomMessage = { type: "presence", peers: this.currentPeers() };
    for (const ws of this.ctx.getWebSockets()) {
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

  private async syncUserIndexes(removedEmails: string[] = []) {
    if (!this.meta) return;
    const tasks: Promise<unknown>[] = [];
    if (!this.meta.deleted) {
      for (const email of Object.keys(this.meta.members)) {
        const summary = this.summaryFor(email);
        if (!summary) continue;
        const stub = this.env.USER_INDEX.get(this.env.USER_INDEX.idFromName(email));
        tasks.push(
          stub.fetch("https://index/upsert", {
            method: "PUT",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(summary),
          }),
        );
      }
    }
    for (const email of removedEmails) {
      const stub = this.env.USER_INDEX.get(this.env.USER_INDEX.idFromName(email));
      tasks.push(
        stub.fetch(`https://index/notes/${encodeURIComponent(this.meta.id)}`, {
          method: "DELETE",
        }),
      );
    }
    await Promise.allSettled(tasks);
  }

  private async persist() {
    if (!this.meta) return;
    await this.ctx.storage.put({
      meta: this.meta,
      doc: this.doc.save(),
    });
  }

  async webSocketMessage(ws: WebSocket, raw: string | ArrayBuffer) {
    if (typeof raw !== "string" || raw.length > MAX_BYTES) return;
    const att = this.getAttachment(ws);
    if (!att || !this.meta || this.meta.deleted) {
      try {
        ws.close(1008, "Note unavailable");
      } catch {
        // ignore
      }
      return;
    }

    let msg: ClientRoomMessage;
    try {
      msg = JSON.parse(raw) as ClientRoomMessage;
    } catch {
      return;
    }

    const myRole = this.meta.members[att.email];
    if (!myRole) {
      this.sendWs(ws, {
        type: "rejected",
        reason: "You no longer have access to this note.",
        myRole: null,
        fullOps: [],
      });
      try {
        ws.close(1008, "Access revoked");
      } catch {
        // ignore
      }
      return;
    }

    if (msg.type === "sync" && isValidSyncState(msg.syncState)) {
      const summary = this.summaryFor(att.email);
      if (!summary) return;
      const delta = this.doc.exportDelta(msg.syncState);
      const serverSyncState = this.doc.getSyncState();
      this.sendWs(ws, {
        type: "welcome",
        replicaId: att.replicaId,
        note: summary,
        serverSyncState,
        delta,
        peers: this.currentPeers(),
      });
      return;
    }

    if (msg.type === "cursor" && isValidAnchor(msg.anchor)) {
      ws.serializeAttachment({ ...att, anchor: msg.anchor });
      this.broadcastPresence();
      return;
    }

    if (msg.type === "ops" && Array.isArray(msg.ops)) {
      if (myRole !== "owner" && myRole !== "editor") {
        this.sendWs(ws, {
          type: "rejected",
          reason: "View-only access — your edit could not be saved.",
          myRole,
          fullOps: this.doc.getOpLog(),
        });
        return;
      }

      if (msg.ops.length === 0 || msg.ops.length > MAX_OPS_PER_MSG) return;
      const validOps: FugueOp[] = [];
      for (const op of msg.ops) {
        if (!isValidFugueOp(op)) {
          this.sendWs(ws, {
            type: "rejected",
            reason: "Invalid CRDT operation.",
            myRole,
            fullOps: this.doc.getOpLog(),
          });
          return;
        }
        validOps.push(op);
      }

      await this.ctx.blockConcurrencyWhile(async () => {
        if (!this.meta || this.meta.deleted) return;
        this.doc.applyRemoteOps(validOps);
        this.meta.updatedAt = Date.now();
        await this.persist();
      });

      const broadcast: ServerRoomMessage = {
        type: "ops",
        ops: validOps,
        fromEmail: att.email,
        fromReplicaId: att.replicaId,
      };
      for (const peerWs of this.ctx.getWebSockets()) {
        if (peerWs === ws) continue;
        const peerAtt = this.getAttachment(peerWs);
        if (peerAtt && this.meta.members[peerAtt.email]) {
          this.sendWs(peerWs, broadcast);
        }
      }
      return;
    }
  }

  webSocketClose(ws: WebSocket, code: number) {
    try {
      ws.close(code === 1006 ? 1000 : code, "");
    } catch {
      // ignore
    }
    this.broadcastPresence();
  }

  webSocketError(ws: WebSocket) {
    try {
      ws.close(1011, "Connection interrupted");
    } catch {
      // ignore
    }
    this.broadcastPresence();
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const viewerEmail = (request.headers.get("X-Viewer-Email") || "").trim().toLowerCase();

    // ── WebSocket Upgrade ────────────────────────────────────────
    if (request.headers.get("Upgrade")?.toLowerCase() === "websocket") {
      if (!viewerEmail || !this.meta || this.meta.deleted || !this.meta.members[viewerEmail]) {
        return json({ error: "Access denied." }, 403);
      }
      if (this.ctx.getWebSockets().length >= 128) {
        return json({ error: "Too many collaborators connected." }, 429);
      }

      let replicaId = 0;
      const requested = Number(url.searchParams.get("replicaId") || "0");
      await this.ctx.blockConcurrencyWhile(async () => {
        if (!this.meta) return;
        const minAllowed = this.meta.minReplicaByEmail?.[viewerEmail] ?? 2;
        if (
          Number.isInteger(requested) &&
          requested >= minAllowed &&
          requested < this.meta.nextReplicaId
        ) {
          replicaId = requested;
        } else {
          replicaId = this.meta.nextReplicaId;
          this.meta.nextReplicaId += 1;
          await this.ctx.storage.put("meta", this.meta);
        }
      });

      const pair = new WebSocketPair();
      const [client, server] = Object.values(pair);
      this.ctx.acceptWebSocket(server);
      const attachment: SocketAttachment = {
        email: viewerEmail,
        replicaId,
        color: colorForEmail(viewerEmail),
      };
      server.serializeAttachment(attachment);
      this.broadcastPresence();
      return new Response(null, { status: 101, webSocket: client });
    }

    const raw =
      request.method === "POST" || request.method === "PATCH" || request.method === "PUT"
        ? await request.text()
        : "";
    if (raw.length > MAX_BYTES) return json({ error: "Payload too large." }, 413);
    const body = raw ? (JSON.parse(raw) as Record<string, unknown>) : {};

    // ── Create Note ──────────────────────────────────────────────
    if (request.method === "POST" && url.pathname === "/init") {
      if (!viewerEmail) return json({ error: "Authentication required." }, 401);
      const noteId = typeof body.id === "string" && body.id ? body.id : randomId("n");
      const title = typeof body.title === "string" ? body.title.slice(0, 200) : "Untitled";
      await this.ctx.blockConcurrencyWhile(async () => {
        if (this.meta && !this.meta.deleted) return;
        this.meta = {
          id: noteId,
          title: title || "Untitled",
          members: { [viewerEmail]: "owner" },
          nextReplicaId: 2,
          updatedAt: Date.now(),
          deleted: false,
        };
        this.doc = new FugueDoc(1);
        await this.persist();
      });
      await this.syncUserIndexes();
      return json(this.summaryFor(viewerEmail), 201);
    }

    if (!this.meta || this.meta.deleted) {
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
        text: this.doc.toString(),
        syncState: this.doc.getSyncState(),
        ops: this.doc.getOpLog(),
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
      this.broadcastMeta();
      await this.syncUserIndexes();
      return json(this.summaryFor(viewerEmail));
    }

    // ── Revoke Member (owner only) ───────────────────────────────
    if (request.method === "DELETE" && url.pathname.startsWith("/members/")) {
      if (myRole !== "owner") {
        return json({ error: "Only note owners can remove collaborators." }, 403);
      }
      const targetEmail = normalizeEmail(decodeURIComponent(url.pathname.slice("/members/".length)));
      if (!targetEmail || !(targetEmail in this.meta.members)) {
        return json({ error: "Collaborator not found." }, 404);
      }
      if (this.meta.members[targetEmail] === "owner" && this.ownerCount() <= 1) {
        return json({ error: "Cannot remove the last owner of a note." }, 400);
      }
      await this.ctx.blockConcurrencyWhile(async () => {
        if (!this.meta) return;
        delete this.meta.members[targetEmail];
        // Burn all prior replica IDs for this user so re-inviting never causes CRDT ID collision
        this.meta.minReplicaByEmail = {
          ...(this.meta.minReplicaByEmail ?? {}),
          [targetEmail]: this.meta.nextReplicaId,
        };
        this.meta.updatedAt = Date.now();
        await this.ctx.storage.put("meta", this.meta);
      });
      // Immediately disconnect revoked user's sockets in this room
      for (const ws of this.ctx.getWebSockets()) {
        const att = this.getAttachment(ws);
        if (att && att.email === targetEmail) {
          this.sendWs(ws, {
            type: "rejected",
            reason: "Your access to this note was revoked.",
            myRole: null,
            fullOps: [],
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
        await this.ctx.storage.put("meta", this.meta);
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

    // ── Auth Routes ──────────────────────────────────────────────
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

      if (provider === "stytch") {
        try {
          const { methodId } = await sendEmailOtp(env, email);
          const token = await signToken(
            { k: "otp", email, provider: "stytch", methodId },
            secret,
            OTP_TTL_SECONDS,
          );
          return json({ ok: true, mode: "email" }, 200, [
            serializeCookie(request, "otp", token, OTP_TTL_SECONDS),
          ]);
        } catch (err) {
          return json({ error: err instanceof Error ? err.message : "Failed to send code." }, 502);
        }
      }

      const code = randomSixDigitCode();
      if (provider === "resend") {
        try {
          await sendResendOtp(env, email, code);
        } catch (err) {
          return json({ error: err instanceof Error ? err.message : "Failed to send code." }, 502);
        }
      }

      const codeHash = await digest(`${email}:${code}`);
      const token = await signToken(
        { k: "otp", email, provider, codeHash },
        secret,
        OTP_TTL_SECONDS,
      );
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
      if (!challenge || challenge.k !== "otp" || typeof challenge.email !== "string") {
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
      if (challenge.provider === "stytch") {
        const verified = await authenticateEmailOtp(
          env,
          String(challenge.methodId || ""),
          code,
          email,
        );
        if (!verified) return json({ error: "Invalid verification code." }, 401);
      } else {
        const expectedHash = await digest(`${email}:${code}`);
        if (expectedHash !== challenge.codeHash) {
          return json({ error: "Invalid verification code." }, 401);
        }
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
      return stub.fetch(request);
    }

    // List notes
    if (request.method === "GET" && url.pathname === "/api/notes") {
      const stub = env.USER_INDEX.get(env.USER_INDEX.idFromName(viewerEmail));
      return stub.fetch("https://index/notes");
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
      const noteId = decodeURIComponent(noteMatch[1]);
      const subpath = noteMatch[2] || "";
      const stub = env.NOTE_ROOMS.get(env.NOTE_ROOMS.idFromName(noteId));

      // Live NoteRoom WebSocket
      if (subpath === "/ws") {
        const wsHeaders = new Headers(request.headers);
        wsHeaders.set("X-Viewer-Email", viewerEmail);
        const wsUrl = new URL("https://room/ws");
        wsUrl.search = url.search;
        return stub.fetch(new Request(wsUrl.toString(), { headers: wsHeaders }));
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
        return stub.fetch(`https://room/members/${memberDel[1]}`, {
          method: "DELETE",
          headers: { "X-Viewer-Email": viewerEmail },
        });
      }
    }

    return json({ error: "Not found." }, 404);
  },
};
