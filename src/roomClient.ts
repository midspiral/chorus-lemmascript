/**
 * `RoomClient` — Shared Fugue CRDT WebSocket Sync Controller.
 *
 * Used directly by BOTH `src/App.tsx` AND `test/mbt.ts`:
 *   - NEVER persists or restores a `replicaId` across storage loads / cloned tabs.
 *     Every WebSocket connection obtains a strictly fresh monotonic `replicaId`
 *     from `NoteRoom`, structurally preserving Fugue's `PairwiseCompatible`.
 *   - Tracks `committedOps` (server-acknowledged) separately from `unsyncedOps`
 *     (every locally authored op, including in-flight ops sent while connected).
 *   - Persists an `ownerTabId` so live duplicate tabs using Web Locks can drop
 *     the original tab's unsynced copy without losing drafts on same-tab reload.
 *   - On `welcome`, remaps any unacknowledged `unsyncedOps` directly at the CRDT
 *     op level (remapping IDs, parents, delete targets, active `CursorAnchor`s,
 *     and local undo/redo history onto `msg.replicaId` without index shifting).
 *   - On `rejected`, rebuilds strictly from `fullOps`, clears `assignedReplicaId`,
 *     and disconnects so the client reconnects with a fresh replica ID.
 */

import {
  applyTextDiff,
  binaryFindNode,
  FugueDoc,
  type CursorAnchor,
  type FugueId,
  type FugueOp,
  type SyncState,
} from "fugue-lemmascript";
import { fugueOpKey, type Role, type ServerRoomMessage } from "./protocol";

const PROVISIONAL_REPLICA_ID = 999_999_999;

export const OPS_CHUNK_SIZE = 1_000;

export function chunkOps(ops: FugueOp[], chunkSize = OPS_CHUNK_SIZE): FugueOp[][] {
  if (ops.length === 0) return [];
  const size = Math.max(1, chunkSize);
  const chunks: FugueOp[][] = [];
  for (let i = 0; i < ops.length; i += size) {
    chunks.push(ops.slice(i, i + size));
  }
  return chunks;
}

interface SerializedRoomClient {
  version: 3;
  ownerTabId?: string;
  committedOps: FugueOp[];
  unsyncedOps: FugueOp[];
}

interface UndoUnit {
  id: FugueId;
  value: string;
}

interface RoomUndoEntry {
  deleted: UndoUnit[];
  inserted: UndoUnit[];
  anchor: CursorAnchor;
}

function makeTabId(): string {
  const bytes = new Uint8Array(8);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function idKey(id: FugueId): string {
  return `${id.replica}:${id.counter}`;
}

function opKnownByServer(op: FugueOp, serverState: SyncState): boolean {
  if (op.tag === "insert") {
    const prefix = serverState.vv[op.id.replica] ?? 0;
    if (op.id.counter <= prefix) return true;
    return serverState.dots.includes(idKey(op.id));
  }
  return serverState.deleted.includes(idKey(op.target));
}

function remapUndoEntries(entries: RoomUndoEntry[], idMap: Map<string, FugueId>): RoomUndoEntry[] {
  if (entries.length === 0 || idMap.size === 0) return entries;
  const remapId = (id: FugueId): FugueId => idMap.get(idKey(id)) ?? id;
  return entries.map((e) => ({
    deleted: e.deleted.map((u) => ({ id: remapId(u.id), value: u.value })),
    inserted: e.inserted.map((u) => ({ id: remapId(u.id), value: u.value })),
    anchor: { id: remapId(e.anchor.id), bias: e.anchor.bias },
  }));
}

export class RoomClient {
  private doc: FugueDoc;
  private committedDoc: FugueDoc;
  private ownerTabId: string;
  private assignedReplicaId: number | null = null;
  private unsyncedOps: FugueOp[] = [];
  private undoStack: RoomUndoEntry[] = [];
  private redoStack: RoomUndoEntry[] = [];
  private connected = false;
  private rejected = false;
  private lastRejectReason: string | null = null;

  constructor(committedOps: FugueOp[] = [], unsyncedOps: FugueOp[] = [], ownerTabId?: string) {
    this.ownerTabId = ownerTabId || makeTabId();
    this.committedDoc = new FugueDoc(1);
    if (committedOps.length > 0) {
      this.committedDoc.applyRemoteOps(committedOps);
    }
    this.doc = new FugueDoc(PROVISIONAL_REPLICA_ID);
    if (committedOps.length > 0) {
      this.doc.applyRemoteOps(committedOps);
    }
    if (unsyncedOps.length > 0) {
      this.doc.applyRemoteOps(unsyncedOps);
      this.unsyncedOps = unsyncedOps.slice();
    }
  }

  getDoc(): FugueDoc {
    return this.doc;
  }

  getText(): string {
    return this.doc.toString();
  }

  getOwnerTabId(): string {
    return this.ownerTabId;
  }

  setOwnerTabId(id: string) {
    this.ownerTabId = id;
  }

  getAssignedReplicaId(): number | null {
    return this.assignedReplicaId;
  }

  hasUnsyncedOps(): boolean {
    return this.unsyncedOps.length > 0;
  }

  /**
   * Drop restored unacknowledged ops (used when a live duplicate tab detects via
   * Web Locks that the original tab still owns those unsynced ops).
   */
  dropUnsyncedOps() {
    if (this.unsyncedOps.length === 0) return;
    this.unsyncedOps = [];
    this.undoStack = [];
    this.redoStack = [];
    const committedLog = this.committedDoc.getOpLog();
    this.doc = new FugueDoc(this.assignedReplicaId ?? PROVISIONAL_REPLICA_ID);
    if (committedLog.length > 0) {
      this.doc.applyRemoteOps(committedLog);
    }
  }

  isConnected(): boolean {
    return this.connected;
  }

  wasRejected(): boolean {
    return this.rejected;
  }

  getLastRejectReason(): string | null {
    return this.lastRejectReason;
  }

  canUndo(): boolean {
    return this.undoStack.length > 0;
  }

  canRedo(): boolean {
    return this.redoStack.length > 0;
  }

  createAnchor(index: number, bias: "left" | "right" = "right"): CursorAnchor {
    return this.doc.createAnchor(index, bias);
  }

  resolveAnchor(anchor: CursorAnchor): number {
    return this.doc.resolveAnchor(anchor);
  }

  utf16ToOffset(utf16Index: number): number {
    return this.doc.utf16ToOffset(utf16Index);
  }

  offsetToUtf16(nodeOffset: number): number {
    return this.doc.offsetToUtf16(nodeOffset);
  }

  /**
   * Dotted Version Vector of ONLY server-committed ops (never leaking provisional
   * or unconfirmed local ops into the server handshake).
   */
  getSyncStateForHandshake(): SyncState {
    return this.committedDoc.getSyncState();
  }

  private recordLocalOps(ops: FugueOp[]): { opsToSend: FugueOp[] } {
    if (ops.length === 0) return { opsToSend: [] };
    // Always record into unsyncedOps (even while connected!) so a silent socket
    // drop before delivery never loses in-flight edits.
    this.unsyncedOps.push(...ops);
    if (this.connected && this.assignedReplicaId !== null) {
      this.rejected = false;
      return { opsToSend: ops };
    }
    return { opsToSend: [] };
  }

  private pushUndoForOps(ops: FugueOp[]) {
    if (ops.length === 0) return;
    const deleted: UndoUnit[] = [];
    const inserted: UndoUnit[] = [];
    let tree: ReturnType<FugueDoc["getTree"]> | null = null;

    for (const op of ops) {
      if (op.tag === "delete") {
        if (!tree) tree = this.doc.getTree();
        const idx = binaryFindNode(tree, op.target);
        if (idx >= 0) {
          deleted.push({ id: op.target, value: tree[idx].value });
        }
      } else {
        inserted.push({ id: op.id, value: op.value });
      }
    }

    if (deleted.length === 0 && inserted.length === 0) return;
    // Anchor to the character to the LEFT (bias "right") so multiple sequential
    // deletes + undos restore characters in their exact original order (never "ih there")!
    const firstId = inserted.length > 0 ? inserted[0].id : deleted[0].id;
    const start = this.doc.resolveAnchor({ id: firstId, bias: "left" });
    const anchor = this.doc.createAnchor(start, "right");
    this.undoStack.push({
      deleted,
      inserted,
      anchor,
    });
    this.redoStack = [];
  }

  insert(index: number, text: string): { opsToSend: FugueOp[] } {
    if (text.length === 0) return { opsToSend: [] };
    const clamped = Math.max(0, Math.min(index, this.doc.length));
    const ops = this.doc.insert(clamped, text, false);
    this.pushUndoForOps(ops);
    return this.recordLocalOps(ops);
  }

  delete(index: number, count: number): { opsToSend: FugueOp[] } {
    if (count <= 0) return { opsToSend: [] };
    const ops = this.doc.delete(index, count, false);
    this.pushUndoForOps(ops);
    return this.recordLocalOps(ops);
  }

  applyLocalText(nextText: string): { opsToSend: FugueOp[] } {
    const ops = applyTextDiff(this.doc, nextText);
    this.pushUndoForOps(ops);
    return this.recordLocalOps(ops);
  }

  /**
   * Compute a tombstone-safe `CursorAnchor` for the caret after a local `undo()` or `redo()`.
   * - For re-inserted ops (undo of delete / redo of insert): places caret right after the restored run.
   * - For deleted ops (undo of insert / redo of delete): places caret at the deletion point.
   */
  private anchorAfterLocalOps(ops: FugueOp[]): CursorAnchor | null {
    if (ops.length === 0) return null;
    let bestAnchor: CursorAnchor | null = null;
    let bestOffset = -1;
    let isInsertBatch = false;

    for (const op of ops) {
      if (op.tag === "insert") {
        isInsertBatch = true;
        const anchor: CursorAnchor = { id: op.id, bias: "right" };
        const offset = this.doc.resolveAnchor(anchor);
        if (bestAnchor === null || offset > bestOffset) {
          bestAnchor = anchor;
          bestOffset = offset;
        }
      }
    }
    if (isInsertBatch && bestAnchor) return bestAnchor;

    for (const op of ops) {
      if (op.tag === "delete") {
        const anchor: CursorAnchor = { id: op.target, bias: "left" };
        const offset = this.doc.resolveAnchor(anchor);
        if (bestAnchor === null || offset < bestOffset) {
          bestAnchor = anchor;
          bestOffset = offset;
        }
      }
    }
    return bestAnchor;
  }

  private applyUndoEntry(
    entry: RoomUndoEntry,
    restFrom: RoomUndoEntry[],
    otherStack: RoomUndoEntry[],
  ): {
    ops: FugueOp[];
    inverse: RoomUndoEntry;
    nextFrom: RoomUndoEntry[];
    nextOther: RoomUndoEntry[];
  } {
    const ops: FugueOp[] = [];
    const newlyDeleted: UndoUnit[] = [];
    const newlyInserted: UndoUnit[] = [];

    // 1. Delete previously inserted nodes (still alive or idempotently tombstoned)
    if (entry.inserted.length > 0) {
      const tree = this.doc.getTree();
      const delOps: FugueOp[] = [];
      for (const u of entry.inserted) {
        if (binaryFindNode(tree, u.id) >= 0) {
          delOps.push({ tag: "delete", target: u.id });
          newlyDeleted.push(u);
        }
      }
      if (delOps.length > 0) {
        this.doc.applyRemoteOps(delOps);
        ops.push(...delOps);
      }
    }

    // 2. Re-insert previously deleted values at the resolved anchor with fresh IDs
    const idMap = new Map<string, FugueId>();
    if (entry.deleted.length > 0) {
      const pos = this.doc.resolveAnchor(entry.anchor);
      const insOps = this.doc.insert(
        pos,
        entry.deleted.map((u) => u.value).join(""),
        false,
      );
      ops.push(...insOps);
      let idx = 0;
      for (const op of insOps) {
        if (op.tag === "insert") {
          newlyInserted.push({ id: op.id, value: op.value });
          if (idx < entry.deleted.length) {
            idMap.set(idKey(entry.deleted[idx].id), op.id);
          }
          idx += 1;
        }
      }
    }

    const inverse: RoomUndoEntry = {
      deleted: newlyDeleted,
      inserted: newlyInserted,
      anchor: entry.anchor,
    };

    return {
      ops,
      inverse,
      nextFrom: remapUndoEntries(restFrom, idMap),
      nextOther: remapUndoEntries(otherStack, idMap),
    };
  }

  undo(): { opsToSend: FugueOp[]; caretAnchor: CursorAnchor | null } {
    if (this.undoStack.length === 0) return { opsToSend: [], caretAnchor: null };
    const entry = this.undoStack[this.undoStack.length - 1];
    const restUndo = this.undoStack.slice(0, -1);
    const { ops, inverse, nextFrom, nextOther } = this.applyUndoEntry(
      entry,
      restUndo,
      this.redoStack,
    );
    this.undoStack = nextFrom;
    this.redoStack = [...nextOther, inverse];
    const { opsToSend } = this.recordLocalOps(ops);
    return { opsToSend, caretAnchor: this.anchorAfterLocalOps(ops) };
  }

  redo(): { opsToSend: FugueOp[]; caretAnchor: CursorAnchor | null } {
    if (this.redoStack.length === 0) return { opsToSend: [], caretAnchor: null };
    const entry = this.redoStack[this.redoStack.length - 1];
    const restRedo = this.redoStack.slice(0, -1);
    const { ops, inverse, nextFrom, nextOther } = this.applyUndoEntry(
      entry,
      restRedo,
      this.undoStack,
    );
    this.redoStack = nextFrom;
    this.undoStack = [...nextOther, inverse];
    const { opsToSend } = this.recordLocalOps(ops);
    return { opsToSend, caretAnchor: this.anchorAfterLocalOps(ops) };
  }

  /** Called when `NoteRoom` confirms our ops were persisted. */
  onAck(keys: string[]) {
    if (keys.length === 0) return;
    const acked = new Set(keys);
    const newlyCommitted: FugueOp[] = [];
    const remaining: FugueOp[] = [];
    for (const op of this.unsyncedOps) {
      if (acked.has(fugueOpKey(op))) {
        newlyCommitted.push(op);
      } else {
        remaining.push(op);
      }
    }
    if (newlyCommitted.length > 0) {
      this.committedDoc.applyRemoteOps(newlyCommitted);
    }
    this.unsyncedOps = remaining;
  }

  /**
   * Handle `welcome` from `NoteRoom`:
   *   1. Promote any unsynced ops with a server-assigned ID (or `delete`) that
   *      already reached the server. Loaded/cloned tabs always author new ops
   *      under `PROVISIONAL_REPLICA_ID` and `NoteRoom` never reuses a replica ID,
   *      so any non-provisional ID in `unsyncedOps` is guaranteed to be that exact
   *      original op (preventing reload-before-ack and legacy-snapshot duplication).
   *   2. Apply `msg.delta` to `committedDoc`.
   *   3. Remap every remaining unsynced local op (IDs, parents, delete targets),
   *      active `CursorAnchor`s, AND local undo/redo stacks onto `msg.replicaId`.
   */
  onWelcome(
    msg: Extract<ServerRoomMessage, { type: "welcome" }>,
  ): { opsToSend: FugueOp[]; remapAnchor: (a: CursorAnchor) => CursorAnchor } {
    const stillUnsynced: FugueOp[] = [];
    const newlyConfirmed: FugueOp[] = [];

    for (const op of this.unsyncedOps) {
      const hasServerAssignedId =
        op.tag === "delete" || op.id.replica !== PROVISIONAL_REPLICA_ID;
      if (hasServerAssignedId && opKnownByServer(op, msg.serverSyncState)) {
        newlyConfirmed.push(op);
      } else {
        stillUnsynced.push(op);
      }
    }

    if (newlyConfirmed.length > 0) {
      this.committedDoc.applyRemoteOps(newlyConfirmed);
    }
    if (msg.delta.length > 0) {
      this.committedDoc.applyDelta(msg.delta);
    }

    // Build fresh FugueDoc with the brand-new unique server-assigned replicaId
    const committedLog = this.committedDoc.getOpLog();
    const fresh = new FugueDoc(msg.replicaId);
    if (committedLog.length > 0) {
      fresh.applyRemoteOps(committedLog);
    }

    // Remap remaining unsynced local ops onto `msg.replicaId` at the CRDT op level
    const idMap = new Map<string, FugueId>();
    let nextCounter = 0;
    const remapped: FugueOp[] = [];

    for (const op of stillUnsynced) {
      if (op.tag === "insert") {
        const newId: FugueId = { replica: msg.replicaId, counter: ++nextCounter };
        idMap.set(idKey(op.id), newId);
        const newParent = idMap.get(idKey(op.parent)) ?? op.parent;
        remapped.push({
          tag: "insert",
          id: newId,
          parent: newParent,
          side: op.side,
          value: op.value,
        });
      } else {
        const newTarget = idMap.get(idKey(op.target)) ?? op.target;
        remapped.push({
          tag: "delete",
          target: newTarget,
        });
      }
    }

    if (remapped.length > 0) {
      fresh.applyRemoteOps(remapped);
    }

    this.doc = fresh;
    this.assignedReplicaId = msg.replicaId;
    this.unsyncedOps = remapped;
    this.undoStack = remapUndoEntries(this.undoStack, idMap);
    this.redoStack = remapUndoEntries(this.redoStack, idMap);
    this.connected = true;
    this.rejected = false;
    this.lastRejectReason = null;

    const remapAnchor = (anchor: CursorAnchor): CursorAnchor => {
      const mappedId = idMap.get(idKey(anchor.id));
      return mappedId ? { id: mappedId, bias: anchor.bias } : anchor;
    };

    return { opsToSend: remapped, remapAnchor };
  }

  onRemoteOps(ops: FugueOp[]) {
    if (ops.length === 0) return;
    this.committedDoc.applyRemoteOps(ops);
    this.doc.applyRemoteOps(ops);
  }

  /**
   * Roll back to canonical server state on rejection and clear `assignedReplicaId`
   * so the caller reconnects to obtain a fresh replica ID (never reusing counters).
   */
  onRejected(msg: { reason: string; myRole: Role | null; fullOps: FugueOp[] }) {
    this.rejected = true;
    this.lastRejectReason = msg.reason;
    this.unsyncedOps = [];
    this.undoStack = [];
    this.redoStack = [];
    this.assignedReplicaId = null;
    this.connected = false;

    this.committedDoc = new FugueDoc(1);
    this.doc = new FugueDoc(PROVISIONAL_REPLICA_ID);
    if (msg.myRole !== null && msg.fullOps.length > 0) {
      this.committedDoc.applyRemoteOps(msg.fullOps);
      this.doc.applyRemoteOps(msg.fullOps);
    }
  }

  onDisconnect() {
    this.connected = false;
  }

  /**
   * Persist ONLY committed + unsynced ops + ownerTabId — NEVER `assignedReplicaId`,
   * so duplicated tabs copying `sessionStorage` never reuse a replica ID.
   */
  save(): string {
    const payload: SerializedRoomClient = {
      version: 3,
      ownerTabId: this.ownerTabId,
      committedOps: this.committedDoc.getOpLog(),
      unsyncedOps: this.unsyncedOps,
    };
    return JSON.stringify(payload);
  }

  static load(raw: string, options: { dropUnsynced?: boolean } = {}): RoomClient {
    const parsed = JSON.parse(raw) as Partial<SerializedRoomClient>;
    if (
      parsed.version === 3 &&
      Array.isArray(parsed.committedOps) &&
      Array.isArray(parsed.unsyncedOps)
    ) {
      return new RoomClient(
        parsed.committedOps,
        options.dropUnsynced ? [] : parsed.unsyncedOps,
        options.dropUnsynced ? undefined : parsed.ownerTabId,
      );
    }
    // Legacy v1/v2 fallback: load ops safely without restoring any replicaId
    const legacy = FugueDoc.load(
      typeof (parsed as { docJson?: unknown }).docJson === "string"
        ? (parsed as { docJson: string }).docJson
        : raw,
      PROVISIONAL_REPLICA_ID,
    );
    return new RoomClient([], options.dropUnsynced ? [] : legacy.getOpLog());
  }
}
