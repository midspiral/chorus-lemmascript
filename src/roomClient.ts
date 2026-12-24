/**
 * `RoomClient` — Shared Fugue CRDT WebSocket Sync Controller.
 *
 * Used directly by BOTH `src/App.tsx` AND `test/mbt.ts`:
 *   - NEVER persists or restores a `replicaId` across storage loads / cloned tabs.
 *     Every WebSocket connection obtains a strictly fresh monotonic `replicaId`
 *     from `NoteRoom`, structurally preserving Fugue's `PairwiseCompatible`.
 *   - Tracks `committedOps` (server-acknowledged) separately from `unsyncedOps`
 *     (every locally authored op, including in-flight ops sent while connected).
 *   - On `welcome`, remaps any unacknowledged `unsyncedOps` directly at the CRDT
 *     op level (remapping IDs, parents, and delete targets onto `msg.replicaId`
 *     without index shifting, so offline deletes never hit remote insertions).
 *   - Remaps active `CursorAnchor`s through the same ID map so carets never jump
 *     even when typing before `welcome`.
 *   - On `rejected`, rebuilds strictly from `fullOps` and clears `assignedReplicaId`
 *     so the client reconnects with a fresh replica ID (never reusing counters).
 */

import {
  applyTextDiff,
  FugueDoc,
  type CursorAnchor,
  type FugueId,
  type FugueOp,
  type SyncState,
} from "fugue-lemmascript";
import { fugueOpKey, type Role, type ServerRoomMessage } from "./protocol";

const PROVISIONAL_REPLICA_ID = 999_999_999;

interface SerializedRoomClient {
  version: 3;
  committedOps: FugueOp[];
  unsyncedOps: FugueOp[];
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

export class RoomClient {
  private doc: FugueDoc;
  private committedDoc: FugueDoc;
  private assignedReplicaId: number | null = null;
  private unsyncedOps: FugueOp[] = [];
  private connected = false;
  private rejected = false;
  private lastRejectReason: string | null = null;

  constructor(committedOps: FugueOp[] = [], unsyncedOps: FugueOp[] = []) {
    this.committedDoc = new FugueDoc(1);
    if (committedOps.length > 0) {
      this.committedDoc.applyRemoteOps(committedOps);
    }
    this.doc = new FugueDoc(PROVISIONAL_REPLICA_ID);
    if (committedOps.length > 0) {
      this.doc.applyRemoteOps(committedOps);
    }
    if (unsyncedOps.length > 0) {
      // Ensure provisional local counter stays strictly above any restored unsynced provisional ops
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

  getAssignedReplicaId(): number | null {
    return this.assignedReplicaId;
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
    return this.doc.canUndo();
  }

  canRedo(): boolean {
    return this.doc.canRedo();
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

  insert(index: number, text: string): { opsToSend: FugueOp[] } {
    if (text.length === 0) return { opsToSend: [] };
    const clamped = Math.max(0, Math.min(index, this.doc.length));
    return this.recordLocalOps(this.doc.insert(clamped, text));
  }

  delete(index: number, count: number): { opsToSend: FugueOp[] } {
    if (count <= 0) return { opsToSend: [] };
    return this.recordLocalOps(this.doc.delete(index, count));
  }

  applyLocalText(nextText: string): { opsToSend: FugueOp[] } {
    const ops = applyTextDiff(this.doc, nextText);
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

  undo(): { opsToSend: FugueOp[]; caretAnchor: CursorAnchor | null } {
    const ops = this.doc.undo();
    const { opsToSend } = this.recordLocalOps(ops);
    return { opsToSend, caretAnchor: this.anchorAfterLocalOps(ops) };
  }

  redo(): { opsToSend: FugueOp[]; caretAnchor: CursorAnchor | null } {
    const ops = this.doc.redo();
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
   *   3. Remap every remaining unsynced local op (IDs, parents, and delete targets)
   *      onto the fresh server-assigned `msg.replicaId`.
   *   4. Return `opsToSend` + `remapAnchor` so active cursors stay pinned.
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
   * Persist ONLY committed + unsynced ops — NEVER `assignedReplicaId`, so
   * duplicated tabs copying `sessionStorage` never reuse a replica ID.
   */
  save(): string {
    const payload: SerializedRoomClient = {
      version: 3,
      committedOps: this.committedDoc.getOpLog(),
      unsyncedOps: this.unsyncedOps,
    };
    return JSON.stringify(payload);
  }

  static load(raw: string): RoomClient {
    const parsed = JSON.parse(raw) as Partial<SerializedRoomClient>;
    if (
      parsed.version === 3 &&
      Array.isArray(parsed.committedOps) &&
      Array.isArray(parsed.unsyncedOps)
    ) {
      return new RoomClient(parsed.committedOps, parsed.unsyncedOps);
    }
    // Legacy v1/v2 fallback: load committed ops safely without restoring any replicaId
    const legacy = FugueDoc.load(
      typeof (parsed as { docJson?: unknown }).docJson === "string"
        ? (parsed as { docJson: string }).docJson
        : raw,
      PROVISIONAL_REPLICA_ID,
    );
    return new RoomClient([], legacy.getOpLog());
  }
}
