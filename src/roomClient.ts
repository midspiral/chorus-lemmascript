/**
 * `RoomClient` — Shared Fugue CRDT WebSocket Sync Controller.
 *
 * Used directly by BOTH `src/App.tsx` (the browser UI) AND `test/mbt.ts`
 * (real-DO Model-Based Testing), ensuring MBT exercises the exact production
 * client logic:
 *   - Never defaults an unallocated client to replica ID `2` (uses a high
 *     provisional ID until `NoteRoom` assigns an owned unique `replicaId`).
 *   - Re-IDs any pre-welcome or duplicate-tab offline edits cleanly onto the
 *     server-assigned `replicaId` when `welcome` arrives, preserving
 *     `PairwiseCompatible` (no two tabs or sessions ever author ops with the
 *     same replica ID).
 *   - Performs bidirectional Dotted Version Vector delta sync on reconnect.
 *   - Rolls back cleanly to canonical server ops on `rejected`.
 */

import {
  applyTextDiff,
  FugueDoc,
  type CursorAnchor,
  type FugueOp,
  type SyncState,
} from "fugue-lemmascript";
import type { Role, ServerRoomMessage } from "./protocol";

const PROVISIONAL_REPLICA_ID = 999_999_999;

export type LocalEdit =
  | { kind: "insert"; index: number; text: string }
  | { kind: "delete"; index: number; count: number };

interface SerializedRoomClient {
  version: 2;
  assignedReplicaId: number | null;
  docJson: string;
  pendingEdits: LocalEdit[];
}

function opKnownByServer(op: FugueOp, serverState: SyncState): boolean {
  if (op.tag === "insert") {
    const prefix = serverState.vv[op.id.replica] ?? 0;
    if (op.id.counter <= prefix) return true;
    return serverState.dots.includes(`${op.id.replica}:${op.id.counter}`);
  }
  return serverState.deleted.includes(`${op.target.replica}:${op.target.counter}`);
}

export class RoomClient {
  private doc: FugueDoc;
  private assignedReplicaId: number | null;
  private pendingEdits: LocalEdit[];
  private connected = false;
  private rejected = false;
  private lastRejectReason: string | null = null;

  constructor(
    assignedReplicaId: number | null = null,
    doc?: FugueDoc,
    pendingEdits: LocalEdit[] = [],
  ) {
    this.assignedReplicaId = assignedReplicaId;
    this.doc = doc ?? new FugueDoc(assignedReplicaId ?? PROVISIONAL_REPLICA_ID);
    this.pendingEdits = pendingEdits.slice();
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

  /** Sync state sent in `{ type: "sync" }` on WS open. */
  getSyncStateForHandshake(): SyncState {
    if (this.assignedReplicaId === null) {
      // Never leak provisional replica IDs into the server DVV handshake
      return { vv: {}, dots: [], deleted: [] };
    }
    return this.doc.getSyncState();
  }

  /** Apply a direct insertion (used by tests/MBT or programmatic edits). */
  insert(index: number, text: string): { opsToSend: FugueOp[] } {
    if (text.length === 0) return { opsToSend: [] };
    const clamped = Math.max(0, Math.min(index, this.doc.length));
    const ops = this.doc.insert(clamped, text);
    if (this.connected && this.assignedReplicaId !== null) {
      this.rejected = false;
      return { opsToSend: ops };
    }
    this.pendingEdits.push({ kind: "insert", index: clamped, text });
    return { opsToSend: [] };
  }

  /** Apply a direct deletion (used by tests/MBT or programmatic edits). */
  delete(index: number, count: number): { opsToSend: FugueOp[] } {
    if (count <= 0) return { opsToSend: [] };
    const ops = this.doc.delete(index, count);
    if (ops.length === 0) return { opsToSend: [] };
    if (this.connected && this.assignedReplicaId !== null) {
      this.rejected = false;
      return { opsToSend: ops };
    }
    this.pendingEdits.push({ kind: "delete", index, count: ops.length });
    return { opsToSend: [] };
  }

  /** Translate a controlled `<textarea>` value update into Fugue ops. */
  applyLocalText(nextText: string): { opsToSend: FugueOp[] } {
    const prev = this.doc.toString();
    if (prev === nextText) return { opsToSend: [] };

    let start = 0;
    while (start < prev.length && start < nextText.length && prev[start] === nextText[start]) {
      start++;
    }
    let prevEnd = prev.length;
    let nextEnd = nextText.length;
    while (prevEnd > start && nextEnd > start && prev[prevEnd - 1] === nextText[nextEnd - 1]) {
      prevEnd--;
      nextEnd--;
    }

    const delCount = prevEnd - start;
    const insText = nextText.slice(start, nextEnd);
    const ops = applyTextDiff(this.doc, nextText);
    if (ops.length === 0) return { opsToSend: [] };

    if (this.connected && this.assignedReplicaId !== null) {
      this.rejected = false;
      return { opsToSend: ops };
    }

    if (delCount > 0) this.pendingEdits.push({ kind: "delete", index: start, count: delCount });
    if (insText.length > 0) this.pendingEdits.push({ kind: "insert", index: start, text: insText });
    return { opsToSend: [] };
  }

  undo(): { opsToSend: FugueOp[] } {
    const prev = this.doc.toString();
    const ops = this.doc.undo();
    if (ops.length === 0) return { opsToSend: [] };
    if (this.connected && this.assignedReplicaId !== null) {
      this.rejected = false;
      return { opsToSend: ops };
    }
    this.recordTextDeltaAsPending(prev, this.doc.toString());
    return { opsToSend: [] };
  }

  redo(): { opsToSend: FugueOp[] } {
    const prev = this.doc.toString();
    const ops = this.doc.redo();
    if (ops.length === 0) return { opsToSend: [] };
    if (this.connected && this.assignedReplicaId !== null) {
      this.rejected = false;
      return { opsToSend: ops };
    }
    this.recordTextDeltaAsPending(prev, this.doc.toString());
    return { opsToSend: [] };
  }

  private recordTextDeltaAsPending(prev: string, next: string) {
    let start = 0;
    while (start < prev.length && start < next.length && prev[start] === next[start]) start++;
    let prevEnd = prev.length;
    let nextEnd = next.length;
    while (prevEnd > start && nextEnd > start && prev[prevEnd - 1] === next[nextEnd - 1]) {
      prevEnd--;
      nextEnd--;
    }
    if (prevEnd - start > 0) {
      this.pendingEdits.push({ kind: "delete", index: start, count: prevEnd - start });
    }
    if (nextEnd - start > 0) {
      this.pendingEdits.push({ kind: "insert", index: start, text: next.slice(start, nextEnd) });
    }
  }

  /**
   * Handle `welcome` from `NoteRoom`:
   *   - If server kept our existing `assignedReplicaId`, apply DVV `delta` and
   *     return `doc.exportDelta(serverSyncState)`.
   *   - If server issued a brand-new `replicaId` (first connect, pre-welcome edit,
   *     duplicate tab, or post-revocation re-invite), rebuild from committed server
   *     ops + `delta` under `msg.replicaId` and re-ID any `pendingEdits` so every
   *     emitted insert op strictly carries `msg.replicaId` (`PairwiseCompatible`).
   */
  onWelcome(
    msg: Extract<ServerRoomMessage, { type: "welcome" }>,
  ): { opsToSend: FugueOp[]; replicaReassigned: boolean } {
    const sameReplica = this.assignedReplicaId === msg.replicaId && this.doc.replicaId === msg.replicaId;

    if (sameReplica) {
      if (msg.delta.length > 0) {
        this.doc.applyDelta(msg.delta);
      }
      const opsToSend = this.doc
        .exportDelta(msg.serverSyncState)
        .filter((op) => op.tag === "delete" || op.id.replica === msg.replicaId);
      this.pendingEdits = [];
      this.connected = true;
      this.rejected = false;
      this.lastRejectReason = null;
      return { opsToSend, replicaReassigned: false };
    }

    // Re-ID path: build fresh FugueDoc with the server-assigned unique replicaId,
    // retaining only ops already committed on the server + server's delta.
    const committedOps = this.doc
      .getOpLog()
      .filter((op) => opKnownByServer(op, msg.serverSyncState));
    const fresh = new FugueDoc(msg.replicaId);
    if (committedOps.length > 0) fresh.applyRemoteOps(committedOps);
    if (msg.delta.length > 0) fresh.applyDelta(msg.delta);

    // Replay any unsynced local edits under the newly assigned unique replicaId!
    const reIdedOps: FugueOp[] = [];
    for (const edit of this.pendingEdits) {
      if (edit.kind === "insert") {
        const pos = Math.max(0, Math.min(edit.index, fresh.length));
        reIdedOps.push(...fresh.insert(pos, edit.text));
      } else {
        const pos = Math.max(0, Math.min(edit.index, fresh.length));
        reIdedOps.push(...fresh.delete(pos, edit.count));
      }
    }

    this.doc = fresh;
    this.assignedReplicaId = msg.replicaId;
    this.pendingEdits = [];
    this.connected = true;
    this.rejected = false;
    this.lastRejectReason = null;
    return { opsToSend: reIdedOps, replicaReassigned: true };
  }

  onRemoteOps(ops: FugueOp[]) {
    if (ops.length > 0) {
      this.doc.applyRemoteOps(ops);
    }
  }

  onRejected(msg: { reason: string; myRole: Role | null; fullOps: FugueOp[] }) {
    this.rejected = true;
    this.lastRejectReason = msg.reason;
    this.pendingEdits = [];
    if (msg.myRole === null) {
      this.connected = false;
      this.assignedReplicaId = null;
      this.doc = new FugueDoc(PROVISIONAL_REPLICA_ID);
      return;
    }
    const fresh = new FugueDoc(this.assignedReplicaId ?? PROVISIONAL_REPLICA_ID);
    if (msg.fullOps.length > 0) {
      fresh.applyRemoteOps(msg.fullOps);
    }
    this.doc = fresh;
  }

  onDisconnect() {
    this.connected = false;
  }

  save(): string {
    const payload: SerializedRoomClient = {
      version: 2,
      assignedReplicaId: this.assignedReplicaId,
      docJson: this.doc.save(),
      pendingEdits: this.pendingEdits,
    };
    return JSON.stringify(payload);
  }

  static load(raw: string): RoomClient {
    const parsed = JSON.parse(raw) as Partial<SerializedRoomClient>;
    if (parsed.version === 2 && typeof parsed.docJson === "string") {
      const assigned =
        typeof parsed.assignedReplicaId === "number" && parsed.assignedReplicaId >= 2
          ? parsed.assignedReplicaId
          : null;
      const doc = FugueDoc.load(parsed.docJson, assigned ?? PROVISIONAL_REPLICA_ID);
      const pending = Array.isArray(parsed.pendingEdits) ? parsed.pendingEdits : [];
      return new RoomClient(assigned, doc, pending);
    }
    // Legacy v1 FugueDoc snapshot fallback -> force fresh replicaId on next welcome
    const doc = FugueDoc.load(raw, PROVISIONAL_REPLICA_ID);
    return new RoomClient(null, doc, []);
  }
}
