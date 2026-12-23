import type { CursorAnchor, FugueOp, SyncState } from "fugue-lemmascript";

export type Role = "owner" | "editor" | "viewer";

export interface NoteMember {
  email: string;
  role: Role;
}

export interface NoteSummary {
  id: string;
  title: string;
  myRole: Role;
  members: NoteMember[];
  updatedAt: number;
}

export interface PresencePeer {
  email: string;
  replicaId: number;
  color: string;
  anchor?: CursorAnchor;
}

export type ClientRoomMessage =
  | { type: "sync"; syncState: SyncState }
  | { type: "ops"; ops: FugueOp[] }
  | { type: "cursor"; anchor: CursorAnchor };

export type ServerRoomMessage =
  | {
      type: "welcome";
      replicaId: number;
      note: NoteSummary;
      serverSyncState: SyncState;
      delta: FugueOp[];
      peers: PresencePeer[];
    }
  | {
      type: "ops";
      ops: FugueOp[];
      fromEmail: string;
      fromReplicaId: number;
    }
  | {
      type: "ack";
      keys: string[];
    }
  | { type: "meta"; note: NoteSummary }
  | { type: "presence"; peers: PresencePeer[] }
  | {
      type: "rejected";
      reason: string;
      myRole: Role | null;
      fullOps: FugueOp[];
    }
  | { type: "deleted"; noteId: string };

export function fugueOpKey(op: FugueOp): string {
  return op.tag === "insert"
    ? `I:${op.id.replica}:${op.id.counter}`
    : `D:${op.target.replica}:${op.target.counter}`;
}

export type IndexServerMessage = {
  type: "notes";
  notes: NoteSummary[];
};

export function isValidEmail(raw: string): boolean {
  const s = raw.trim().toLowerCase();
  return s.length > 0 && s.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(s);
}

const PEER_COLORS = [
  "#0f766e",
  "#2563eb",
  "#9333ea",
  "#c2410c",
  "#be123c",
  "#0369a1",
  "#15803d",
];

export function colorForEmail(email: string): string {
  let hash = 0;
  const s = email.trim().toLowerCase();
  for (let i = 0; i < s.length; i++) {
    hash = (hash * 31 + s.charCodeAt(i)) | 0;
  }
  return PEER_COLORS[Math.abs(hash) % PEER_COLORS.length];
}
