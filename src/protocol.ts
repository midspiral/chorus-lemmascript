import {
  encodePackedLog,
  fugueOpKey,
  parseClientMessage,
  parseCursorAnchor,
  parsePackedLog,
  parseServerMessage,
  type CursorAnchor,
  type FugueOp,
  type PackedOp,
  type SyncClientMessage,
  type SyncServerMessage,
  type SyncState,
  type WirePackedOp,
} from "fugue-lemmascript";

export {
  encodePackedLog,
  fugueOpKey,
  parseClientMessage,
  parseCursorAnchor,
  parsePackedLog,
  parseServerMessage,
  type CursorAnchor,
  type FugueOp,
  type PackedOp,
  type SyncClientMessage,
  type SyncServerMessage,
  type SyncState,
  type WirePackedOp,
};

export const MAX_DOC_NODES = 12_000;
export const MAX_OPS_PER_MSG = 4_000;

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
  sessionId: string;
  color: string;
  anchor?: CursorAnchor;
}

export type ClientRoomMessage =
  | SyncClientMessage
  | { type: "cursor"; anchor: CursorAnchor };

export type ServerRoomMessage =
  | SyncServerMessage
  | { type: "meta"; note: NoteSummary }
  | { type: "presence"; peers: PresencePeer[] }
  | { type: "revoked"; reason: string }
  | { type: "deleted"; noteId: string }
  | { type: "error"; message: string };

export type IndexServerMessage = {
  type: "notes";
  email?: string;
  notes: NoteSummary[];
  rev?: number;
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
