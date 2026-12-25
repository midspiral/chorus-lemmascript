import { Fragment, useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { flushSync } from "react-dom";
import {
  FugueDoc,
  coalesceNextWireBatch,
  parseFugueOps,
  parseServerMessage,
  planTextEdit,
  SyncClient,
  type CursorAnchor,
  type FugueOp,
  type SyncRejectedMessage,
  type SyncWelcomeMessage,
  type TextEditHint,
} from "fugue-lemmascript";
import { MarkdownPreview } from "./markdown";
import {
  isValidEmail,
  MAX_DOC_NODES,
  type ClientRoomMessage,
  type IndexServerMessage,
  type NoteSummary,
  type PresencePeer,
  type Role,
} from "./protocol";

const THEME_KEY = "chorus_theme_cf";
const AUTH_CHANNEL = "chorus-auth-v1";

function broadcastAuthChange(nextEmail: string | null): void {
  if (typeof BroadcastChannel === "undefined") return;
  try {
    const ch = new BroadcastChannel(AUTH_CHANNEL);
    ch.postMessage({ type: "auth-changed", email: nextEmail });
    ch.close();
  } catch {
    // ignore
  }
}
const MOBILE_MEDIA = "(max-width: 780px)";

function isMobileViewport(): boolean {
  return typeof window !== "undefined" && window.matchMedia(MOBILE_MEDIA).matches;
}

function readInitialTheme(): "light" | "dark" {
  try {
    const saved = localStorage.getItem(THEME_KEY);
    if (saved === "light" || saved === "dark") return saved;
  } catch {
    // ignore
  }
  return "light";
}

function wordCount(text: string): number {
  const t = text.trim();
  return t ? t.split(/\s+/).length : 0;
}

/**
 * One-time read-only extraction of ONLY the author's visible unsynced inserted characters
 * from a pre-v5 `chorus_room_v2_<noteId>_<email>` snapshot (`version: 3`).
 * Never replays or uploads legacy provisional IDs (`999_999_999`) and never exposes
 * committed text from a note whose access may have ended before reload.
 */
function extractLegacyRoomDraft(raw: string): string | null {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return null;
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return null;
  const rec = parsed as Record<string, unknown>;
  if (
    rec.version !== 3 ||
    !Array.isArray(rec.committedOps) ||
    !Array.isArray(rec.unsyncedOps) ||
    rec.unsyncedOps.length === 0
  ) {
    return null;
  }
  const committedOps = parseFugueOps(rec.committedOps, {
    maxOps: 200_000,
    allowLegacySurrogate: true,
  });
  const unsyncedOps = parseFugueOps(rec.unsyncedOps, {
    maxOps: 200_000,
    allowLegacySurrogate: true,
  });
  if (!committedOps || !unsyncedOps || unsyncedOps.length === 0) return null;

  const unsyncedInsertIds = new Set<string>();
  for (const op of unsyncedOps) {
    if (op.tag === "insert") {
      unsyncedInsertIds.add(`${op.id.replica}:${op.id.counter}`);
    }
  }
  if (unsyncedInsertIds.size === 0) return null;

  const doc = new FugueDoc(1);
  doc.applyRemoteOps(committedOps);
  doc.applyRemoteOps(unsyncedOps);
  const chars: string[] = [];
  for (const node of doc.getVisibleNodes()) {
    if (unsyncedInsertIds.has(`${node.id.replica}:${node.id.counter}`)) {
      chars.push(node.value);
    }
  }
  return chars.length > 0 ? chars.join("") : null;
}

function wsOrigin(): string {
  const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
  return `${proto}//${window.location.host}`;
}

async function apiJson<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, {
    ...init,
    credentials: "same-origin",
    headers: {
      ...(init?.body ? { "Content-Type": "application/json" } : {}),
      ...(init?.headers ?? {}),
    },
  });
  const data = (await res.json().catch(() => ({}))) as { error?: string } & T;
  if (!res.ok) {
    throw new Error(data.error || `Request failed (${res.status})`);
  }
  return data;
}

// ── Minimalist Icons (Fixed 16x16 footprint, zero layout shift) ─────────────

function SidebarIcon() {
  return (
    <svg
      width="16"
      height="16"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.75"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <rect x="3" y="4" width="18" height="16" rx="3" />
      <line x1="9" y1="4" x2="9" y2="20" />
    </svg>
  );
}

function PlusIcon() {
  return (
    <svg
      width="16"
      height="16"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.9"
      strokeLinecap="round"
      aria-hidden="true"
    >
      <path d="M12 5v14M5 12h14" />
    </svg>
  );
}

function ThemeIcon({ theme }: { theme: "light" | "dark" }) {
  return theme === "light" ? (
    <svg
      width="16"
      height="16"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.75"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z" />
    </svg>
  ) : (
    <svg
      width="16"
      height="16"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.75"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <circle cx="12" cy="12" r="4" />
      <path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41" />
    </svg>
  );
}

function SyncIcon({ state }: { state: "synced" | "syncing" | "offline" }) {
  if (state === "offline") {
    return (
      <svg
        width="16"
        height="16"
        viewBox="0 0 24 24"
        fill="none"
        stroke="currentColor"
        strokeWidth="1.75"
        strokeLinecap="round"
        strokeLinejoin="round"
        aria-hidden="true"
      >
        <path d="M2 2l20 20" />
        <path d="M6.5 19H18a4 4 0 0 0 .9-7.9A5.5 5.5 0 0 0 9.6 6.2" />
        <path d="M5.5 9.6A4.5 4.5 0 0 0 6.5 19" />
      </svg>
    );
  }
  if (state === "syncing") {
    return (
      <svg
        width="16"
        height="16"
        viewBox="0 0 24 24"
        fill="none"
        stroke="currentColor"
        strokeWidth="1.75"
        strokeLinecap="round"
        strokeLinejoin="round"
        aria-hidden="true"
      >
        <path d="M17.5 19H9a5 5 0 1 1 .9-9.9 6 6 0 0 1 11.4 2.1A4 4 0 0 1 17.5 19Z" />
      </svg>
    );
  }
  return (
    <svg
      width="16"
      height="16"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.75"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <path d="M17.5 19H9a5 5 0 1 1 .9-9.9 6 6 0 0 1 11.4 2.1A4 4 0 0 1 17.5 19Z" />
      <path d="m9.5 14 2 2 4-4" />
    </svg>
  );
}

function PreviewIcon({ preview }: { preview: boolean }) {
  return preview ? (
    <svg
      width="16"
      height="16"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.75"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <path d="M12 20h9" />
      <path d="M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4Z" />
    </svg>
  ) : (
    <svg
      width="16"
      height="16"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.75"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <path d="M2 12s3.5-6 10-6 10 6 10 6-3.5 6-10 6-10-6-10-6Z" />
      <circle cx="12" cy="12" r="2.5" />
    </svg>
  );
}

export function App() {
  // Theme (Light default, persisted)
  const [theme, setTheme] = useState<"light" | "dark">(readInitialTheme);
  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
    try {
      localStorage.setItem(THEME_KEY, theme);
    } catch {
      // ignore
    }
  }, [theme]);
  const toggleTheme = () => setTheme((t) => (t === "light" ? "dark" : "light"));

  // Auth (Email OTP)
  const [email, setEmail] = useState<string | null>(null);
  const [authReady, setAuthReady] = useState(false);
  const [authStep, setAuthStep] = useState<"email" | "code">("email");
  const [emailInput, setEmailInput] = useState("");
  const [codeInput, setCodeInput] = useState("");
  const [devCode, setDevCode] = useState<string | null>(null);
  const [authBusy, setAuthBusy] = useState(false);
  const [authError, setAuthError] = useState<string | null>(null);
  const [signOutBusy, setSignOutBusy] = useState(false);
  const emailRef = useRef<string | null>(null);
  emailRef.current = email;

  useEffect(() => {
    apiJson<{ email: string | null }>("/api/auth/me")
      .then((res) => setEmail(res.email))
      .catch(() => setEmail(null))
      .finally(() => setAuthReady(true));
  }, []);

  // Synchronize sign-out and account switches across open browser tabs immediately
  useEffect(() => {
    if (typeof BroadcastChannel === "undefined") return;
    const ch = new BroadcastChannel(AUTH_CHANNEL);
    ch.onmessage = (ev: MessageEvent<{ type?: string; email?: string | null }>) => {
      const msg = ev.data;
      if (!msg || msg.type !== "auth-changed") return;
      const nextEmail = typeof msg.email === "string" ? msg.email : null;
      if (nextEmail === emailRef.current) return;
      setNotice(null);
      setShareNoteId(null);
      setConfirmDeleteNoteId(null);
      setShareBusy(false);
      setNotes([]);
      setNotesLoaded(false);
      setSelectedId(null);
      setEmail(nextEmail);
    };
    return () => ch.close();
  }, []);

  // Workspace
  const [sidebarOpen, setSidebarOpen] = useState(() => !isMobileViewport());
  const [notes, setNotes] = useState<NoteSummary[]>([]);
  const [notesLoaded, setNotesLoaded] = useState(false);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [search, setSearch] = useState("");
  const [previewMode, setPreviewMode] = useState(false);
  const [online, setOnline] = useState(true);
  const [wsConnected, setWsConnected] = useState(false);
  const [peers, setPeers] = useState<PresencePeer[]>([]);
  const [shareNoteId, setShareNoteId] = useState<string | null>(null);
  const [shareBusy, setShareBusy] = useState(false);
  const [confirmDeleteNoteId, setConfirmDeleteNoteId] = useState<string | null>(null);
  const [inviteEmail, setInviteEmail] = useState("");
  const [inviteRole, setInviteRole] = useState<Role>("editor");
  const [shareMsg, setShareMsg] = useState<{ kind: "ok" | "denied"; text: string } | null>(null);
  const [notice, setNotice] = useState<{ kind: "ok" | "denied"; text: string } | null>(null);
  const [rejectedDraftText, setRejectedDraftText] = useState("");
  const [rejectedDraftCopied, setRejectedDraftCopied] = useState(false);
  const [preflightDraftText, setPreflightDraftText] = useState("");
  const [revokedDrafts, setRevokedDrafts] = useState<
    Array<{ id: string; noteId: string; title: string; text: string; copied?: boolean }>
  >([]);
  const [legacyDrafts, setLegacyDrafts] = useState<
    Array<{ id: string; noteId: string; text: string; copied?: boolean }>
  >([]);
  const [storageWarning, setStorageWarning] = useState(false);

  // Active FugueDoc state
  const [docText, setDocText] = useState("");
  const [docNodeCount, setDocNodeCount] = useState(0);
  const [hasUnsynced, setHasUnsynced] = useState(false);
  const [canUndo, setCanUndo] = useState(false);
  const [canRedo, setCanRedo] = useState(false);
  const [composingText, setComposingText] = useState<string | null>(null);

  const clientRef = useRef<SyncClient | null>(null);
  const roomWsRef = useRef<WebSocket | null>(null);
  const textareaRef = useRef<HTMLTextAreaElement | null>(null);
  const pendingSelectionRef = useRef<{ start: CursorAnchor; end: CursorAnchor } | null>(null);
  const lastSelectionRef = useRef<{ start: number; end: number }>({ start: 0, end: 0 });
  const pendingInputHintRef = useRef<{
    prevSelectionStart: number
    prevSelectionEnd: number
    inputType?: string
  } | null>(null);
  const compStartSelectionRef = useRef<{ start: number; end: number } | null>(null);
  const outboundChunksRef = useRef<FugueOp[][]>([]);
  const chunkInFlightRef = useRef(false);
  const ackTimerRef = useRef<number | null>(null);
  const notesRef = useRef<NoteSummary[]>([]);
  const selectedIdRef = useRef<string | null>(null);
  const hasInitializedSelectionRef = useRef(false);
  const knownLiveNotesRef = useRef<Map<string, string>>(new Map());
  const latestIndexRevRef = useRef(-1);
  const confirmingRemovalRef = useRef<Map<string, symbol>>(new Map());
  const pendingRemovalClientsRef = useRef<Map<string, SyncClient>>(new Map());
  const inMemoryFallbackRef = useRef<Map<string, SyncClient>>(new Map());
  const editingTitleIdRef = useRef<string | null>(null);
  const pendingServerTitlesRef = useRef<Map<string, string>>(new Map());
  const renameTimersRef = useRef<Map<string, number>>(new Map());
  const storageWarningDismissedRef = useRef(false);
  const composingRef = useRef(false);
  const deferredRemoteRef = useRef<Array<() => void>>([]);

  notesRef.current = notes;
  selectedIdRef.current = selectedId;

  const storageKey = useCallback(
    (noteId: string) => `chorus_sync_v5_${noteId}_${email ?? ""}`,
    [email],
  );

  const preflightKey = useCallback(
    (noteId: string) => `chorus_preflight_v1_${noteId}_${email ?? ""}`,
    [email],
  );

  const readPreflightDraft = useCallback(
    (noteId: string): string => {
      try {
        return sessionStorage.getItem(preflightKey(noteId)) ?? "";
      } catch {
        return "";
      }
    },
    [preflightKey],
  );

  const writePreflightDraft = useCallback(
    (noteId: string, text: string) => {
      try {
        if (text.length === 0) sessionStorage.removeItem(preflightKey(noteId));
        else sessionStorage.setItem(preflightKey(noteId), text);
      } catch {
        // ignore quota errors
      }
    },
    [preflightKey],
  );

  const revokedDraftsKey = useCallback(
    (userEmail: string) => `chorus_revoked_drafts_v1_${userEmail}`,
    [],
  );

  const legacyDraftsKey = useCallback(
    (userEmail: string) => `chorus_legacy_drafts_v1_${userEmail}`,
    [],
  );

  const persistLegacyDrafts = useCallback(
    (
      userEmail: string,
      list: Array<{ id: string; noteId: string; text: string; copied?: boolean }>,
    ) => {
      try {
        const clean = list.map(({ id, noteId, text }) => ({ id, noteId, text }));
        if (clean.length === 0) sessionStorage.removeItem(legacyDraftsKey(userEmail));
        else sessionStorage.setItem(legacyDraftsKey(userEmail), JSON.stringify(clean));
      } catch {
        // ignore quota errors
      }
    },
    [legacyDraftsKey],
  );

  const persistRevokedDrafts = useCallback(
    (
      userEmail: string,
      list: Array<{ id: string; noteId: string; title: string; text: string; copied?: boolean }>,
    ) => {
      try {
        const clean = list.map(({ id, noteId, title, text }) => ({ id, noteId, title, text }));
        if (clean.length === 0) sessionStorage.removeItem(revokedDraftsKey(userEmail));
        else sessionStorage.setItem(revokedDraftsKey(userEmail), JSON.stringify(clean));
      } catch {
        // ignore quota errors
      }
    },
    [revokedDraftsKey],
  );

  const recordRevokedDraft = useCallback(
    (noteId: string, text: string, titleHint?: string) => {
      if (!email || text.length === 0) return;
      const title =
        titleHint ??
        knownLiveNotesRef.current.get(noteId) ??
        notesRef.current.find((n) => n.id === noteId)?.title ??
        "Untitled";
      setRevokedDrafts((prev) => {
        const existing = prev.find((d) => d.noteId === noteId);
        if (existing) {
          if (existing.text === text || existing.text.endsWith(text)) return prev;
          const merged = `${existing.text}\n${text}`;
          const next = prev.map((d) =>
            d.noteId === noteId ? { ...d, title, text: merged, copied: false } : d,
          );
          persistRevokedDrafts(email, next);
          return next;
        }
        const next = [
          ...prev,
          { id: `${noteId}:${Date.now()}`, noteId, title, text, copied: false },
        ];
        persistRevokedDrafts(email, next);
        return next;
      });
    },
    [email, persistRevokedDrafts],
  );

  // Restore any un-dismissed revoked-note author drafts for the signed-in user
  useEffect(() => {
    if (!email) {
      setRevokedDrafts([]);
      return;
    }
    try {
      const raw = sessionStorage.getItem(revokedDraftsKey(email));
      if (!raw) {
        setRevokedDrafts([]);
        return;
      }
      const parsed = JSON.parse(raw) as unknown;
      if (Array.isArray(parsed)) {
        const valid = parsed.filter(
          (item): item is { id: string; noteId: string; title: string; text: string } =>
            Boolean(item) &&
            typeof item === "object" &&
            typeof (item as Record<string, unknown>).id === "string" &&
            typeof (item as Record<string, unknown>).noteId === "string" &&
            typeof (item as Record<string, unknown>).title === "string" &&
            typeof (item as Record<string, unknown>).text === "string" &&
            ((item as Record<string, unknown>).text as string).length > 0,
        );
        setRevokedDrafts(valid.map((d) => ({ ...d, copied: false })));
      }
    } catch {
      setRevokedDrafts([]);
    }
  }, [email, revokedDraftsKey]);

  // One-time recovery of unsynced author text from pre-v5 `chorus_room_v2_*` snapshots
  // (never replaying old provisional replica IDs; immediately clears old storage keys).
  useEffect(() => {
    if (!email) {
      setLegacyDrafts([]);
      return;
    }
    const existing: Array<{ id: string; noteId: string; text: string; copied?: boolean }> = [];
    try {
      const raw = sessionStorage.getItem(legacyDraftsKey(email));
      if (raw) {
        const parsed = JSON.parse(raw) as unknown;
        if (Array.isArray(parsed)) {
          for (const item of parsed) {
            if (
              item &&
              typeof item === "object" &&
              typeof (item as Record<string, unknown>).id === "string" &&
              typeof (item as Record<string, unknown>).noteId === "string" &&
              typeof (item as Record<string, unknown>).text === "string" &&
              ((item as Record<string, unknown>).text as string).length > 0
            ) {
              existing.push({
                id: (item as Record<string, unknown>).id as string,
                noteId: (item as Record<string, unknown>).noteId as string,
                text: (item as Record<string, unknown>).text as string,
                copied: false,
              });
            }
          }
        }
      }
    } catch {
      // ignore corrupt recovery store
    }

    const legacyPrefix = "chorus_room_v2_";
    const suffix = `_${email}`;
    const legacyKeys: string[] = [];
    try {
      for (let i = 0; i < sessionStorage.length; i++) {
        const k = sessionStorage.key(i);
        if (k && k.startsWith(legacyPrefix) && k.endsWith(suffix)) {
          legacyKeys.push(k);
        }
      }
    } catch {
      // ignore
    }

    let changed = false;
    for (const k of legacyKeys) {
      const noteId = k.slice(legacyPrefix.length, k.length - suffix.length);
      let draftText: string | null = null;
      try {
        const raw = sessionStorage.getItem(k);
        if (raw) draftText = extractLegacyRoomDraft(raw);
      } catch {
        draftText = null;
      }
      // Remove the obsolete v2 key BEFORE persisting the smaller recovery entry
      try {
        sessionStorage.removeItem(k);
      } catch {
        // ignore
      }
      if (draftText && !existing.some((d) => d.noteId === noteId && d.text === draftText)) {
        existing.push({
          id: `legacy:${noteId}:${Date.now()}:${existing.length}`,
          noteId,
          text: draftText,
          copied: false,
        });
        changed = true;
      }
    }

    if (changed) {
      persistLegacyDrafts(email, existing);
    }
    setLegacyDrafts(existing);
  }, [email, legacyDraftsKey, persistLegacyDrafts]);

  const persistLocalClient = useCallback(
    (noteId: string, rc: SyncClient) => {
      try {
        sessionStorage.setItem(storageKey(noteId), rc.save());
        inMemoryFallbackRef.current.delete(noteId);
        setStorageWarning(false);
      } catch {
        // Keep the live SyncClient in memory when sessionStorage is full so switching
        // notes or confirming revocation never loses unpersisted draft characters.
        inMemoryFallbackRef.current.set(noteId, rc);
        if (!storageWarningDismissedRef.current) {
          setStorageWarning(true);
        }
      }
    },
    [storageKey],
  );

  const syncUiFromClient = useCallback(() => {
    const rc = clientRef.current;
    setDocText(rc ? rc.getText() : "");
    setDocNodeCount(rc ? rc.getNodeCount() : 0);
    setHasUnsynced(rc ? rc.hasUnsyncedOps() : false);
    setCanUndo(rc ? rc.canUndo() : false);
    setCanRedo(rc ? rc.canRedo() : false);
    setRejectedDraftText(rc ? rc.getRejectedRecoveryText() : "");
  }, []);

  /**
   * Rescue ONLY the signed-in author's unacknowledged/recovery draft for a note whose
   * access ended (revoked or deleted), then wipe all stored snapshots for that note so
   * neither the published body nor stale local ops remain in `sessionStorage`.
   *
   * Uses `resetForRoom(noteId)` rather than `onRejected(...)` so edits typed while
   * `awaitingResync === true` (after an earlier rejection) are captured alongside prior
   * recovery text instead of being ignored.
   */
  const rescueAndClearRemovedNote = useCallback(
    (noteId: string, titleHint?: string) => {
      const activeRc =
        clientRef.current && clientRef.current.getRoomId() === noteId ? clientRef.current : null;
      const heldRc =
        pendingRemovalClientsRef.current.get(noteId) ??
        inMemoryFallbackRef.current.get(noteId) ??
        null;
      pendingRemovalClientsRef.current.delete(noteId);
      inMemoryFallbackRef.current.delete(noteId);

      let rc: SyncClient | null = activeRc ?? heldRc;
      if (!rc) {
        try {
          const saved = sessionStorage.getItem(storageKey(noteId));
          if (saved) rc = SyncClient.load(saved, { roomId: noteId });
        } catch {
          rc = null;
        }
      }

      const preflight = readPreflightDraft(noteId);
      let rescued = "";
      if (rc) {
        if (rc.hasUnsyncedOps() || rc.getRejectedRecoveryText().length > 0) {
          rc.resetForRoom(noteId);
          rescued = rc.getRejectedRecoveryText();
          rc.clearRejectedRecoveryText();
        } else if (activeRc) {
          rc.resetForRoom(noteId);
        }
      }

      // Free the removed note's storage keys BEFORE recording `revokedDrafts` so
      // `persistRevokedDrafts` has quota headroom when `sessionStorage` was full.
      try {
        sessionStorage.removeItem(storageKey(noteId));
        sessionStorage.removeItem(preflightKey(noteId));
      } catch {
        // ignore
      }

      const combined = rescued + preflight;
      if (combined.length > 0) {
        recordRevokedDraft(noteId, combined, titleHint);
      }

      if (selectedIdRef.current === noteId) {
        setPreflightDraftText("");
        if (activeRc) syncUiFromClient();
      }
    },
    [preflightKey, readPreflightDraft, recordRevokedDraft, storageKey, syncUiFromClient],
  );

  /**
   * Confirm with `NoteRoom` (source of truth for ACL and existence) that access truly
   * ended (`403`) or the note was deleted (`404`) BEFORE destroying any stored snapshot
   * on a sidebar diff — protecting authorized offline edits against out-of-order lists.
   */
  const confirmAndRescueRemovedNote = useCallback(
    (noteId: string, titleHint?: string) => {
      if (!email || confirmingRemovalRef.current.has(noteId)) return;
      const request = Symbol();
      confirmingRemovalRef.current.set(noteId, request);
      fetch(`/api/notes/${encodeURIComponent(noteId)}`, { credentials: "same-origin" })
        .then((res) => {
          if (confirmingRemovalRef.current.get(noteId) !== request) return;
          if (res.status !== 403 && res.status !== 404) return;
          if (notesRef.current.some((n) => n.id === noteId)) return;
          rescueAndClearRemovedNote(noteId, titleHint);
        })
        .catch(() => {
          // Transient network failure — keep stored & in-memory draft intact until confirmed.
        })
        .finally(() => {
          if (confirmingRemovalRef.current.get(noteId) !== request) return;
          confirmingRemovalRef.current.delete(noteId);
          pendingRemovalClientsRef.current.delete(noteId);
        });
    },
    [email, rescueAndClearRemovedNote],
  );

  /**
   * Apply a remote SyncClient update while preserving the user's textarea caret via
   * `fugue-lemmascript`'s verified `createAnchor` / `resolveAnchor` bijection.
   * Restores synchronously in `useLayoutEffect([docText])` only when visible text
   * actually changed, avoiding `requestAnimationFrame` races and stale anchors.
   */
  const runWithAnchoredCaret = useCallback(
    (noteId: string, mutate: (rc: SyncClient) => void) => {
      const rc = clientRef.current;
      if (!rc) return;
      const prevText = rc.getText();
      const el = textareaRef.current;
      const focused = el && document.activeElement === el;
      const hasSelection = Boolean(focused && el && el.selectionStart !== el.selectionEnd);
      const startAnchor = focused
        ? rc.createAnchor(rc.utf16ToOffset(el.selectionStart), hasSelection ? "left" : "right")
        : null;
      const endAnchor = focused
        ? rc.createAnchor(rc.utf16ToOffset(el.selectionEnd), "right")
        : null;

      mutate(rc);
      const nextText = rc.getText();
      if (focused && startAnchor && endAnchor && nextText !== prevText) {
        pendingSelectionRef.current = {
          start: startAnchor,
          end: endAnchor,
        };
      } else {
        pendingSelectionRef.current = null;
      }

      persistLocalClient(noteId, rc);
      if (nextText !== prevText) {
        // Flush DOM textarea + useLayoutEffect caret restore synchronously so a
        // concurrent local keystroke cannot diff stale textarea text against the new doc.
        flushSync(() => {
          syncUiFromClient();
        });
      } else {
        syncUiFromClient();
      }
    },
    [persistLocalClient, syncUiFromClient],
  );

  // Restore anchored caret/selection synchronously right after React commits docText updates
  useLayoutEffect(() => {
    const pending = pendingSelectionRef.current;
    const el = textareaRef.current;
    const rc = clientRef.current;
    if (!pending || !el || !rc || document.activeElement !== el) return;
    pendingSelectionRef.current = null;
    const nextStart = rc.offsetToUtf16(rc.resolveAnchor(pending.start));
    const nextEnd = Math.max(nextStart, rc.offsetToUtf16(rc.resolveAnchor(pending.end)));
    el.setSelectionRange(nextStart, nextEnd);
    lastSelectionRef.current = { start: nextStart, end: nextEnd };
  }, [docText]);

  // Native `beforeinput` listener captures exact pre-edit selection & inputType for ALL browser edits
  // (including Backspace / Delete, which React's synthetic `onBeforeInput` does not fire for).
  useEffect(() => {
    const el = textareaRef.current;
    if (!el || previewMode || !selectedId) return;
    const onNativeBeforeInput = (ev: InputEvent) => {
      if (composingRef.current) return;
      pendingInputHintRef.current = {
        prevSelectionStart: el.selectionStart,
        prevSelectionEnd: el.selectionEnd,
        inputType: typeof ev.inputType === "string" ? ev.inputType : undefined,
      };
    };
    el.addEventListener("beforeinput", onNativeBeforeInput);
    return () => {
      el.removeEventListener("beforeinput", onNativeBeforeInput);
    };
  }, [previewMode, selectedId]);

  // ── Live UserIndex WebSocket (Zero-polling sidebar!) ──────────────────────
  useEffect(() => {
    knownLiveNotesRef.current.clear();
    latestIndexRevRef.current = -1;
    hasInitializedSelectionRef.current = false;
    confirmingRemovalRef.current.clear();
    pendingRemovalClientsRef.current.clear();
    inMemoryFallbackRef.current.clear();
    pendingServerTitlesRef.current.clear();
    for (const timer of renameTimersRef.current.values()) {
      window.clearTimeout(timer);
    }
    renameTimersRef.current.clear();
    setShareNoteId(null);
    setConfirmDeleteNoteId(null);
    setShareBusy(false);
    if (!email) {
      setNotes([]);
      setNotesLoaded(false);
      setSelectedId(null);
      return;
    }

    let closed = false;
    let ws: WebSocket | null = null;
    let retryTimer: number | null = null;
    let hasLiveIndexUpdate = false;

    const applyIncomingNotes = (
      list: NoteSummary[],
      rev: number | undefined,
      authoritative: boolean,
    ) => {
      // Ignore any HTTP or WebSocket snapshot strictly older than what we already observed
      if (typeof rev === "number" && rev < latestIndexRevRef.current) {
        return;
      }
      if (typeof rev === "number") {
        latestIndexRevRef.current = rev;
      }
      if (authoritative) {
        hasLiveIndexUpdate = true;
      }
      const listIds = new Set(list.map((n) => n.id));

      if (authoritative) {
        // A return to the live list ends the previous removal attempt. Its delayed
        // response must neither rescue an older draft nor cancel a later check.
        for (const id of confirmingRemovalRef.current.keys()) {
          if (!listIds.has(id)) continue;
          confirmingRemovalRef.current.delete(id);
          pendingRemovalClientsRef.current.delete(id);
        }
        // Identify every note omitted from the authoritative live sidebar list (including
        // any persisted snapshots/preflight drafts in sessionStorage) and confirm removal
        // with NoteRoom (403/404) BEFORE destroying any stored snapshot.
        const omitted = new Map<string, string | undefined>();
        for (const [id, title] of knownLiveNotesRef.current) {
          if (!listIds.has(id)) {
            omitted.set(id, title);
          }
        }
        const suffix = `_${email}`;
        const syncPrefix = "chorus_sync_v5_";
        const preflightPrefix = "chorus_preflight_v1_";
        try {
          for (let i = 0; i < sessionStorage.length; i++) {
            const key = sessionStorage.key(i);
            if (!key || !key.endsWith(suffix)) continue;
            let storedNoteId: string | null = null;
            if (key.startsWith(syncPrefix)) {
              storedNoteId = key.slice(syncPrefix.length, key.length - suffix.length);
            } else if (key.startsWith(preflightPrefix)) {
              storedNoteId = key.slice(preflightPrefix.length, key.length - suffix.length);
            }
            if (storedNoteId && !listIds.has(storedNoteId) && !omitted.has(storedNoteId)) {
              const titleHint = notesRef.current.find((n) => n.id === storedNoteId)?.title;
              omitted.set(storedNoteId, titleHint);
            }
          }
        } catch {
          // ignore
        }

        for (const [id] of inMemoryFallbackRef.current) {
          if (!listIds.has(id) && !omitted.has(id)) {
            const titleHint = notesRef.current.find((n) => n.id === id)?.title;
            omitted.set(id, titleHint);
          }
        }

        for (const [removedId, titleHint] of omitted) {
          // Preserve the live active SyncClient in memory across the async 403/404
          // confirmation so switching `selectedId` cannot drop drafts that could not
          // fit into a full `sessionStorage`.
          if (clientRef.current && clientRef.current.getRoomId() === removedId) {
            pendingRemovalClientsRef.current.set(removedId, clientRef.current);
          }
          confirmAndRescueRemovedNote(removedId, titleHint);
        }

        knownLiveNotesRef.current = new Map(list.map((n) => [n.id, n.title]));
      }

      setNotes((prev) =>
        list.map((item) => {
          if (item.id === editingTitleIdRef.current) {
            pendingServerTitlesRef.current.set(item.id, item.title);
            const local = prev.find((p) => p.id === item.id);
            if (local) return { ...item, title: local.title };
          }
          return item;
        }),
      );
      setNotesLoaded(true);
      const isInitialSelection = !hasInitializedSelectionRef.current;
      hasInitializedSelectionRef.current = true;
      setSelectedId((prev) => {
        if (prev && listIds.has(prev)) return prev;
        // Never silently jump to another note when an open note is revoked or deleted —
        // otherwise keystrokes in flight spill into a different note!
        if (prev !== null) return null;
        return isInitialSelection ? (list[0]?.id ?? null) : null;
      });
    };

    // Initial HTTP fetch for instant first paint — never authoritative for removals, and
    // completely ignored if a live UserIndex WS frame has already arrived (or has newer rev).
    apiJson<{ email?: string; notes: NoteSummary[]; rev?: number }>("/api/notes")
      .then((res) => {
        if (closed) return;
        if (res.email && res.email !== email) {
          setEmail(res.email);
          return;
        }
        if (!hasLiveIndexUpdate) applyIncomingNotes(res.notes, res.rev, false);
      })
      .catch(() => {});

    const connect = () => {
      if (closed) return;
      ws = new WebSocket(`${wsOrigin()}/api/index/ws`);
      ws.onmessage = (ev) => {
        try {
          const msg = JSON.parse(String(ev.data)) as IndexServerMessage;
          if (msg.type === "notes") {
            if (msg.email && msg.email !== email) {
              // Session cookie switched accounts in another tab -> rebind cleanly!
              closed = true;
              ws?.close();
              setNotes([]);
              setNotesLoaded(false);
              setSelectedId(null);
              setEmail(msg.email);
              return;
            }
            applyIncomingNotes(msg.notes, msg.rev, true);
          }
        } catch {
          // ignore
        }
      };
      ws.onclose = () => {
        if (!closed) {
          // Check whether another tab signed out or switched accounts before reconnecting
          apiJson<{ email: string | null }>("/api/auth/me")
            .then((res) => {
              if (closed) return;
              if (res.email !== email) {
                setNotes([]);
                setNotesLoaded(false);
                setSelectedId(null);
                setEmail(res.email);
                return;
              }
              retryTimer = window.setTimeout(connect, 1500);
            })
            .catch(() => {
              if (!closed) retryTimer = window.setTimeout(connect, 1500);
            });
        }
      };
    };

    connect();

    return () => {
      closed = true;
      if (retryTimer) window.clearTimeout(retryTimer);
      ws?.close();
    };
  }, [confirmAndRescueRemovedNote, email]);

  // ── Load local SyncClient snapshot synchronously before paint (no Web Locks needed!) ──
  useLayoutEffect(() => {
    setWsConnected(false);
    setPeers([]);
    setRejectedDraftCopied(false);
    setPreflightDraftText(email && selectedId ? readPreflightDraft(selectedId) : "");
    composingRef.current = false;
    setComposingText(null);
    deferredRemoteRef.current = [];
    outboundChunksRef.current = [];
    chunkInFlightRef.current = false;

    if (!email || !selectedId) {
      clientRef.current = null;
      syncUiFromClient();
      return;
    }

    const noteId = selectedId;
    const cachedInMemory = inMemoryFallbackRef.current.get(noteId);
    let rc: SyncClient;
    if (cachedInMemory) {
      rc = cachedInMemory;
    } else {
      try {
        const saved = sessionStorage.getItem(storageKey(noteId));
        rc = saved ? SyncClient.load(saved, { roomId: noteId }) : new SyncClient({ roomId: noteId });
      } catch {
        rc = new SyncClient({ roomId: noteId });
      }
    }
    clientRef.current = rc;
    syncUiFromClient();
  }, [email, readPreflightDraft, selectedId, storageKey, syncUiFromClient]);

  const clearAckTimer = useCallback(() => {
    if (ackTimerRef.current !== null) {
      window.clearTimeout(ackTimerRef.current);
      ackTimerRef.current = null;
    }
  }, []);

  const armAckTimer = useCallback(
    (ws: WebSocket | null) => {
      clearAckTimer();
      if (!ws) return;
      ackTimerRef.current = window.setTimeout(() => {
        ackTimerRef.current = null;
        if (roomWsRef.current !== ws) return;
        try {
          ws.close();
        } catch {
          // ignore
        }
      }, 12_000);
    },
    [clearAckTimer],
  );

  const resetOutboundQueue = useCallback(() => {
    clearAckTimer();
    outboundChunksRef.current = [];
    chunkInFlightRef.current = false;
  }, [clearAckTimer]);

  const pumpOutboundQueue = useCallback(
    (ws: WebSocket | null) => {
      if (chunkInFlightRef.current || outboundChunksRef.current.length === 0) return;
      if (!ws || ws.readyState !== WebSocket.OPEN) return;
      const maxOps = Math.min(1_000, clientRef.current?.getServerMaxOpsPerMessage() ?? 1_000);
      const next = coalesceNextWireBatch(outboundChunksRef.current, maxOps);
      if (!next) return;
      chunkInFlightRef.current = true;
      const out: ClientRoomMessage = { type: "ops", ops: next };
      ws.send(JSON.stringify(out));
      armAckTimer(ws);
    },
    [armAckTimer],
  );

  const enqueueChunks = useCallback(
    (ws: WebSocket | null, chunks: FugueOp[][]) => {
      if (chunks.length === 0) return;
      for (const ops of chunks) {
        if (ops.length > 0) outboundChunksRef.current.push(ops);
      }
      pumpOutboundQueue(ws);
    },
    [pumpOutboundQueue],
  );

  // ── Live NoteRoom WebSocket + Dotted Version Vector Delta Sync ────────────
  useEffect(() => {
    if (!email || !selectedId || !online) {
      resetOutboundQueue();
      clientRef.current?.onDisconnect();
      roomWsRef.current?.close();
      roomWsRef.current = null;
      setWsConnected(false);
      setPeers([]);
      return;
    }

    let closed = false;
    let stopReconnect = false;
    let retryTimer: number | null = null;
    let reconnectDelayMs = 1_000;
    const noteId = selectedId;

    const connect = () => {
      if (closed || stopReconnect) return;
      if (!clientRef.current || clientRef.current.getRoomId() !== noteId) {
        clientRef.current = new SyncClient({ roomId: noteId });
      }
      const ws = new WebSocket(`${wsOrigin()}/api/notes/${encodeURIComponent(noteId)}/ws`);
      roomWsRef.current = ws;

      const scheduleOrRun = (fn: () => void) => {
        if (composingRef.current) {
          deferredRemoteRef.current.push(fn);
        } else {
          fn();
        }
      };

      const handleWelcome = (msg: SyncWelcomeMessage) => {
        if (closed || roomWsRef.current !== ws) return;
        let chunksToSend: FugueOp[][] = [];
        let mismatch = false;
        runWithAnchoredCaret(noteId, (rc) => {
          const res = rc.onWelcome(msg);
          if (res.mismatch) {
            mismatch = true;
            return;
          }
          chunksToSend = res.chunks;
        });
        if (mismatch) {
          stopReconnect = true;
          resetOutboundQueue();
          setWsConnected(false);
          setNotice({ kind: "denied", text: "Room identity mismatch — stopped syncing." });
          ws.close();
          return;
        }
        setWsConnected(true);
        resetOutboundQueue();
        if (chunksToSend.length > 0 && ws.readyState === WebSocket.OPEN) {
          enqueueChunks(ws, chunksToSend);
        } else {
          reconnectDelayMs = 1_000;
        }
      };

      const handleRemoteOps = (ops: FugueOp[]) => {
        if (closed || roomWsRef.current !== ws) return;
        runWithAnchoredCaret(noteId, (rc) => {
          rc.onRemoteOps(ops);
        });
      };

      const handleRejected = (msg: SyncRejectedMessage) => {
        if (closed || roomWsRef.current !== ws) return;
        const rc = clientRef.current;
        if (!rc) return;
        const prevText = rc.getText();
        const rb = rc.onRejected(msg);
        if (rb.ignored) return;
        resetOutboundQueue();
        setWsConnected(false);
        setNotice({ kind: "denied", text: rb.reason });
        if (rb.rejectedText.length > 0) {
          setRejectedDraftCopied(false);
        }
        persistLocalClient(noteId, rc);
        if (rc.getText() !== prevText) {
          flushSync(() => {
            syncUiFromClient();
          });
        } else {
          syncUiFromClient();
        }
        if (ws.readyState === WebSocket.OPEN) {
          ws.send(JSON.stringify(rb.resyncHello));
          armAckTimer(ws);
        }
      };

      const handleRevoked = (reason: string) => {
        if (closed || roomWsRef.current !== ws) return;
        stopReconnect = true;
        resetOutboundQueue();
        setWsConnected(false);
        setNotice({ kind: "denied", text: reason });
        rescueAndClearRemovedNote(noteId);
        setSelectedId((prev) => (prev === noteId ? null : prev));
        ws.close();
      };

      ws.onopen = () => {
        if (closed) return;
        const cur = clientRef.current ?? new SyncClient({ roomId: noteId });
        clientRef.current = cur;
        ws.send(JSON.stringify(cur.createHelloMessage()));
        armAckTimer(ws);
      };

      ws.onmessage = (ev) => {
        if (closed) return;
        let rawMsg: unknown;
        try {
          rawMsg = JSON.parse(String(ev.data));
        } catch {
          return;
        }

        const syncMsg = parseServerMessage(rawMsg, { maxOps: 200_000 });
        if (syncMsg) {
          if (syncMsg.type === "welcome") {
            scheduleOrRun(() => handleWelcome(syncMsg));
            return;
          }
          if (syncMsg.type === "ack") {
            clearAckTimer();
            chunkInFlightRef.current = false;
            const rc = clientRef.current;
            if (rc) {
              const { needsResync } = rc.onAck(syncMsg.keys);
              reconnectDelayMs = 1_000;
              persistLocalClient(noteId, rc);
              syncUiFromClient();
              if (needsResync && ws.readyState === WebSocket.OPEN) {
                resetOutboundQueue();
                setWsConnected(false);
                ws.send(JSON.stringify(rc.createHelloMessage()));
                armAckTimer(ws);
              } else {
                pumpOutboundQueue(ws);
              }
            }
            return;
          }
          if (syncMsg.type === "ops") {
            scheduleOrRun(() => handleRemoteOps(syncMsg.ops));
            return;
          }
          if (syncMsg.type === "rejected") {
            scheduleOrRun(() => handleRejected(syncMsg));
            return;
          }
        }

        if (!rawMsg || typeof rawMsg !== "object" || Array.isArray(rawMsg)) return;
        const chorusMsg = rawMsg as Record<string, unknown>;

        if (chorusMsg.type === "meta" && chorusMsg.note && typeof chorusMsg.note === "object") {
          const note = chorusMsg.note as NoteSummary;
          setNotes((prev) =>
            prev.map((n) => {
              if (n.id !== note.id) return n;
              if (n.id === editingTitleIdRef.current) {
                pendingServerTitlesRef.current.set(note.id, note.title);
                return { ...note, title: n.title };
              }
              return note;
            }),
          );
          return;
        }

        if (chorusMsg.type === "presence" && Array.isArray(chorusMsg.peers)) {
          setPeers(chorusMsg.peers as PresencePeer[]);
          return;
        }

        if (chorusMsg.type === "revoked") {
          const reason =
            typeof chorusMsg.reason === "string"
              ? chorusMsg.reason
              : "Your access to this note was revoked.";
          scheduleOrRun(() => handleRevoked(reason));
          return;
        }

        if (chorusMsg.type === "deleted") {
          stopReconnect = true;
          resetOutboundQueue();
          rescueAndClearRemovedNote(noteId);
          setSelectedId((prev) => (prev === noteId ? null : prev));
          setNotice({ kind: "denied", text: "This note was deleted." });
          ws.close();
          return;
        }

        if (chorusMsg.type === "error" && typeof chorusMsg.message === "string") {
          setNotice({ kind: "denied", text: chorusMsg.message });
        }
      };

      ws.onclose = (ev) => {
        if (roomWsRef.current === ws) {
          roomWsRef.current = null;
          resetOutboundQueue();
          setWsConnected(false);
          clientRef.current?.onDisconnect();
        }
        if (!closed && online && !stopReconnect && ev.code !== 1008) {
          const delay = reconnectDelayMs;
          reconnectDelayMs = Math.min(reconnectDelayMs * 2, 15_000);
          retryTimer = window.setTimeout(connect, delay);
        }
      };
    };

    connect();

    return () => {
      closed = true;
      deferredRemoteRef.current = [];
      resetOutboundQueue();
      if (retryTimer) window.clearTimeout(retryTimer);
      clientRef.current?.onDisconnect();
      roomWsRef.current?.close();
      roomWsRef.current = null;
      setWsConnected(false);
    };
  }, [
    armAckTimer,
    clearAckTimer,
    email,
    enqueueChunks,
    online,
    persistLocalClient,
    pumpOutboundQueue,
    rescueAndClearRemovedNote,
    resetOutboundQueue,
    runWithAnchoredCaret,
    selectedId,
    syncUiFromClient,
  ]);

  // Warn before closing a tab with unsent edits (sessionStorage dies with the tab)
  useEffect(() => {
    const onBeforeUnload = (e: BeforeUnloadEvent) => {
      if (clientRef.current?.hasUnsyncedOps()) {
        e.preventDefault();
        e.returnValue = "";
      }
    };
    window.addEventListener("beforeunload", onBeforeUnload);
    return () => window.removeEventListener("beforeunload", onBeforeUnload);
  }, []);

  // Keyboard shortcuts: Cmd/Ctrl + \ toggles sidebar
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key === "\\") {
        e.preventDefault();
        setSidebarOpen((o) => !o);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const flushLocalResult = (chunks: FugueOp[][]) => {
    if (!selectedId || !clientRef.current) return;
    persistLocalClient(selectedId, clientRef.current);
    syncUiFromClient();
    const ws = roomWsRef.current;
    if (online && chunks.length > 0 && ws && ws.readyState === WebSocket.OPEN) {
      enqueueChunks(ws, chunks);
    }
  };

  /**
   * Selection-aware local text edit with deterministic `maxNodes` preflight:
   * prevents an over-capacity replacement from deleting selected text or wiping undo
   * when we already know the server cap cannot fit the inserted characters.
   */
  const applyLocalEditorChange = (nextText: string, hint?: TextEditHint) => {
    const rc = clientRef.current;
    if (!rc) return;
    const prevText = rc.getText();
    if (prevText === nextText) return;

    const plan = planTextEdit(prevText, nextText, hint);
    if (plan && plan.insertText.length > 0 && online && rc.isConnected()) {
      const insertCount = Array.from(plan.insertText).length;
      const effectiveMaxNodes = rc.getServerMaxNodes() ?? MAX_DOC_NODES;
      if (rc.getNodeCount() + insertCount > effectiveMaxNodes) {
        setNotice({
          kind: "denied",
          text: `document size limit (${effectiveMaxNodes} nodes) exceeded`,
        });
        setPreflightDraftText((prev) => {
          const next = prev + plan.insertText;
          if (selectedId) writePreflightDraft(selectedId, next);
          return next;
        });
        setRejectedDraftCopied(false);
        // Restore textarea to the untouched document text and pre-edit selection
        const el = textareaRef.current;
        if (el) {
          const restoreStart = plan.utf16Start;
          const restoreEnd = plan.utf16End;
          el.value = prevText;
          el.setSelectionRange(restoreStart, restoreEnd);
          lastSelectionRef.current = { start: restoreStart, end: restoreEnd };
        }
        return;
      }
    }

    const { chunks } = rc.applyTextEdit(nextText, hint);
    flushLocalResult(chunks);
    sendCursorAnchor();
  };

  const runLocalUndoRedo = (kind: "undo" | "redo", focusTextarea = false) => {
    if (composingRef.current) return;
    const rc = clientRef.current;
    if (!rc) return;
    const curNote = notesRef.current.find((n) => n.id === selectedIdRef.current);
    if (curNote?.myRole === "viewer" && online) return;
    if (online && rc.isConnected()) {
      const insertCount = kind === "undo" ? rc.peekUndoInsertCount() : rc.peekRedoInsertCount();
      const effectiveMaxNodes = rc.getServerMaxNodes() ?? MAX_DOC_NODES;
      if (insertCount > 0 && rc.getNodeCount() + insertCount > effectiveMaxNodes) {
        setNotice({
          kind: "denied",
          text: `document size limit (${effectiveMaxNodes} nodes) exceeded`,
        });
        return;
      }
    }
    const prevText = rc.getText();
    const { chunks, caretAnchor } = kind === "undo" ? rc.undo() : rc.redo();
    if (caretAnchor && rc.getText() !== prevText) {
      pendingSelectionRef.current = { start: caretAnchor, end: caretAnchor };
      if (focusTextarea && textareaRef.current) {
        textareaRef.current.focus();
      }
    } else {
      pendingSelectionRef.current = null;
    }
    flushLocalResult(chunks);
  };

  const sendCursorAnchor = () => {
    const rc = clientRef.current;
    const el = textareaRef.current;
    const ws = roomWsRef.current;
    if (!rc || !el || !online || !ws || ws.readyState !== WebSocket.OPEN) return;
    const anchor = rc.createAnchor(rc.utf16ToOffset(el.selectionStart), "right");
    const msg: ClientRoomMessage = { type: "cursor", anchor };
    ws.send(JSON.stringify(msg));
  };

  // Auto-close the Share modal if the pinned note disappears (e.g. deleted by a co-owner)
  useEffect(() => {
    if (shareNoteId && !notes.some((n) => n.id === shareNoteId)) {
      setShareNoteId(null);
      setConfirmDeleteNoteId(null);
      setShareBusy(false);
    }
  }, [notes, shareNoteId]);

  if (!authReady) return null;

  // ── Email OTP Sign-In ─────────────────────────────────────────────────────
  if (!email) {
    return (
      <div className="auth-page">
        <div className="corner-toggle">
          <button
            className="icon-btn"
            onClick={toggleTheme}
            title={`Switch to ${theme === "light" ? "dark" : "light"} mode`}
            aria-label="Toggle theme"
          >
            <ThemeIcon theme={theme} />
          </button>
        </div>

        <div className="auth-card">
          <div className="mark">C</div>
          <h1>Chorus</h1>
          <p className="auth-sub">Collaborative notes.</p>

          {authStep === "email" ? (
            <form
              className="auth-form"
              onSubmit={async (e) => {
                e.preventDefault();
                setAuthError(null);
                if (!isValidEmail(emailInput)) {
                  setAuthError("Please enter a valid email address.");
                  return;
                }
                setAuthBusy(true);
                try {
                  const res = await apiJson<{ ok: true; devCode?: string }>("/api/auth/start", {
                    method: "POST",
                    body: JSON.stringify({ email: emailInput }),
                  });
                  setDevCode(res.devCode ?? null);
                  setCodeInput("");
                  setAuthStep("code");
                } catch (err) {
                  setAuthError(err instanceof Error ? err.message : String(err));
                } finally {
                  setAuthBusy(false);
                }
              }}
            >
              <input
                className="input-field"
                type="email"
                autoFocus
                required
                placeholder="Email"
                value={emailInput}
                onChange={(e) => setEmailInput(e.target.value)}
              />
              {authError && <div className="inline-banner denied">{authError}</div>}
              <button className="primary-btn" type="submit" disabled={authBusy}>
                {authBusy ? "Sending code…" : "Continue"}
              </button>
            </form>
          ) : (
            <form
              className="auth-form"
              onSubmit={async (e) => {
                e.preventDefault();
                setAuthError(null);
                setAuthBusy(true);
                try {
                  const res = await apiJson<{ ok: true; email: string }>("/api/auth/verify", {
                    method: "POST",
                    body: JSON.stringify({ code: codeInput }),
                  });
                  setEmail(res.email);
                  broadcastAuthChange(res.email);
                  setAuthStep("email");
                  setDevCode(null);
                  setCodeInput("");
                } catch (err) {
                  setAuthError(err instanceof Error ? err.message : String(err));
                } finally {
                  setAuthBusy(false);
                }
              }}
            >
              <input
                className="input-field otp-input"
                type="text"
                inputMode="numeric"
                autoFocus
                required
                maxLength={6}
                placeholder="000000"
                value={codeInput}
                onChange={(e) => setCodeInput(e.target.value.replace(/\D/g, "").slice(0, 6))}
              />
              {devCode && (
                <div className="dev-code-hint">
                  <span>
                    Local dev code: <code>{devCode}</code>
                  </span>
                  <button
                    type="button"
                    className="text-link"
                    onClick={() => setCodeInput(devCode)}
                  >
                    Fill
                  </button>
                </div>
              )}
              {authError && <div className="inline-banner denied">{authError}</div>}
              <button className="primary-btn" type="submit" disabled={authBusy}>
                {authBusy ? "Verifying…" : "Sign in"}
              </button>
              <div className="auth-foot">
                <span>{emailInput.trim().toLowerCase()}</span>
                <button
                  type="button"
                  className="text-link"
                  onClick={() => {
                    setAuthStep("email");
                    setAuthError(null);
                    setDevCode(null);
                  }}
                >
                  Change email
                </button>
              </div>
            </form>
          )}
        </div>
      </div>
    );
  }

  const activeNote = notes.find((n) => n.id === selectedId) ?? null;
  const shareNote = shareNoteId ? (notes.find((n) => n.id === shareNoteId) ?? null) : null;
  const filteredNotes = notes.filter((n) =>
    n.title.toLowerCase().includes(search.trim().toLowerCase()),
  );
  const isViewer = activeNote?.myRole === "viewer";
  const shareIsOwner = shareNote?.myRole === "owner";

  // Unique remote live peers for header presence stack
  const liveRemotePeers = peers.filter(
    (p, idx, arr) =>
      p.email !== email && arr.findIndex((x) => x.email === p.email) === idx,
  );

  const syncState: "synced" | "syncing" | "offline" = !online
    ? "offline"
    : wsConnected && !hasUnsynced
      ? "synced"
      : "syncing";

  const syncTitle = !online
    ? "Offline (edits saved locally) — click to reconnect & merge"
    : !wsConnected
      ? "Connecting…"
      : hasUnsynced
        ? "Syncing edits… — click to work offline"
        : "Live sync connected — click to work offline";

  const handleCreateNote = async () => {
    try {
      const created = await apiJson<NoteSummary & { indexRev?: number }>("/api/notes", {
        method: "POST",
        body: JSON.stringify({ title: "Untitled" }),
      });
      const { indexRev, ...summary } = created;
      if (typeof indexRev === "number" && indexRev < latestIndexRevRef.current) {
        // A strictly newer UserIndex snapshot already landed: select the note only if
        // that newer snapshot still includes it (never resurrect a note deleted elsewhere).
        if (notesRef.current.some((n) => n.id === summary.id)) {
          setSelectedId(summary.id);
          setPreviewMode(false);
          setNotice(null);
          if (isMobileViewport()) setSidebarOpen(false);
        }
        return;
      }
      if (typeof indexRev === "number") {
        latestIndexRevRef.current = indexRev;
      }
      setNotes((prev) => [summary, ...prev.filter((n) => n.id !== summary.id)]);
      setNotesLoaded(true);
      hasInitializedSelectionRef.current = true;
      setSelectedId(summary.id);
      setPreviewMode(false);
      setNotice(null);
      if (isMobileViewport()) setSidebarOpen(false);
    } catch (err) {
      setNotice({ kind: "denied", text: err instanceof Error ? err.message : String(err) });
    }
  };

  return (
    <div className="shell">
      {sidebarOpen && (
        <div
          className="rail-backdrop"
          aria-hidden="true"
          onClick={() => setSidebarOpen(false)}
        />
      )}

      {/* ── Borderless Sidebar ──────────────────────────────────────────── */}
      <aside className={`rail ${sidebarOpen ? "" : "collapsed"}`}>
        <div className="rail-head">
          <span className="wordmark">Chorus</span>
          <button
            className="icon-btn"
            onClick={handleCreateNote}
            title="New note"
            aria-label="New note"
          >
            <PlusIcon />
          </button>
        </div>

        <div className="rail-search">
          <input
            placeholder="Search"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
        </div>

        <div className="doc-list">
          {filteredNotes.map((n) => (
            <button
              key={n.id}
              className={`doc-row ${n.id === selectedId ? "active" : ""}`}
              onClick={() => {
                setSelectedId(n.id);
                setNotice(null);
                if (isMobileViewport()) setSidebarOpen(false);
              }}
            >
              <div className="doc-row-title">{n.title || "Untitled"}</div>
              <div className="doc-row-sub">
                <span>{n.members.length > 1 ? `${n.members.length} people` : "Private"}</span>
                {n.myRole !== "owner" && <span>{n.myRole}</span>}
              </div>
            </button>
          ))}

          {filteredNotes.length === 0 && (
            <div style={{ padding: "14px 10px", fontSize: 12.5, color: "var(--placeholder)" }}>
              {notes.length === 0 ? "No notes yet." : "No matches."}
            </div>
          )}
        </div>

        <div className="rail-foot">
          <span className="rail-email" title={email}>
            {email}
          </span>
          <button
            className="ghost-text-btn"
            disabled={signOutBusy}
            onClick={async () => {
              if (signOutBusy) return;
              setSignOutBusy(true);
              try {
                await apiJson("/api/auth/logout", { method: "POST" });
              } catch {
                setNotice({
                  kind: "denied",
                  text: "Sign out failed — please check your connection and try again.",
                });
                setSignOutBusy(false);
                return;
              }
              try {
                const suffix = `_${email}`;
                for (let i = sessionStorage.length - 1; i >= 0; i--) {
                  const k = sessionStorage.key(i);
                  if (
                    k &&
                    (k.startsWith("chorus_sync_v5_") ||
                      k.startsWith("chorus_preflight_v1_") ||
                      k.startsWith("chorus_room_v2_")) &&
                    k.endsWith(suffix)
                  ) {
                    sessionStorage.removeItem(k);
                  }
                }
                sessionStorage.removeItem(revokedDraftsKey(email));
                sessionStorage.removeItem(legacyDraftsKey(email));
              } catch {
                // ignore
              }
              setRevokedDrafts([]);
              setLegacyDrafts([]);
              pendingRemovalClientsRef.current.clear();
              inMemoryFallbackRef.current.clear();
              setEmail(null);
              setNotes([]);
              setSelectedId(null);
              setSignOutBusy(false);
              broadcastAuthChange(null);
            }}
          >
            {signOutBusy ? "Signing out…" : "Sign out"}
          </button>
        </div>
      </aside>

      {/* ── Dropbox Paper Canvas ────────────────────────────────────────── */}
      <main className="paper-main">
        <header className="paper-header">
          <div className="header-group">
            <button
              className="icon-btn"
              onClick={() => setSidebarOpen((o) => !o)}
              title="Toggle sidebar (⌘\)"
              aria-label="Toggle sidebar"
            >
              <SidebarIcon />
            </button>
          </div>

          <div className="header-group">
            {activeNote && (
              <>
                {liveRemotePeers.length > 0 ? (
                  <div className="avatar-stack">
                    {liveRemotePeers.slice(0, 4).map((p) => {
                      const pos =
                        p.anchor && clientRef.current
                          ? clientRef.current.resolveAnchor(p.anchor)
                          : null;
                      return (
                        <span
                          key={p.email}
                          className="avatar-dot live"
                          style={{ background: p.color }}
                          title={
                            pos !== null
                              ? `${p.email} · live (cursor at ${pos})`
                              : `${p.email} · live`
                          }
                        >
                          {p.email[0]}
                        </span>
                      );
                    })}
                  </div>
                ) : (
                  activeNote.members.length > 1 && (
                    <div className="avatar-stack">
                      {activeNote.members.slice(0, 4).map((m) => (
                        <span key={m.email} className="avatar-dot" title={`${m.email} (${m.role})`}>
                          {m.email[0]}
                        </span>
                      ))}
                    </div>
                  )
                )}

                <button
                  className="pill-btn"
                  onClick={() => {
                    setShareMsg(null);
                    setConfirmDeleteNoteId(null);
                    setShareNoteId(activeNote.id);
                  }}
                >
                  Share
                </button>

                <button
                  className={`icon-btn ${
                    syncState === "offline"
                      ? "sync-off"
                      : syncState === "syncing"
                        ? "sync-busy"
                        : "sync-idle"
                  }`}
                  onClick={() => setOnline((v) => !v)}
                  title={syncTitle}
                  aria-label={syncTitle}
                >
                  <SyncIcon state={syncState} />
                </button>

                <button
                  className={`icon-btn ${previewMode ? "active" : ""}`}
                  onClick={() => setPreviewMode((p) => !p)}
                  title={previewMode ? "Edit" : "Preview Markdown"}
                  aria-label={previewMode ? "Edit" : "Preview Markdown"}
                >
                  <PreviewIcon preview={previewMode} />
                </button>
              </>
            )}

            <button
              className="icon-btn"
              onClick={toggleTheme}
              title={`Switch to ${theme === "light" ? "dark" : "light"} mode`}
              aria-label={`Switch to ${theme === "light" ? "dark" : "light"} mode`}
            >
              <ThemeIcon theme={theme} />
            </button>
          </div>
        </header>

        <div className="paper-scroll">
          <div className="paper-sheet">
            {notice && (
              <div className={`inline-banner ${notice.kind}`}>
                <span>{notice.text}</span>
                <button className="ghost-text-btn" onClick={() => setNotice(null)}>
                  ×
                </button>
              </div>
            )}

            {storageWarning && (
              <div className="inline-banner denied">
                <span>Browser storage is full — offline backup could not be saved locally.</span>
                <button
                  className="ghost-text-btn"
                  onClick={() => {
                    storageWarningDismissedRef.current = true;
                    setStorageWarning(false);
                  }}
                >
                  Dismiss
                </button>
              </div>
            )}

            {revokedDrafts.map((draft) => (
              <div
                key={draft.id}
                className="inline-banner denied"
                data-testid="revoked-draft-banner"
              >
                <span>
                  Unsaved draft from &ldquo;{draft.title || "Untitled"}&rdquo; was preserved after
                  access ended.
                </span>
                <div className="header-group">
                  <button
                    className="ghost-text-btn"
                    onClick={async () => {
                      try {
                        await navigator.clipboard.writeText(draft.text);
                        setRevokedDrafts((prev) =>
                          prev.map((d) => (d.id === draft.id ? { ...d, copied: true } : d)),
                        );
                      } catch {
                        // ignore clipboard errors
                      }
                    }}
                  >
                    {draft.copied ? "Copied!" : "Copy unsaved text"}
                  </button>
                  <button
                    className="ghost-text-btn"
                    onClick={() => {
                      setRevokedDrafts((prev) => {
                        const next = prev.filter((d) => d.id !== draft.id);
                        if (email) persistRevokedDrafts(email, next);
                        return next;
                      });
                    }}
                  >
                    Dismiss
                  </button>
                </div>
              </div>
            ))}

            {legacyDrafts.map((draft) => {
              const title = notes.find((n) => n.id === draft.noteId)?.title;
              return (
                <div
                  key={draft.id}
                  className="inline-banner denied"
                  data-testid="legacy-upgrade-draft-banner"
                >
                  <span>
                    {title
                      ? `Unsaved draft from “${title}” (previous Chorus version) was recovered locally.`
                      : "Unsaved draft from a previous Chorus version was recovered locally."}
                  </span>
                  <div className="header-group">
                    <button
                      className="ghost-text-btn"
                      onClick={async () => {
                        try {
                          await navigator.clipboard.writeText(draft.text);
                          setLegacyDrafts((prev) =>
                            prev.map((d) => (d.id === draft.id ? { ...d, copied: true } : d)),
                          );
                        } catch {
                          // ignore clipboard errors
                        }
                      }}
                    >
                      {draft.copied ? "Copied!" : "Copy unsaved text"}
                    </button>
                    <button
                      className="ghost-text-btn"
                      onClick={() => {
                        setLegacyDrafts((prev) => {
                          const next = prev.filter((d) => d.id !== draft.id);
                          if (email) persistLegacyDrafts(email, next);
                          return next;
                        });
                      }}
                    >
                      Dismiss
                    </button>
                  </div>
                </div>
              );
            })}

            {(rejectedDraftText || preflightDraftText) && (
              <div className="inline-banner denied" data-testid="rejected-draft-banner">
                <span>Your unsaved draft was preserved locally before rollback.</span>
                <div className="header-group">
                  <button
                    className="ghost-text-btn"
                    onClick={async () => {
                      const combined = rejectedDraftText + preflightDraftText;
                      try {
                        await navigator.clipboard.writeText(combined);
                        setRejectedDraftCopied(true);
                      } catch {
                        // ignore clipboard errors
                      }
                    }}
                  >
                    {rejectedDraftCopied ? "Copied!" : "Copy unsaved text"}
                  </button>
                  <button
                    className="ghost-text-btn"
                    onClick={() => {
                      const rc = clientRef.current;
                      if (rc) {
                        rc.clearRejectedRecoveryText();
                        if (selectedId) persistLocalClient(selectedId, rc);
                      }
                      if (selectedId) writePreflightDraft(selectedId, "");
                      setRejectedDraftText("");
                      setPreflightDraftText("");
                      setRejectedDraftCopied(false);
                    }}
                  >
                    Dismiss
                  </button>
                </div>
              </div>
            )}

            {activeNote ? (
              <Fragment key={activeNote.id}>
                <input
                  className="paper-title"
                  value={activeNote.title}
                  readOnly={isViewer}
                  placeholder="Untitled"
                  onFocus={() => {
                    editingTitleIdRef.current = activeNote.id;
                  }}
                  onBlur={() => {
                    const noteId = activeNote.id;
                    if (editingTitleIdRef.current === noteId) {
                      editingTitleIdRef.current = null;
                    }
                    const pendingTitle = pendingServerTitlesRef.current.get(noteId);
                    if (pendingTitle !== undefined) {
                      pendingServerTitlesRef.current.delete(noteId);
                      setNotes((prev) =>
                        prev.map((n) => (n.id === noteId ? { ...n, title: pendingTitle } : n)),
                      );
                    }
                  }}
                  onChange={(e) => {
                    const nextTitle = e.target.value;
                    const noteId = activeNote.id;
                    editingTitleIdRef.current = noteId;
                    pendingServerTitlesRef.current.delete(noteId);
                    setNotes((prev) =>
                      prev.map((n) => (n.id === noteId ? { ...n, title: nextTitle } : n)),
                    );
                    const prevTimer = renameTimersRef.current.get(noteId);
                    if (prevTimer !== undefined) window.clearTimeout(prevTimer);
                    const timer = window.setTimeout(async () => {
                      renameTimersRef.current.delete(noteId);
                      try {
                        await apiJson(`/api/notes/${encodeURIComponent(noteId)}`, {
                          method: "PATCH",
                          body: JSON.stringify({ title: nextTitle }),
                        });
                      } catch (err) {
                        setNotice({
                          kind: "denied",
                          text: err instanceof Error ? err.message : String(err),
                        });
                      }
                    }, 300);
                    renameTimersRef.current.set(noteId, timer);
                  }}
                />

                {previewMode ? (
                  <MarkdownPreview text={docText} />
                ) : (
                  <textarea
                    ref={textareaRef}
                    className="paper-body"
                    value={composingText ?? docText}
                    readOnly={isViewer && online}
                    placeholder={isViewer ? "View-only note." : "Start writing…"}
                    onSelect={(e) => {
                      lastSelectionRef.current = {
                        start: e.currentTarget.selectionStart,
                        end: e.currentTarget.selectionEnd,
                      };
                      sendCursorAnchor();
                    }}
                    onKeyUp={(e) => {
                      lastSelectionRef.current = {
                        start: e.currentTarget.selectionStart,
                        end: e.currentTarget.selectionEnd,
                      };
                      sendCursorAnchor();
                    }}
                    onClick={(e) => {
                      lastSelectionRef.current = {
                        start: e.currentTarget.selectionStart,
                        end: e.currentTarget.selectionEnd,
                      };
                      sendCursorAnchor();
                    }}
                    onFocus={(e) => {
                      lastSelectionRef.current = {
                        start: e.currentTarget.selectionStart,
                        end: e.currentTarget.selectionEnd,
                      };
                    }}
                    onCompositionStart={(e) => {
                      composingRef.current = true;
                      compStartSelectionRef.current = {
                        start: e.currentTarget.selectionStart,
                        end: e.currentTarget.selectionEnd,
                      };
                      pendingInputHintRef.current = null;
                      setComposingText(e.currentTarget.value);
                    }}
                    onCompositionEnd={(e) => {
                      composingRef.current = false;
                      const el = e.currentTarget;
                      const finalValue = el.value;
                      const compSel = compStartSelectionRef.current;
                      compStartSelectionRef.current = null;
                      setComposingText(null);
                      pendingSelectionRef.current = null;
                      applyLocalEditorChange(
                        finalValue,
                        compSel
                          ? {
                              prevSelectionStart: compSel.start,
                              prevSelectionEnd: compSel.end,
                              inputType: "insertFromComposition",
                              nextSelectionStart: el.selectionStart,
                              nextSelectionEnd: el.selectionEnd,
                            }
                          : undefined,
                      );
                      lastSelectionRef.current = {
                        start: el.selectionStart,
                        end: el.selectionEnd,
                      };
                      const queued = deferredRemoteRef.current.splice(0);
                      for (const fn of queued) fn();
                    }}
                    onKeyDown={(e) => {
                      lastSelectionRef.current = {
                        start: e.currentTarget.selectionStart,
                        end: e.currentTarget.selectionEnd,
                      };
                      if (isViewer && online) return;
                      const mod = e.metaKey || e.ctrlKey;
                      if (!mod) return;
                      const key = e.key.toLowerCase();
                      if (key === "z" && !e.shiftKey) {
                        e.preventDefault();
                        runLocalUndoRedo("undo");
                      } else if ((key === "z" && e.shiftKey) || key === "y") {
                        e.preventDefault();
                        runLocalUndoRedo("redo");
                      }
                    }}
                    onChange={(e) => {
                      if (composingRef.current || (e.nativeEvent as InputEvent).isComposing) {
                        setComposingText(e.target.value);
                        return;
                      }
                      pendingSelectionRef.current = null;
                      const el = e.target;
                      const captured = pendingInputHintRef.current;
                      pendingInputHintRef.current = null;
                      const prevSel = captured ?? {
                        prevSelectionStart: lastSelectionRef.current.start,
                        prevSelectionEnd: lastSelectionRef.current.end,
                      };
                      applyLocalEditorChange(el.value, {
                        ...prevSel,
                        nextSelectionStart: el.selectionStart,
                        nextSelectionEnd: el.selectionEnd,
                      });
                      lastSelectionRef.current = {
                        start: el.selectionStart,
                        end: el.selectionEnd,
                      };
                    }}
                  />
                )}
              </Fragment>
            ) : notesLoaded ? (
              <div className="empty-paper">
                <h2>{notes.length > 0 ? "Select a note" : "Write Together"}</h2>
                <p>
                  {notes.length > 0
                    ? "Choose a note from the sidebar, or create a new one."
                    : "Create a note and invite collaborators by email. Edits merge in real time with Fugue CRDT, even across offline sessions. Backed by LemmaScript and Cloudflare."}
                </p>
                <button
                  className="primary-btn"
                  style={{ padding: "10px 20px" }}
                  onClick={handleCreateNote}
                >
                  New note
                </button>
              </div>
            ) : null}
          </div>
        </div>

        {activeNote && (
          <footer className="paper-footer">
            <span>
              {wordCount(docText)} words
              {docNodeCount >= Math.floor(MAX_DOC_NODES * 0.75)
                ? ` · ${docNodeCount.toLocaleString()}/${MAX_DOC_NODES.toLocaleString()} node limit`
                : ""}
            </span>
            <div className="header-group">
              {canUndo && !(isViewer && online) && (
                <button
                  className="ghost-text-btn"
                  onClick={() => runLocalUndoRedo("undo", true)}
                >
                  Undo
                </button>
              )}
              {canRedo && !(isViewer && online) && (
                <button
                  className="ghost-text-btn"
                  onClick={() => runLocalUndoRedo("redo", true)}
                >
                  Redo
                </button>
              )}
            </div>
          </footer>
        )}
      </main>

      {/* ── Share by Email Modal (pinned strictly to shareNoteId) ───────── */}
      {shareNote && (
        <div
          className="modal-backdrop"
          onClick={() => {
            setShareNoteId(null);
            setConfirmDeleteNoteId(null);
          }}
        >
          <div className="modal-card" onClick={(e) => e.stopPropagation()}>
            <div className="modal-head">
              <h3>Share &ldquo;{shareNote.title || "Untitled"}&rdquo;</h3>
              <button
                className="ghost-text-btn"
                onClick={() => {
                  setShareNoteId(null);
                  setConfirmDeleteNoteId(null);
                }}
              >
                Done
              </button>
            </div>

            {shareMsg && (
              <div className={`inline-banner ${shareMsg.kind}`} style={{ marginBottom: 14 }}>
                <span>{shareMsg.text}</span>
                <button className="ghost-text-btn" onClick={() => setShareMsg(null)}>
                  ×
                </button>
              </div>
            )}

            <div className="member-list">
              {shareNote.members.map((m) => (
                <div className="member-row" key={m.email}>
                  <span className="member-email" title={m.email}>
                    {m.email}
                    {m.email === email ? " (you)" : ""}
                  </span>
                  <div className="member-controls">
                    <select
                      className="role-select"
                      value={m.role}
                      disabled={!shareIsOwner || shareBusy}
                      onChange={async (e) => {
                        if (shareBusy) return;
                        const targetNoteId = shareNote.id;
                        const nextRole = e.target.value as Role;
                        setShareMsg(null);
                        setShareBusy(true);
                        try {
                          await apiJson(
                            `/api/notes/${encodeURIComponent(targetNoteId)}/members`,
                            {
                              method: "POST",
                              body: JSON.stringify({ email: m.email, role: nextRole }),
                            },
                          );
                        } catch (err) {
                          setShareMsg({
                            kind: "denied",
                            text: err instanceof Error ? err.message : String(err),
                          });
                        } finally {
                          setShareBusy(false);
                        }
                      }}
                    >
                      <option value="owner">Owner</option>
                      <option value="editor">Editor</option>
                      <option value="viewer">Viewer</option>
                    </select>
                    {shareIsOwner && (
                      <button
                        className="ghost-text-btn danger"
                        disabled={shareBusy}
                        onClick={async () => {
                          if (shareBusy) return;
                          const targetNoteId = shareNote.id;
                          setShareMsg(null);
                          setShareBusy(true);
                          try {
                            await apiJson(
                              `/api/notes/${encodeURIComponent(targetNoteId)}/members/${encodeURIComponent(m.email)}`,
                              { method: "DELETE" },
                            );
                          } catch (err) {
                            setShareMsg({
                              kind: "denied",
                              text: err instanceof Error ? err.message : String(err),
                            });
                          } finally {
                            setShareBusy(false);
                          }
                        }}
                      >
                        Remove
                      </button>
                    )}
                  </div>
                </div>
              ))}
            </div>

            {shareIsOwner && (
              <form
                className="invite-form"
                onSubmit={async (e) => {
                  e.preventDefault();
                  if (shareBusy) return;
                  const targetNoteId = shareNote.id;
                  setShareMsg(null);
                  const target = inviteEmail.trim().toLowerCase();
                  if (!isValidEmail(target)) {
                    setShareMsg({ kind: "denied", text: "Please enter a valid email address." });
                    return;
                  }
                  setShareBusy(true);
                  try {
                    await apiJson(`/api/notes/${encodeURIComponent(targetNoteId)}/members`, {
                      method: "POST",
                      body: JSON.stringify({ email: target, role: inviteRole }),
                    });
                    setInviteEmail("");
                    setShareMsg({ kind: "ok", text: `Invited ${target}.` });
                  } catch (err) {
                    setShareMsg({
                      kind: "denied",
                      text: err instanceof Error ? err.message : String(err),
                    });
                  } finally {
                    setShareBusy(false);
                  }
                }}
              >
                <input
                  className="input-field"
                  style={{ flex: 1, padding: "8px 11px", fontSize: 13 }}
                  type="email"
                  placeholder="name@domain.com"
                  disabled={shareBusy}
                  value={inviteEmail}
                  onChange={(e) => setInviteEmail(e.target.value)}
                />
                <select
                  className="role-select"
                  disabled={shareBusy}
                  value={inviteRole}
                  onChange={(e) => setInviteRole(e.target.value as Role)}
                >
                  <option value="editor">Editor</option>
                  <option value="viewer">Viewer</option>
                  <option value="owner">Owner</option>
                </select>
                <button
                  className="primary-btn"
                  type="submit"
                  disabled={shareBusy}
                  style={{ padding: "8px 14px", fontSize: 13 }}
                >
                  Invite
                </button>
              </form>
            )}

            {shareIsOwner && (
              <div className="modal-danger">
                <span>Delete this note</span>
                {confirmDeleteNoteId === shareNote.id ? (
                  <div className="header-group">
                    <button
                      className="ghost-text-btn"
                      disabled={shareBusy}
                      onClick={() => setConfirmDeleteNoteId(null)}
                    >
                      Cancel
                    </button>
                    <button
                      className="ghost-text-btn danger"
                      disabled={shareBusy}
                      onClick={async () => {
                        if (shareBusy) return;
                        const targetNoteId = shareNote.id;
                        setShareMsg(null);
                        setShareBusy(true);
                        try {
                          await apiJson(`/api/notes/${encodeURIComponent(targetNoteId)}`, {
                            method: "DELETE",
                          });
                          setShareNoteId((prev) => (prev === targetNoteId ? null : prev));
                          setConfirmDeleteNoteId(null);
                          setSelectedId((prev) => (prev === targetNoteId ? null : prev));
                        } catch (err) {
                          setShareMsg({
                            kind: "denied",
                            text: err instanceof Error ? err.message : String(err),
                          });
                        } finally {
                          setShareBusy(false);
                        }
                      }}
                    >
                      {shareBusy ? "Deleting…" : "Confirm delete"}
                    </button>
                  </div>
                ) : (
                  <button
                    className="ghost-text-btn danger"
                    disabled={shareBusy}
                    onClick={() => setConfirmDeleteNoteId(shareNote.id)}
                  >
                    Delete
                  </button>
                )}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
