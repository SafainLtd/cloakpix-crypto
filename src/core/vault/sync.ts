import type { AESEncryptionKey } from "expo-crypto";

import { batchHash, openSyncBatch, openSyncSnapshot, sealSyncBatch, sealSyncSnapshot, type SyncBatchPayload } from "@/core/crypto/sync";

/**
 * Pure, conflict-free vault sync core:
 *
 * - Hybrid Logical Clocks (HLC) give every mutation a total, causal order across offline devices.
 * - Each device writes only its own append-only, hash-chained sealed op batches (`ops/<deviceId>/<seq>.cpxo`),
 *   so cloud folders (iCloud Drive, Google Drive, Dropbox, SAF) never suffer concurrent-file conflicts.
 * - Mutable fields on items and folders merge as LWW-Element-Maps.
 * - Permanent deletes (`item.purge`, `folder.delete`) record explicit tombstones so offline devices never
 *   resurrect deleted items or folders.
 * - Concurrent note edits preserve the losing edit as a deterministic conflict-copy note (identical ID on
 *   every device), so text is never silently lost.
 * - Concurrent duplicate folder names are disambiguated deterministically on materialization.
 * - Blobs are sharded under 256 two-hex-char prefixes (`b/a1/<id>`, `t/a1/<id>`) to avoid flat-directory
 *   listing bottlenecks on Android SAF.
 */

// --- Hybrid Logical Clock -------------------------------------------------------------------

export type Hlc = {
  /** Wall-clock milliseconds (non-decreasing). */
  ts: number;
  /** Logical counter for events within the same millisecond. */
  c: number;
  /** Stable random device identifier (`local.enc`'s `deviceId`). */
  node: string;
};

const DEFAULT_MAX_DRIFT_MS = 5 * 60 * 1000;

export function createHlc(node: string, now = Date.now()): Hlc {
  return { ts: Math.max(0, Math.floor(now)), c: 0, node };
}

/** Deterministic total order across all devices. Returns < 0 if a < b, 0 if equal, > 0 if a > b. */
export function compareHlc(a: Hlc, b: Hlc): number {
  if (a.ts !== b.ts) return a.ts - b.ts;
  if (a.c !== b.c) return a.c - b.c;
  return a.node < b.node ? -1 : a.node > b.node ? 1 : 0;
}

export function hlcEqual(a: Hlc | null | undefined, b: Hlc | null | undefined): boolean {
  if (!a || !b) return a === b;
  return a.ts === b.ts && a.c === b.c && a.node === b.node;
}

/** Advances the local clock for a new local mutation. */
export function tickHlc(clock: Hlc, now = Date.now()): Hlc {
  const phys = Math.max(0, Math.floor(now));
  if (phys > clock.ts) return { ts: phys, c: 0, node: clock.node };
  return { ts: clock.ts, c: clock.c + 1, node: clock.node };
}

/**
 * Merges a remote clock into the local clock while clamping extreme future remote wall-clock drift so a
 * misconfigured phone cannot poison logical timestamps years into the future.
 */
export function receiveHlc(local: Hlc, remote: Hlc, now = Date.now(), maxDriftMs = DEFAULT_MAX_DRIFT_MS): Hlc {
  const phys = Math.max(0, Math.floor(now));
  const boundedRemoteTs = Math.min(remote.ts, phys + maxDriftMs);
  const nextTs = Math.max(local.ts, boundedRemoteTs, phys);
  if (nextTs === local.ts && nextTs === boundedRemoteTs) {
    return { ts: nextTs, c: Math.max(local.c, remote.c) + 1, node: local.node };
  }
  if (nextTs === local.ts) return { ts: nextTs, c: local.c + 1, node: local.node };
  if (nextTs === boundedRemoteTs) return { ts: nextTs, c: remote.c + 1, node: local.node };
  return { ts: nextTs, c: 0, node: local.node };
}

// --- Sync Data Types ------------------------------------------------------------------------

export type SyncItemKind = "photo" | "video" | "file" | "note";

export type SyncedItem = {
  id: string;
  kind: SyncItemKind;
  name: string;
  ext: string;
  folderId: string | null;
  createdAt: string;
  takenAt?: string;
  deletedAt?: string;
  sizeBytes: number;
  width?: number;
  height?: number;
  durationSeconds?: number;
  tint: number;
  favorite?: boolean;
  body?: string;
  updatedAt?: string;
  /** Optional ciphertext chunk-hash (`ChunkHasher`) of `b/<id>` for O(1) sync integrity checks. */
  blobHash?: string;
  /** Optional ciphertext chunk-hash of `t/<id>`. */
  thumbHash?: string;
};

export type SyncedFolder = {
  id: string;
  name: string;
};

export type MutableItemFields = {
  name?: string;
  folderId?: string | null;
  favorite?: boolean;
  body?: string;
  updatedAt?: string;
  sizeBytes?: number;
};

export type SyncOp =
  | { op: "item.create"; hlc: Hlc; item: SyncedItem }
  | { op: "item.update"; hlc: Hlc; id: string; fields: MutableItemFields; noteParentHlc?: Hlc | null }
  | { op: "item.bin"; hlc: Hlc; id: string; deletedAt: string }
  | { op: "item.restore"; hlc: Hlc; id: string; folderId: string | null }
  | { op: "item.purge"; hlc: Hlc; id: string }
  | { op: "folder.create"; hlc: Hlc; id: string; name: string }
  | { op: "folder.rename"; hlc: Hlc; id: string; name: string }
  | { op: "folder.delete"; hlc: Hlc; id: string }
  | { op: "settings.update"; hlc: Hlc; photoSearch?: boolean; dismissed?: string[]; phraseCheckedAt?: string | null };

// --- CRDT Replica State ---------------------------------------------------------------------

type Register<T> = { value: T; hlc: Hlc };

export type ItemReplica = {
  /** Immutable item shell once `item.create` has been observed; null if updates arrived out-of-order first. */
  base: Omit<SyncedItem, "name" | "folderId" | "favorite" | "body" | "updatedAt" | "deletedAt" | "sizeBytes"> | null;
  createdHlc: Hlc | null;
  name?: Register<string>;
  folderId?: Register<string | null>;
  favorite?: Register<boolean>;
  body?: Register<string>;
  /** The parent clock that the winning `body` edit was based on, so late-arriving ancestors aren't flagged as conflicts. */
  bodyParentHlc?: Hlc | null;
  updatedAt?: Register<string | undefined>;
  sizeBytes?: Register<number>;
  /** Single register governing Recently Deleted state: ISO string when binned, null when active. */
  bin?: Register<string | null>;
  /** Non-null once permanently deleted; permanent delete beats all edits/bins/restores. */
  purgedAt: Hlc | null;
};

export type FolderReplica = {
  id: string;
  createdHlc: Hlc | null;
  name?: Register<string>;
  deletedAt: Hlc | null;
};

export type SyncedSettingsReplica = {
  photoSearch?: Register<boolean>;
  dismissed?: Register<string[]>;
  phraseCheckedAt?: Register<string | null>;
};

export type SyncReplicaState = {
  v: 1;
  clock: Hlc;
  items: Record<string, ItemReplica>;
  folders: Record<string, FolderReplica>;
  settings: SyncedSettingsReplica;
  /** Per-device highest applied batch sequence number and its sealed-bytes SHA-256 hash. */
  cursors: Record<string, { seq: number; hash: string }>;
};

export function createReplicaState(deviceId: string, now = Date.now()): SyncReplicaState {
  return {
    v: 1,
    clock: createHlc(deviceId, now),
    items: {},
    folders: {},
    settings: {},
    cursors: {},
  };
}

function lwwSet<T>(current: Register<T> | undefined, value: T, hlc: Hlc): Register<T> {
  if (!current || compareHlc(hlc, current.hlc) > 0) return { value, hlc };
  return current;
}

function emptyItemReplica(): ItemReplica {
  return { base: null, createdHlc: null, purgedAt: null };
}

function emptyFolderReplica(id: string): FolderReplica {
  return { id, createdHlc: null, deletedAt: null };
}

function conflictNoteId(originalId: string, hlc: Hlc): string {
  return `${originalId}-conflict-${hlc.ts}-${hlc.c}-${hlc.node}`;
}

/** An `item.create` applied to a live (not purged) item replica: the oldest create sets the shell and registers. */
function applyItemCreate(prev: ItemReplica, op: Extract<SyncOp, { op: "item.create" }>): ItemReplica {
  const item: ItemReplica = { ...prev };
  if (!item.base || !item.createdHlc || compareHlc(op.hlc, item.createdHlc) < 0) {
    const { name, folderId, favorite, body, updatedAt, deletedAt, sizeBytes, ...base } = op.item;
    item.base = base;
    item.createdHlc = op.hlc;
    item.name = lwwSet(item.name, name, op.hlc);
    item.folderId = lwwSet(item.folderId, folderId, op.hlc);
    item.sizeBytes = lwwSet(item.sizeBytes, sizeBytes, op.hlc);
    if (favorite !== undefined) item.favorite = lwwSet(item.favorite, favorite, op.hlc);
    if (body !== undefined) item.body = lwwSet(item.body, body, op.hlc);
    if (updatedAt !== undefined) item.updatedAt = lwwSet(item.updatedAt, updatedAt, op.hlc);
    item.bin = lwwSet(item.bin, deletedAt ?? null, op.hlc);
  }
  return item;
}

export type ApplyOptions = {
  now?: number;
  /** Suffix added to a concurrent note edit preserved as a conflict copy. Defaults to "(conflict copy)". */
  conflictLabel?: string;
  /**
   * Called with an `item.create` op for every conflict copy this replica derives. The caller must publish
   * these ops: only the devices that wrote one of the two clashing edits derive a copy, so every other
   * device gets it from the op log. The op carries the losing edit's HLC, so replaying it anywhere yields
   * exactly the registers the deriving device holds and never overrides later edits to the copy.
   */
  onConflictCopy?: (op: Extract<SyncOp, { op: "item.create" }>) => void;
};

/**
 * Deterministically applies a batch of local or remote ops to a replica state.
 * Safe to call out-of-order or repeatedly with duplicate ops (associative, commutative, idempotent).
 *
 * Note conflict copies are the one exception: a replica only derives one when a remote edit clashes with
 * a body this device wrote itself (see `onConflictCopy`). Devices replaying other devices' logs can't tell
 * a displaced branch from a linear edit history in every order, so they rely on the published copy.
 */
export function applySyncOps(state: SyncReplicaState, ops: readonly SyncOp[], options: ApplyOptions = {}): SyncReplicaState {
  const now = options.now ?? Date.now();
  const conflictLabel = options.conflictLabel ?? "(conflict copy)";
  const next: SyncReplicaState = {
    v: 1,
    clock: state.clock,
    items: { ...state.items },
    folders: { ...state.folders },
    settings: { ...state.settings },
    cursors: { ...state.cursors },
  };

  for (const op of ops) {
    next.clock = receiveHlc(next.clock, op.hlc, now);

    switch (op.op) {
      case "item.create": {
        const prev = next.items[op.item.id] ?? emptyItemReplica();
        if (prev.purgedAt) {
          next.items[op.item.id] = { base: null, createdHlc: null, purgedAt: prev.purgedAt };
          break;
        }
        next.items[op.item.id] = applyItemCreate(prev, op);
        break;
      }

      case "item.update": {
        const prev = next.items[op.id] ?? emptyItemReplica();
        if (prev.purgedAt) {
          next.items[op.id] = { base: null, createdHlc: null, purgedAt: prev.purgedAt };
          break;
        }
        const item: ItemReplica = { ...prev };

        // Detect concurrent note edits: if a remote edit clashes with a body this device wrote (distinct
        // bodies, neither edit is the parent of the other), keep the higher-HLC body on the original note
        // and preserve the losing body as a deterministic conflict copy, reported through `onConflictCopy`
        // so the caller publishes it. Only a device that wrote one side derives the copy: a device replaying
        // other devices' logs sees each log in device order, not causal order, so it can't tell a displaced
        // branch from a linear A → B → A history and would derive copies other devices never get.
        if (op.fields.body !== undefined && item.body && !hlcEqual(item.body.hlc, op.hlc)) {
          const incomingNewer = compareHlc(op.hlc, item.body.hlc) > 0;
          const incomingIsDescendant = op.noteParentHlc !== undefined && hlcEqual(op.noteParentHlc, item.body.hlc);
          const incomingIsAncestor = item.bodyParentHlc !== undefined && hlcEqual(item.bodyParentHlc, op.hlc);
          const localNode = next.clock.node;
          const remoteEditOverOwnBody = op.hlc.node !== localNode && item.body.hlc.node === localNode;
          const isConcurrent =
            remoteEditOverOwnBody &&
            op.fields.body !== item.body.value &&
            op.noteParentHlc !== undefined &&
            !incomingIsDescendant &&
            !incomingIsAncestor;

          if (isConcurrent && !item.purgedAt) {
            const loserBody = incomingNewer ? item.body.value : op.fields.body;
            const loserHlc = incomingNewer ? item.body.hlc : op.hlc;
            const loserName = incomingNewer ? (item.name?.value ?? "Note") : (op.fields.name ?? item.name?.value ?? "Note");
            const loserUpdatedAt = incomingNewer ? item.updatedAt?.value : op.fields.updatedAt;
            const copyId = conflictNoteId(op.id, loserHlc);
            if (!next.items[copyId]) {
              const base = item.base ?? {
                id: op.id,
                kind: "note" as const,
                ext: "txt",
                createdAt: loserUpdatedAt ?? new Date(loserHlc.ts).toISOString(),
                tint: 0,
              };
              const copyTitle = loserName.endsWith(conflictLabel) ? loserName : `${loserName} ${conflictLabel}`;
              const copyOp: Extract<SyncOp, { op: "item.create" }> = {
                op: "item.create",
                hlc: loserHlc,
                item: {
                  ...base,
                  id: copyId,
                  kind: "note",
                  ext: "txt",
                  name: copyTitle,
                  folderId: item.folderId?.value ?? null,
                  body: loserBody,
                  ...(loserUpdatedAt !== undefined ? { updatedAt: loserUpdatedAt } : {}),
                  sizeBytes: loserBody.length,
                },
              };
              // Built through the same path a received `item.create` takes, so the deriving device and
              // every device that replays the published op hold identical registers.
              next.items[copyId] = applyItemCreate(emptyItemReplica(), copyOp);
              options.onConflictCopy?.(copyOp);
            }
          }
        }

        if (op.fields.name !== undefined) item.name = lwwSet(item.name, op.fields.name, op.hlc);
        if (op.fields.folderId !== undefined) item.folderId = lwwSet(item.folderId, op.fields.folderId, op.hlc);
        if (op.fields.favorite !== undefined) item.favorite = lwwSet(item.favorite, op.fields.favorite, op.hlc);
        if (op.fields.body !== undefined) {
          const prevBody = item.body;
          item.body = lwwSet(item.body, op.fields.body, op.hlc);
          if (item.body !== prevBody && op.noteParentHlc !== undefined) item.bodyParentHlc = op.noteParentHlc;
        }
        if (op.fields.updatedAt !== undefined) item.updatedAt = lwwSet(item.updatedAt, op.fields.updatedAt, op.hlc);
        if (op.fields.sizeBytes !== undefined) item.sizeBytes = lwwSet(item.sizeBytes, op.fields.sizeBytes, op.hlc);
        next.items[op.id] = item;
        break;
      }

      case "item.bin": {
        const prev = next.items[op.id] ?? emptyItemReplica();
        if (prev.purgedAt) {
          next.items[op.id] = { base: null, createdHlc: null, purgedAt: prev.purgedAt };
          break;
        }
        next.items[op.id] = { ...prev, bin: lwwSet(prev.bin, op.deletedAt, op.hlc) };
        break;
      }

      case "item.restore": {
        const prev = next.items[op.id] ?? emptyItemReplica();
        if (prev.purgedAt) {
          next.items[op.id] = { base: null, createdHlc: null, purgedAt: prev.purgedAt };
          break;
        }
        next.items[op.id] = {
          ...prev,
          bin: lwwSet(prev.bin, null, op.hlc),
          folderId: lwwSet(prev.folderId, op.folderId, op.hlc),
        };
        break;
      }

      case "item.purge": {
        const prev = next.items[op.id] ?? emptyItemReplica();
        const purgedAt = !prev.purgedAt || compareHlc(op.hlc, prev.purgedAt) > 0 ? op.hlc : prev.purgedAt;
        // Strip item metadata and note body immediately so permanent tombstones stay tiny and never retain deleted text.
        next.items[op.id] = { base: null, createdHlc: null, purgedAt };
        break;
      }

      case "folder.create": {
        const prev = next.folders[op.id] ?? emptyFolderReplica(op.id);
        if (prev.deletedAt) {
          next.folders[op.id] = { id: op.id, createdHlc: null, deletedAt: prev.deletedAt };
          break;
        }
        const createdHlc = !prev.createdHlc || compareHlc(op.hlc, prev.createdHlc) < 0 ? op.hlc : prev.createdHlc;
        next.folders[op.id] = { ...prev, createdHlc, name: lwwSet(prev.name, op.name, op.hlc) };
        break;
      }

      case "folder.rename": {
        const prev = next.folders[op.id] ?? emptyFolderReplica(op.id);
        if (prev.deletedAt) {
          next.folders[op.id] = { id: op.id, createdHlc: null, deletedAt: prev.deletedAt };
          break;
        }
        next.folders[op.id] = { ...prev, name: lwwSet(prev.name, op.name, op.hlc) };
        break;
      }

      case "folder.delete": {
        const prev = next.folders[op.id] ?? emptyFolderReplica(op.id);
        const deletedAt = !prev.deletedAt || compareHlc(op.hlc, prev.deletedAt) > 0 ? op.hlc : prev.deletedAt;
        next.folders[op.id] = { id: op.id, createdHlc: null, deletedAt };
        break;
      }

      case "settings.update": {
        if (op.photoSearch !== undefined) next.settings.photoSearch = lwwSet(next.settings.photoSearch, op.photoSearch, op.hlc);
        if (op.dismissed !== undefined) next.settings.dismissed = lwwSet(next.settings.dismissed, [...op.dismissed], op.hlc);
        if (op.phraseCheckedAt !== undefined) next.settings.phraseCheckedAt = lwwSet(next.settings.phraseCheckedAt, op.phraseCheckedAt, op.hlc);
        break;
      }
    }
  }

  return next;
}

export type MaterializedVault = {
  items: SyncedItem[];
  folders: SyncedFolder[];
  photoSearch?: boolean;
  dismissed?: string[];
  phraseCheckedAt?: string | null;
  /** Item ids permanently purged (safe to delete from local `b/` and `t/`). */
  purgedItemIds: string[];
};

/**
 * Projects CRDT replica state into concrete Cloakpix `items[]` and `folders[]`:
 * - Excludes permanently purged items and deleted folders.
 * - Resolves duplicate folder names deterministically (oldest by creation HLC keeps the base name).
 * - Resets `folderId` to `null` for any item pointing at a deleted/unknown folder.
 * - Orders items newest-first by `createdAt` (tie-broken by id for total determinism across devices).
 */
export function materializeVaultState(state: SyncReplicaState): MaterializedVault {
  // 1. Live folders, sorted by creation clock so duplicate-name disambiguation is identical on every device.
  const liveFolders = Object.values(state.folders)
    .filter((f): f is FolderReplica & { name: Register<string> } => !f.deletedAt && f.name !== undefined)
    .sort((a, b) => {
      const ca = a.createdHlc ?? a.name.hlc;
      const cb = b.createdHlc ?? b.name.hlc;
      return compareHlc(ca, cb) || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0);
    });

  const usedNames = new Set<string>();
  const folders: SyncedFolder[] = [];
  const liveFolderIds = new Set<string>();

  for (const folder of liveFolders) {
    const baseName = folder.name.value.trim() || "Folder";
    let candidate = baseName;
    let suffix = 2;
    while (usedNames.has(candidate.toLocaleLowerCase())) {
      candidate = `${baseName} (${suffix++})`;
    }
    usedNames.add(candidate.toLocaleLowerCase());
    liveFolderIds.add(folder.id);
    folders.push({ id: folder.id, name: candidate });
  }

  // 2. Live items and purged tombstones.
  const items: SyncedItem[] = [];
  const purgedItemIds: string[] = [];

  for (const [id, entry] of Object.entries(state.items)) {
    if (entry.purgedAt) {
      purgedItemIds.push(id);
      continue;
    }
    if (!entry.base) continue; // Out-of-order updates awaiting `item.create`.
    const rawFolderId = entry.folderId?.value ?? null;
    const folderId = rawFolderId && liveFolderIds.has(rawFolderId) ? rawFolderId : null;
    const deletedAt = entry.bin?.value ?? undefined;
    const item: SyncedItem = {
      ...entry.base,
      name: entry.name?.value ?? entry.base.id,
      folderId,
      sizeBytes: entry.sizeBytes?.value ?? 0,
      ...(deletedAt !== undefined ? { deletedAt } : {}),
      ...(entry.favorite?.value ? { favorite: true } : {}),
      ...(entry.body?.value !== undefined ? { body: entry.body.value } : {}),
      ...(entry.updatedAt?.value !== undefined ? { updatedAt: entry.updatedAt.value } : {}),
    };
    items.push(item);
  }

  items.sort((a, b) => b.createdAt.localeCompare(a.createdAt) || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));

  return {
    items,
    folders,
    ...(state.settings.photoSearch !== undefined ? { photoSearch: state.settings.photoSearch.value } : {}),
    ...(state.settings.dismissed !== undefined ? { dismissed: state.settings.dismissed.value } : {}),
    ...(state.settings.phraseCheckedAt !== undefined ? { phraseCheckedAt: state.settings.phraseCheckedAt.value } : {}),
    purgedItemIds,
  };
}

/** Drops purge/delete tombstones older than `cutoffMs` once all devices have compacted past that horizon. */
export function pruneOldTombstones(state: SyncReplicaState, cutoffMs: number): SyncReplicaState {
  const items: Record<string, ItemReplica> = {};
  for (const [id, entry] of Object.entries(state.items)) {
    if (entry.purgedAt && entry.purgedAt.ts < cutoffMs) continue;
    items[id] = entry;
  }
  const folders: Record<string, FolderReplica> = {};
  for (const [id, entry] of Object.entries(state.folders)) {
    if (entry.deletedAt && entry.deletedAt.ts < cutoffMs) continue;
    folders[id] = entry;
  }
  return { ...state, items, folders };
}

// --- Sync Transport & Remote Layout ---------------------------------------------------------

export type RemoteEntry = {
  name: string;
  isDirectory?: boolean;
  size?: number;
  modifiedAt?: number;
};

/**
 * Pluggable encrypted-file transport (iCloud Drive bookmark, Android SAF tree, or a future relay/S3 server).
 * All paths are relative to the vault's opaque remote root (`<syncVaultId>`).
 */
export interface SyncTransport {
  list(dirPath: string): Promise<RemoteEntry[]>;
  read(filePath: string): Promise<Uint8Array | null>;
  writeAtomic(filePath: string, bytes: Uint8Array): Promise<void>;
  delete(filePath: string): Promise<void>;
  mkdir(dirPath: string): Promise<void>;
}

const SAFE_SEGMENT = /^[A-Za-z0-9_-]{1,64}$/;
const BATCH_FILE_RE = /^(\d{6,})\.cpxo$/;
export const SYNC_SNAPSHOT_PATH = "snapshot.cpxs";

function pickReg<T>(a: Register<T> | undefined, b: Register<T> | undefined): Register<T> | undefined {
  if (!a) return b;
  if (!b) return a;
  return compareHlc(b.hlc, a.hlc) > 0 ? b : a;
}

function maxHlc(a: Hlc | null | undefined, b: Hlc | null | undefined): Hlc | null {
  if (!a) return b ?? null;
  if (!b) return a;
  return compareHlc(b, a) > 0 ? b : a;
}

function minHlc(a: Hlc | null | undefined, b: Hlc | null | undefined): Hlc | null {
  if (!a) return b ?? null;
  if (!b) return a;
  return compareHlc(b, a) < 0 ? b : a;
}

/**
 * Pure CRDT lattice join of two replica states (commutative & idempotent). Used when hydrating from
 * a compacted per-device snapshot (`ops/<deviceId>/snapshot.cpxs`) so offline or newly paired devices
 * can skip pruned historical batches.
 */
export function mergeReplicaStates(local: SyncReplicaState, remote: SyncReplicaState): SyncReplicaState {
  const clock = receiveHlc(local.clock, remote.clock);

  const items: Record<string, ItemReplica> = { ...local.items };
  for (const [id, r] of Object.entries(remote.items)) {
    const l = items[id];
    if (!l) {
      items[id] = r.purgedAt ? { base: null, createdHlc: null, purgedAt: r.purgedAt } : r;
      continue;
    }
    const purgedAt = maxHlc(l.purgedAt, r.purgedAt);
    if (purgedAt) {
      items[id] = { base: null, createdHlc: null, purgedAt };
      continue;
    }
    const remoteOlderCreate = Boolean(r.createdHlc && (!l.createdHlc || compareHlc(r.createdHlc, l.createdHlc) < 0));
    const base = remoteOlderCreate ? (r.base ?? l.base) : (l.base ?? r.base);
    const createdHlc = minHlc(l.createdHlc, r.createdHlc);
    const body = pickReg(l.body, r.body);
    const bodyParentHlc = body === r.body ? r.bodyParentHlc : l.bodyParentHlc;
    items[id] = {
      base,
      createdHlc,
      ...(pickReg(l.folderId, r.folderId) ? { folderId: pickReg(l.folderId, r.folderId) } : {}),
      ...(pickReg(l.favorite, r.favorite) ? { favorite: pickReg(l.favorite, r.favorite) } : {}),
      ...(pickReg(l.bin, r.bin) ? { bin: pickReg(l.bin, r.bin) } : {}),
      ...(pickReg(l.name, r.name) ? { name: pickReg(l.name, r.name) } : {}),
      ...(body ? { body, bodyParentHlc } : {}),
      ...(pickReg(l.sizeBytes, r.sizeBytes) ? { sizeBytes: pickReg(l.sizeBytes, r.sizeBytes) } : {}),
      ...(pickReg(l.updatedAt, r.updatedAt) ? { updatedAt: pickReg(l.updatedAt, r.updatedAt) } : {}),
      purgedAt: null,
    };
  }

  const folders: Record<string, FolderReplica> = { ...local.folders };
  for (const [id, r] of Object.entries(remote.folders)) {
    const l = folders[id];
    if (!l) {
      folders[id] = r.deletedAt ? { id, createdHlc: null, deletedAt: r.deletedAt } : r;
      continue;
    }
    const deletedAt = maxHlc(l.deletedAt, r.deletedAt);
    if (deletedAt) {
      folders[id] = { id, createdHlc: null, deletedAt };
      continue;
    }
    folders[id] = {
      id,
      createdHlc: minHlc(l.createdHlc, r.createdHlc),
      ...(pickReg(l.name, r.name) ? { name: pickReg(l.name, r.name) } : {}),
      deletedAt: null,
    };
  }

  const settings: SyncedSettingsReplica = {
    ...(pickReg(local.settings.photoSearch, remote.settings.photoSearch)
      ? { photoSearch: pickReg(local.settings.photoSearch, remote.settings.photoSearch) }
      : {}),
    ...(pickReg(local.settings.dismissed, remote.settings.dismissed)
      ? { dismissed: pickReg(local.settings.dismissed, remote.settings.dismissed) }
      : {}),
    ...(pickReg(local.settings.phraseCheckedAt, remote.settings.phraseCheckedAt)
      ? { phraseCheckedAt: pickReg(local.settings.phraseCheckedAt, remote.settings.phraseCheckedAt) }
      : {}),
  };

  const cursors: Record<string, { seq: number; hash: string }> = { ...local.cursors };
  for (const [dev, rCursor] of Object.entries(remote.cursors)) {
    const lCursor = cursors[dev];
    if (!lCursor || rCursor.seq > lCursor.seq) {
      cursors[dev] = rCursor;
    }
  }

  return { v: 1, clock, items, folders, settings, cursors };
}

/** Per-device snapshot path (`ops/<deviceId>/snapshot.cpxs`) so devices never overwrite each other's snapshots. */
export function opSnapshotPath(deviceId: string): string {
  return `${opDeviceDir(deviceId)}/${SYNC_SNAPSHOT_PATH}`;
}

/**
 * Writes an authenticated per-device snapshot (`ops/<deviceId>/snapshot.cpxs`) of `state` and deletes
 * this device's older `.cpxo` batches once the log grows past `minBatches`, keeping at least `keepRecent`
 * recent batches intact. Each device only writes inside its own `ops/<deviceId>/` folder, so two devices
 * compacting concurrently can never overwrite each other's snapshot. With `prune` false it writes the snapshot
 * and deletes nothing, for while devices that can't read snapshots may still be syncing (they'd stop at the gap).
 */
export async function compactRemoteLog(
  transport: SyncTransport,
  opKey: AESEncryptionKey,
  vaultId: string,
  state: SyncReplicaState,
  { minBatches = 50, keepRecent = 10, prune = true }: { minBatches?: number; keepRecent?: number; prune?: boolean } = {},
): Promise<number> {
  const deviceId = state.clock.node;
  const cursor = state.cursors[deviceId];
  if (!cursor || cursor.seq < minBatches) return 0;

  let removable: number[] = [];
  if (prune) {
    const files = await transport.list(opDeviceDir(deviceId)).catch(() => [] as RemoteEntry[]);
    const seqs = files
      .map((f) => parseBatchSeq(f.name))
      .filter((n): n is number => n !== null)
      .sort((a, b) => a - b);
    const keep = Math.max(1, keepRecent);
    const cutoff = cursor.seq - keep;
    removable = seqs.filter((seq) => seq <= cutoff);
    if (!removable.length) return 0;
  }

  // Write this device's authenticated snapshot BEFORE removing any historical batches so readers never see a gap.
  const sealed = await sealSyncSnapshot(opKey, vaultId, state);
  await transport.mkdir(opDeviceDir(deviceId));
  await transport.writeAtomic(opSnapshotPath(deviceId), sealed);

  let deleted = 0;
  for (const seq of removable) {
    try {
      await transport.delete(opBatchPath(deviceId, seq));
      deleted++;
    } catch {
      // Best-effort cleanup of pruned batches.
    }
  }
  return deleted;
}

/** Shards blobs into 256 two-hex-char directories (`b/a1/<id>`) to avoid slow flat listings on Android SAF. */
export function shardedBlobPath(kind: "b" | "t", id: string): string {
  if (!SAFE_SEGMENT.test(id) || id.length < 2) throw new Error("Invalid blob id");
  return `${kind}/${id.slice(0, 2).toLowerCase()}/${id}`;
}

export function opDeviceDir(deviceId: string): string {
  if (!SAFE_SEGMENT.test(deviceId)) throw new Error("Invalid device id");
  return `ops/${deviceId}`;
}

export function opBatchPath(deviceId: string, seq: number): string {
  if (!Number.isInteger(seq) || seq < 1) throw new Error("Invalid batch sequence");
  return `${opDeviceDir(deviceId)}/${String(seq).padStart(6, "0")}.cpxo`;
}

export function parseBatchSeq(fileName: string): number | null {
  const match = BATCH_FILE_RE.exec(fileName);
  if (!match) return null;
  const seq = Number(match[1]);
  return Number.isSafeInteger(seq) && seq >= 1 ? seq : null;
}

function syncOpKey(op: SyncOp): string {
  const target = "id" in op ? op.id : "item" in op ? op.item.id : "";
  return `${op.hlc.ts}:${op.hlc.c}:${op.hlc.node}:${op.op}:${target}`;
}

export type OwnDeviceReconcileResult = {
  state: SyncReplicaState;
  reconciledBatches: number;
  publishedOps: Set<string>;
};

/**
 * Advances this device's own cursor past any batches already written to `ops/<deviceId>/` whose cursor
 * update was never persisted locally (e.g. lock or crash right after `writeAtomic`). Refuses to proceed
 * across a sequence gap or corrupted batch so this device never overwrites an already-published sequence
 * and forks the hash chain for peers.
 */
export async function reconcileOwnDeviceBatches(
  transport: SyncTransport,
  opKey: AESEncryptionKey,
  vaultId: string,
  state: SyncReplicaState,
  options: ApplyOptions = {},
): Promise<OwnDeviceReconcileResult> {
  const deviceId = state.clock.node;
  let current = state;
  let reconciledBatches = 0;
  const publishedOps = new Set<string>();

  const files = await transport.list(opDeviceDir(deviceId));
  const seen = current.cursors[deviceId]?.seq ?? 0;
  const unseenSeqs = files
    .map((f) => parseBatchSeq(f.name))
    .filter((n): n is number => n !== null && n > seen)
    .sort((a, b) => a - b);

  let expectedSeq = seen + 1;
  let expectedPrevHash = current.cursors[deviceId]?.hash ?? null;

  for (const seq of unseenSeqs) {
    if (seq !== expectedSeq) {
      throw new Error("Local sync batch sequence gap");
    }
    const raw = await transport.read(opBatchPath(deviceId, seq));
    if (!raw) {
      throw new Error("Local sync batch unreadable");
    }
    const { payload, hash } = await openSyncBatch<SyncOp>(
      opKey,
      { vaultId, deviceId, seq, prevHash: expectedPrevHash },
      raw,
    );
    current = applySyncOps(current, payload.ops, options);
    current = {
      ...current,
      cursors: { ...current.cursors, [deviceId]: { seq, hash } },
    };
    for (const op of payload.ops) publishedOps.add(syncOpKey(op));
    expectedSeq = seq + 1;
    expectedPrevHash = hash;
    reconciledBatches++;
  }

  return { state: current, reconciledBatches, publishedOps };
}

export function filterUnpublishedOps(ops: readonly SyncOp[], publishedOps: ReadonlySet<string>): SyncOp[] {
  if (!publishedOps.size) return [...ops];
  return ops.filter((op) => !publishedOps.has(syncOpKey(op)));
}

/**
 * Seals and writes a new local op batch to `<ops>/<deviceId>/<nextSeq>.cpxo`, updating the device's
 * cursor and hash chain in the returned replica state. Reconciles any already-published batches from
 * this device first so a retry after an interrupted save never overwrites an existing sequence number.
 */
export async function pushOpBatch(
  transport: SyncTransport,
  opKey: AESEncryptionKey,
  vaultId: string,
  state: SyncReplicaState,
  ops: readonly SyncOp[],
  options: ApplyOptions = {},
): Promise<{ state: SyncReplicaState; seq: number; hash: string; path: string } | null> {
  if (!ops.length) return null;
  const deviceId = state.clock.node;
  const reconciled = await reconcileOwnDeviceBatches(transport, opKey, vaultId, state, options);
  const current = reconciled.state;
  const remainingOps = filterUnpublishedOps(ops, reconciled.publishedOps);

  if (!remainingOps.length) {
    const head = current.cursors[deviceId]!;
    return { state: current, seq: head.seq, hash: head.hash, path: opBatchPath(deviceId, head.seq) };
  }

  const prev = current.cursors[deviceId];
  const seq = (prev?.seq ?? 0) + 1;
  const payload: SyncBatchPayload<SyncOp> = {
    v: 1,
    deviceId,
    seq,
    prevHash: prev?.hash ?? null,
    ops: remainingOps,
  };
  const sealed = await sealSyncBatch(opKey, vaultId, payload);
  await transport.mkdir(opDeviceDir(deviceId));
  const path = opBatchPath(deviceId, seq);
  await transport.writeAtomic(path, sealed);

  const hash = batchHash(sealed);
  const merged = applySyncOps(current, remainingOps, options);
  const nextState: SyncReplicaState = {
    ...merged,
    cursors: { ...merged.cursors, [deviceId]: { seq, hash } },
  };
  return { state: nextState, seq, hash, path };
}

export type PullResult = {
  state: SyncReplicaState;
  appliedBatches: number;
  appliedOps: number;
  /** Devices whose batch sequence had a gap (e.g. eventual consistency in cloud sync — retry later). */
  pendingDevices: string[];
  /** Devices with tampered or hash-chain-broken batches (stopped before applying bad ops). */
  rejectedDevices: { deviceId: string; seq: number; reason: string }[];
};

/**
 * Pulls and verifies all unseen op batches from every other device in `ops/`, verifying GCM AAD and
 * per-device `prevHash` chains before applying each batch to the CRDT replica state.
 */
export async function pullRemoteOps(
  transport: SyncTransport,
  opKey: AESEncryptionKey,
  vaultId: string,
  state: SyncReplicaState,
  options: ApplyOptions & { canContinue?: () => boolean } = {},
): Promise<PullResult> {
  const canContinue = options.canContinue ?? (() => true);
  let current = state;
  let appliedBatches = 0;
  let appliedOps = 0;
  const pendingDevices: string[] = [];
  const rejectedDevices: PullResult["rejectedDevices"] = [];

  const devices = await transport.list("ops").catch(() => [] as RemoteEntry[]);
  let legacySnapshotLoaded = false;
  let legacySnapshotState: SyncReplicaState | null = null;

  const readSnapshotForDevice = async (deviceId: string): Promise<SyncReplicaState | null> => {
    const perDeviceRaw = await transport.read(opSnapshotPath(deviceId)).catch(() => null);
    if (perDeviceRaw) {
      try {
        return await openSyncSnapshot<SyncReplicaState>(opKey, vaultId, perDeviceRaw);
      } catch {
        // Fall through to legacy shared snapshot if this file is damaged.
      }
    }
    if (!legacySnapshotLoaded) {
      legacySnapshotLoaded = true;
      const raw = await transport.read(SYNC_SNAPSHOT_PATH).catch(() => null);
      if (raw) {
        try {
          legacySnapshotState = await openSyncSnapshot<SyncReplicaState>(opKey, vaultId, raw);
        } catch {
          legacySnapshotState = null;
        }
      }
    }
    return legacySnapshotState;
  };

  for (const entry of devices) {
    if (!canContinue()) break;
    const deviceId = entry.name;
    if (!SAFE_SEGMENT.test(deviceId) || deviceId === current.clock.node) continue;

    const files = await transport.list(opDeviceDir(deviceId)).catch(() => [] as RemoteEntry[]);
    const seqs = files
      .map((f) => parseBatchSeq(f.name))
      .filter((n): n is number => n !== null)
      .sort((a, b) => a - b);

    let seen = current.cursors[deviceId]?.seq ?? 0;
    let expectedSeq = seen + 1;
    let expectedPrevHash = current.cursors[deviceId]?.hash ?? null;

    // If the earliest available batch is past `expectedSeq` (compacted log or fresh device),
    // hydrate from this device's snapshot (`ops/<deviceId>/snapshot.cpxs`, or legacy `snapshot.cpxs`)
    // first so we advance cleanly past pruned batches.
    const firstUnseen = seqs.find((s) => s > seen);
    if (firstUnseen !== undefined && firstUnseen > expectedSeq) {
      const snap = await readSnapshotForDevice(deviceId);
      if (snap) {
        const snapCursor = snap.cursors[deviceId];
        if (snapCursor && snapCursor.seq >= firstUnseen - 1 && snapCursor.seq > seen) {
          current = mergeReplicaStates(current, snap);
          seen = current.cursors[deviceId]?.seq ?? seen;
          expectedSeq = seen + 1;
          expectedPrevHash = current.cursors[deviceId]?.hash ?? null;
          appliedBatches++;
        }
      }
    }

    for (const seq of seqs) {
      if (!canContinue()) break;
      if (seq <= seen) continue;
      // Gap in sequence numbers: cloud provider hasn't propagated the earlier batch yet. Stop on this device and retry later.
      if (seq !== expectedSeq) {
        pendingDevices.push(deviceId);
        break;
      }
      const raw = await transport.read(opBatchPath(deviceId, seq));
      if (!raw) {
        pendingDevices.push(deviceId);
        break;
      }
      try {
        const { payload, hash } = await openSyncBatch<SyncOp>(
          opKey,
          { vaultId, deviceId, seq, prevHash: expectedPrevHash },
          raw,
        );
        current = applySyncOps(current, payload.ops, options);
        current = {
          ...current,
          cursors: { ...current.cursors, [deviceId]: { seq, hash } },
        };
        expectedSeq = seq + 1;
        expectedPrevHash = hash;
        appliedBatches++;
        appliedOps += payload.ops.length;
      } catch (error) {
        rejectedDevices.push({
          deviceId,
          seq,
          reason: error instanceof Error ? error.message : "Invalid sync batch",
        });
        break;
      }
    }
  }

  return { state: current, appliedBatches, appliedOps, pendingDevices, rejectedDevices };
}
