import type { AppDatabaseSnapshot, SyncChange } from '../types/pm';
import { isValidSnapshotShape } from './syncMerge';

export interface SyncStateResponse {
  revision: number;
  cursor: number;
  updatedAt: string;
  updatedBy: string;
  hasSnapshot: boolean;
  snapshot: AppDatabaseSnapshot | null;
}

export interface SyncDeltaResponse {
  changes: SyncChange[];
  cursor: number;
  latestCursor: number;
  hasMore: boolean;
}

export interface SyncPushResponse {
  ok: boolean;
  merged?: boolean;
  revision: number;
  updatedAt: string;
  updatedBy: string;
  snapshot: AppDatabaseSnapshot;
}

export interface SyncEventPayload {
  revision: number;
  updatedAt: string;
  updatedBy: string;
  clientId: string;
}

export function canUseServerSync(): boolean {
  if (typeof window === 'undefined') return false;
  const proto = window.location.protocol;
  return proto === 'http:' || proto === 'https:';
}

export async function fetchServerSyncState(): Promise<SyncStateResponse | null> {
  if (!canUseServerSync()) return null;
  try {
    const res = await fetch('/api/sync/state', {
      method: 'GET',
      cache: 'no-store',
      credentials: 'same-origin',
    });
    if (!res.ok) return null;
    const data = (await res.json()) as SyncStateResponse;
    if (typeof data.revision !== 'number') return null;
    if (data.snapshot !== null && !isValidSnapshotShape(data.snapshot)) {
      return null;
    }
    return data;
  } catch {
    return null;
  }
}

export async function fetchServerSyncDelta(cursor: number): Promise<SyncDeltaResponse | null> {
  if (!canUseServerSync()) return null;
  try {
    const res = await fetch(`/api/sync/delta?cursor=${encodeURIComponent(cursor)}`, {
      method: 'GET',
      cache: 'no-store',
      credentials: 'same-origin',
    });
    if (!res.ok) return null;
    const data = (await res.json()) as SyncDeltaResponse;
    if (
      !Array.isArray(data.changes) ||
      typeof data.cursor !== 'number' ||
      typeof data.latestCursor !== 'number' ||
      typeof data.hasMore !== 'boolean'
    ) return null;
    return data;
  } catch {
    return null;
  }
}

export async function pushServerSyncState(params: {
  clientId: string;
  actorName: string;
  baseRevision: number;
  baseSnapshot: AppDatabaseSnapshot | null;
  snapshot: AppDatabaseSnapshot;
  mode?: 'merge' | 'replace';
}): Promise<SyncPushResponse | null> {
  if (!canUseServerSync()) return null;
  try {
    const res = await fetch('/api/sync/push', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
      },
      credentials: 'same-origin',
      body: JSON.stringify({ ...params, snapshot: { ...params.snapshot, users: [] } }),
    });
    if (!res.ok) return null;
    const data = (await res.json()) as SyncPushResponse;
    if (!data.ok || !isValidSnapshotShape(data.snapshot)) return null;
    return data;
  } catch {
    return null;
  }
}

export function subscribeServerSyncStream(
  onSyncEvent: (payload: SyncEventPayload) => void
): () => void {
  if (!canUseServerSync() || typeof EventSource === 'undefined') {
    return () => {};
  }

  const es = new EventSource('/api/sync/stream', { withCredentials: true });
  const handleSync = (evt: MessageEvent) => {
    try {
      const parsed = JSON.parse(evt.data) as SyncEventPayload;
      if (typeof parsed.revision === 'number') {
        onSyncEvent(parsed);
      }
    } catch {
      // Ignore malformed SSE chunk
    }
  };

  es.addEventListener('sync', handleSync as EventListener);
  return () => {
    es.removeEventListener('sync', handleSync as EventListener);
    es.close();
  };
}
