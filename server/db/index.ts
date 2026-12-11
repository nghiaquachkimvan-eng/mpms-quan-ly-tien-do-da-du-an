import Database from 'better-sqlite3';
import fs from 'node:fs';
import path from 'node:path';
import type { AppDatabaseSnapshot, SyncChange } from '../../src/types/pm.ts';
import { isValidSnapshotShape } from '../../src/utils/syncMerge.ts';

export interface StoredWorkspaceState {
  revision: number;
  updatedAt: string;
  updatedBy: string;
  snapshot: AppDatabaseSnapshot | null;
}

const COLLECTIONS = [
  'departments',
  'employees',
  'resources',
  'projects',
  'phases',
  'tasks',
  'subtasks',
  'dependencies',
  'milestones',
  'budgets',
  'expenses',
  'users',
  'activityLogs',
] as const satisfies readonly (keyof AppDatabaseSnapshot)[];

type CollectionName = (typeof COLLECTIONS)[number];
type SyncableRecord = { id: string; projectId?: string | null; taskId?: string };

interface StoredRecord {
  id: string;
  project_id: string | null;
  version: number;
  updated_at: string;
  updated_by: string;
  deleted_at: string | null;
  data_json: string;
}

export interface WorkspaceStore {
  load(): StoredWorkspaceState;
  save(state: StoredWorkspaceState): void;
  changesSince(cursor: number, limit?: number): SyncChange[];
  latestCursor(): number;
  close(): void;
}

function stableSerialize(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(stableSerialize).join(',')}]`;
  const record = value as Record<string, unknown>;
  return `{${Object.keys(record).sort().map((key) =>
    `${JSON.stringify(key)}:${stableSerialize(record[key])}`).join(',')}}`;
}

function emptySnapshot(): AppDatabaseSnapshot {
  return {
    departments: [],
    employees: [],
    resources: [],
    projects: [],
    phases: [],
    tasks: [],
    subtasks: [],
    dependencies: [],
    milestones: [],
    budgets: [],
    expenses: [],
    users: [],
    activityLogs: [],
  };
}

function readLegacyState(legacyFile: string): StoredWorkspaceState {
  try {
    const parsed = JSON.parse(fs.readFileSync(legacyFile, 'utf8')) as Partial<StoredWorkspaceState>;
    if (
      typeof parsed.revision === 'number' &&
      (parsed.snapshot === null || isValidSnapshotShape(parsed.snapshot))
    ) {
      return {
        revision: parsed.revision,
        updatedAt: typeof parsed.updatedAt === 'string' ? parsed.updatedAt : new Date().toISOString(),
        updatedBy: typeof parsed.updatedBy === 'string' ? parsed.updatedBy : 'Hệ thống',
        snapshot: parsed.snapshot ? { ...parsed.snapshot, users: [] } : null,
      };
    }
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'ENOENT') {
      console.error('Không thể đọc dữ liệu workspace JSON cũ:', error);
    }
  }
  return {
    revision: 0,
    updatedAt: new Date().toISOString(),
    updatedBy: 'Hệ thống',
    snapshot: null,
  };
}

function recordProjectId(
  collection: CollectionName,
  item: SyncableRecord,
  taskProjectIds: Map<string, string>
): string | null {
  if (collection === 'projects') return item.id;
  return item.projectId ?? (item.taskId ? taskProjectIds.get(item.taskId) : null) ?? null;
}

export function createWorkspaceStore(databaseFile: string, legacyFile: string): WorkspaceStore {
  fs.mkdirSync(path.dirname(databaseFile), { recursive: true });
  const database = new Database(databaseFile);
  database.pragma('journal_mode = WAL');
  database.pragma('foreign_keys = ON');
  database.exec(`
    CREATE TABLE IF NOT EXISTS workspace_meta (
      singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
      revision INTEGER NOT NULL,
      updated_at TEXT NOT NULL,
      updated_by TEXT NOT NULL,
      has_snapshot INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS sync_changes (
      cursor INTEGER PRIMARY KEY AUTOINCREMENT,
      entity TEXT NOT NULL,
      record_id TEXT NOT NULL,
      project_id TEXT,
      version INTEGER NOT NULL,
      updated_at TEXT NOT NULL,
      updated_by TEXT NOT NULL,
      deleted_at TEXT,
      data_json TEXT
    );
    CREATE INDEX IF NOT EXISTS idx_sync_changes_project_cursor
      ON sync_changes(project_id, cursor);
  `);
  for (const collection of COLLECTIONS) {
    database.exec(`
      CREATE TABLE IF NOT EXISTS "${collection}" (
        id TEXT PRIMARY KEY,
        project_id TEXT,
        version INTEGER NOT NULL,
        updated_at TEXT NOT NULL,
        updated_by TEXT NOT NULL,
        deleted_at TEXT,
        data_json TEXT NOT NULL
      );
    `);
  }

  const hasMetadata = database.prepare(
    'SELECT 1 FROM workspace_meta WHERE singleton = 1'
  ).get();
  if (!hasMetadata) {
    const legacy = readLegacyState(legacyFile);
    const migrate = database.transaction(() => {
      if (legacy.snapshot) {
        for (const collection of COLLECTIONS) {
          const records = legacy.snapshot[collection] as SyncableRecord[];
          const insert = database.prepare(`
            INSERT INTO "${collection}"
              (id, project_id, version, updated_at, updated_by, deleted_at, data_json)
            VALUES (?, ?, 1, ?, ?, NULL, ?)
          `);
          const taskProjectIds = new Map(legacy.snapshot.tasks.map((task) => [task.id, task.projectId]));
          for (const item of records) {
            insert.run(
              item.id,
              recordProjectId(collection, item, taskProjectIds),
              legacy.updatedAt,
              legacy.updatedBy,
              JSON.stringify(item)
            );
          }
        }
      }
      database.prepare(`
        INSERT INTO workspace_meta (singleton, revision, updated_at, updated_by, has_snapshot)
        VALUES (1, ?, ?, ?, ?)
      `).run(
        legacy.revision,
        legacy.updatedAt,
        legacy.updatedBy,
        legacy.snapshot ? 1 : 0
      );
    });
    migrate();
  }

  function load(): StoredWorkspaceState {
    const metadata = database.prepare(`
      SELECT revision, updated_at, updated_by, has_snapshot
      FROM workspace_meta WHERE singleton = 1
    `).get() as {
      revision: number;
      updated_at: string;
      updated_by: string;
      has_snapshot: number;
    };
    if (!metadata.has_snapshot) {
      return {
        revision: metadata.revision,
        updatedAt: metadata.updated_at,
        updatedBy: metadata.updated_by,
        snapshot: null,
      };
    }

    const snapshot = emptySnapshot();
    for (const collection of COLLECTIONS) {
      const rows = database.prepare(`
        SELECT data_json FROM "${collection}" WHERE deleted_at IS NULL
      `).all() as Array<{ data_json: string }>;
      (snapshot[collection] as unknown[]) = rows.map((row) => JSON.parse(row.data_json));
    }
    return {
      revision: metadata.revision,
      updatedAt: metadata.updated_at,
      updatedBy: metadata.updated_by,
      snapshot,
    };
  }

  function save(state: StoredWorkspaceState): void {
    if (state.snapshot && !isValidSnapshotShape(state.snapshot)) {
      throw new Error('Dữ liệu workspace không đúng cấu trúc.');
    }
    const snapshot = state.snapshot
      ? { ...state.snapshot, users: [] }
      : null;
    const write = database.transaction(() => {
      if (snapshot) {
        const tasks = database.prepare('SELECT id, data_json FROM tasks').all() as Array<{
          id: string;
          data_json: string;
        }>;
        const taskProjectIds = new Map<string, string>(
          tasks.map((row) => {
            const task = JSON.parse(row.data_json) as { projectId: string };
            return [row.id, task.projectId];
          })
        );
        for (const task of snapshot.tasks) taskProjectIds.set(task.id, task.projectId);

        for (const collection of COLLECTIONS) {
          const existing = new Map<string, StoredRecord>(
            (database.prepare(`SELECT * FROM "${collection}"`).all() as StoredRecord[])
              .map((row) => [row.id, row])
          );
          const upsert = database.prepare(`
            INSERT INTO "${collection}"
              (id, project_id, version, updated_at, updated_by, deleted_at, data_json)
            VALUES (?, ?, ?, ?, ?, NULL, ?)
            ON CONFLICT(id) DO UPDATE SET
              project_id = excluded.project_id,
              version = excluded.version,
              updated_at = excluded.updated_at,
              updated_by = excluded.updated_by,
              deleted_at = NULL,
              data_json = excluded.data_json
          `);
          const appendChange = database.prepare(`
            INSERT INTO sync_changes
              (entity, record_id, project_id, version, updated_at, updated_by, deleted_at, data_json)
            VALUES (?, ?, ?, ?, ?, ?, NULL, ?)
          `);
          const incomingIds = new Set<string>();
          for (const item of snapshot[collection] as SyncableRecord[]) {
            incomingIds.add(item.id);
            const previous = existing.get(item.id);
            const serialized = stableSerialize(item);
            const unchanged = previous &&
              previous.deleted_at === null &&
              stableSerialize(JSON.parse(previous.data_json)) === serialized;
            if (unchanged) continue;

            const version = (previous?.version ?? 0) + 1;
            const projectId = recordProjectId(collection, item, taskProjectIds);
            const dataJson = JSON.stringify(item);
            upsert.run(item.id, projectId, version, state.updatedAt, state.updatedBy, dataJson);
            appendChange.run(
              collection,
              item.id,
              projectId,
              version,
              state.updatedAt,
              state.updatedBy,
              dataJson
            );
          }
          const markDeleted = database.prepare(`
            UPDATE "${collection}"
            SET version = ?, updated_at = ?, updated_by = ?, deleted_at = ?
            WHERE id = ?
          `);
          const appendDeletion = database.prepare(`
            INSERT INTO sync_changes
              (entity, record_id, project_id, version, updated_at, updated_by, deleted_at, data_json)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
          `);
          for (const row of existing.values()) {
            if (incomingIds.has(row.id) || row.deleted_at !== null) continue;
            const version = row.version + 1;
            markDeleted.run(version, state.updatedAt, state.updatedBy, state.updatedAt, row.id);
            appendDeletion.run(
              collection,
              row.id,
              row.project_id,
              version,
              state.updatedAt,
              state.updatedBy,
              state.updatedAt,
              row.data_json
            );
          }
        }
      }
      database.prepare(`
        UPDATE workspace_meta
        SET revision = ?, updated_at = ?, updated_by = ?, has_snapshot = ?
        WHERE singleton = 1
      `).run(state.revision, state.updatedAt, state.updatedBy, snapshot ? 1 : 0);
    });
    write();
  }

  function changesSince(cursor: number, limit = 500): SyncChange[] {
    const rows = database.prepare(`
      SELECT cursor, entity, record_id, project_id, version, updated_at, updated_by, deleted_at, data_json
      FROM sync_changes WHERE cursor > ? ORDER BY cursor LIMIT ?
    `).all(cursor, limit) as Array<{
      cursor: number;
      entity: string;
      record_id: string;
      project_id: string | null;
      version: number;
      updated_at: string;
      updated_by: string;
      deleted_at: string | null;
      data_json: string | null;
    }>;
    return rows.map((row) => ({
      cursor: row.cursor,
      id: row.record_id,
      entity: row.entity,
      projectId: row.project_id,
      version: row.version,
      updatedAt: row.updated_at,
      updatedBy: row.updated_by,
      deletedAt: row.deleted_at,
      data: row.data_json ? JSON.parse(row.data_json) : null,
    }));
  }

  function latestCursor(): number {
    const row = database.prepare('SELECT COALESCE(MAX(cursor), 0) AS cursor FROM sync_changes').get() as {
      cursor: number;
    };
    return row.cursor;
  }

  return {
    load,
    save,
    changesSince,
    latestCursor,
    close: () => database.close(),
  };
}
