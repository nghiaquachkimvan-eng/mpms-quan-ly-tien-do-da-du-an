import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createSeedData } from '../../src/data/seedData.ts';
import { createWorkspaceStore } from './index.ts';

test('workspace store migrates legacy JSON and versions updates and soft deletions', () => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'mpms-sqlite-'));
  const databaseFile = path.join(directory, 'mpms.sqlite');
  const legacyFile = path.join(directory, 'mpms-shared-workspace.json');
  const initialSnapshot = createSeedData();
  initialSnapshot.users = [{
    id: 'legacy-user',
    username: 'legacy',
    fullName: 'Tài khoản cũ',
    role: 'Người xem',
    employeeId: '',
    assignedProjectIds: [],
    active: true,
  }];
  fs.writeFileSync(legacyFile, JSON.stringify({
    revision: 4,
    updatedAt: '2026-01-01T00:00:00.000Z',
    updatedBy: 'Owner',
    snapshot: initialSnapshot,
  }));

  const store = createWorkspaceStore(databaseFile, legacyFile);
  try {
    const migrated = store.load();
    assert.equal(migrated.revision, 4);
    assert.equal(migrated.snapshot?.users.length, 0);

    const snapshot = structuredClone(migrated.snapshot!);
    const task = snapshot.tasks[0];
    snapshot.tasks[0] = { ...task, progress: task.progress + 1 };
    store.save({
      revision: 5,
      updatedAt: '2026-01-02T00:00:00.000Z',
      updatedBy: 'Thành viên',
      snapshot,
    });

    const edit = store.changesSince(0).find((change) => change.id === task.id);
    assert.equal(edit?.entity, 'tasks');
    assert.equal(edit?.version, 2);
    assert.equal((edit?.data as typeof task).progress, task.progress + 1);

    const cursorAfterEdit = store.changesSince(0).length;
    snapshot.tasks = snapshot.tasks.filter((item) => item.id !== task.id);
    store.save({
      revision: 6,
      updatedAt: '2026-01-03T00:00:00.000Z',
      updatedBy: 'Thành viên',
      snapshot,
    });

    const deletion = store.changesSince(cursorAfterEdit)[0];
    assert.equal(deletion.id, task.id);
    assert.equal(deletion.version, 3);
    assert.equal(deletion.deletedAt, '2026-01-03T00:00:00.000Z');
    assert.equal(store.load().snapshot?.tasks.some((item) => item.id === task.id), false);
  } finally {
    store.close();
    fs.rmSync(directory, { recursive: true, force: true });
  }
});
