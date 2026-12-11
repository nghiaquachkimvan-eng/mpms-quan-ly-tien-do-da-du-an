import test from 'node:test';
import assert from 'node:assert/strict';
import type { AuthenticatedUser } from '../../src/types/pm.ts';
import { canAccessProject, hasPermission } from './index.ts';

function user(role: AuthenticatedUser['role'], assignedProjectIds: string[] = []): AuthenticatedUser {
  return {
    id: 'user-id',
    username: 'test',
    email: 'test@example.com',
    fullName: 'Người kiểm thử',
    role,
    employeeId: '',
    assignedProjectIds,
    active: true,
  };
}

test('Owner has permission across sensitive modules while Admin cannot manage security settings', () => {
  assert.equal(hasPermission(user('Chủ sở hữu'), 'Cài đặt bảo mật', 'sửa'), true);
  assert.equal(hasPermission(user('Quản trị viên'), 'Cài đặt bảo mật', 'sửa'), false);
  assert.equal(hasPermission(user('Quản trị viên'), 'Công việc', 'sửa'), true);
});

test('project access is restricted to assignments except for Owner and Admin', () => {
  assert.equal(canAccessProject(user('Quản lý dự án', ['project-1']), 'project-1'), true);
  assert.equal(canAccessProject(user('Quản lý dự án', ['project-1']), 'project-2'), false);
  assert.equal(canAccessProject(user('Chủ sở hữu'), 'project-2'), true);
});

test('budget access is not granted to viewer by default', () => {
  assert.equal(hasPermission(user('Người xem'), 'Ngân sách & Chi phí', 'xem'), false);
});
