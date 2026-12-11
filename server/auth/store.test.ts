import test from 'node:test';
import assert from 'node:assert/strict';
import bcrypt from 'bcryptjs';
import { roleCanBeAssigned, validatePassword } from './store.ts';

test('password policy requires length, uppercase, lowercase, and digits', () => {
  assert.equal(validatePassword('SecurePassword123'), true);
  assert.equal(validatePassword('password123'), false);
  assert.equal(validatePassword('PASSWORD123'), false);
  assert.equal(validatePassword('SecurePassword'), false);
});

test('password hashes use bcrypt and do not match plaintext values', async () => {
  const password = 'SecurePassword123';
  const hash = await bcrypt.hash(password, 12);
  assert.match(hash, /^\$2[aby]\$12\$/);
  assert.equal(hash.includes(password), false);
  assert.equal(await bcrypt.compare(password, hash), true);
});

test('only a higher role may manage a lower role', () => {
  assert.equal(roleCanBeAssigned('Chủ sở hữu', 'Quản trị viên'), true);
  assert.equal(roleCanBeAssigned('Quản trị viên', 'Quản trị viên'), false);
  assert.equal(roleCanBeAssigned('Quản lý dự án', 'Nhân viên'), true);
  assert.equal(roleCanBeAssigned('Nhân viên', 'Quản lý dự án'), false);
});
