import { createHash, randomBytes, randomUUID } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import bcrypt from 'bcryptjs';
import type { AuthenticatedUser, UserRole } from '../../src/types/pm.ts';
import {
  createRecoveryCode,
  decryptTotpSecret,
  encryptTotpSecret,
  hashRecoveryCode,
  newTotpSecret,
  recoveryCodeMatches,
  createTotpUri,
  verifyTotpCode,
} from './totp.ts';

const SESSION_LIFETIME_MS = 8 * 60 * 60 * 1000;

export interface AuthUser extends AuthenticatedUser {
  passwordHash: string;
  failedLoginAttempts: number;
  lockedUntil: string | null;
  mustChangePassword: boolean;
  twoFactorEnabled: boolean;
  twoFactorSecretEncrypted: string | null;
  twoFactorPendingSecretEncrypted: string | null;
  recoveryCodeHashes: string[];
  twoFactorFailedAttempts: number;
  twoFactorLockedUntil: string | null;
}

export function listAllSessions(): StoredSession[] {
  const now = Date.now();
  return readState().sessions.filter((session) => Date.parse(session.expiresAt) > now);
}

export function revokeAllSessionsForUser(userId: string): number {
  const state = readState();
  const before = state.sessions.length;
  state.sessions = state.sessions.filter((session) => session.userId !== userId);
  const revoked = before - state.sessions.length;
  if (revoked) writeState(state);
  return revoked;
}

interface StoredSession {
  id: string;
  userId: string;
  tokenHash: string;
  createdAt: string;
  expiresAt: string;
  userAgent: string;
  ipAddress: string;
}

interface AuthState {
  users: AuthUser[];
  sessions: StoredSession[];
  challenges: StoredChallenge[];
  requireTwoFactorForAll: boolean;
}

interface StoredChallenge {
  userId: string;
  tokenHash: string;
  expiresAt: string;
  failedAttempts: number;
}

function dataFile(): string {
  return path.join(path.resolve(process.env.DATA_DIR || '.data'), 'auth-state.json');
}

function emptyState(): AuthState {
  return { users: [], sessions: [], challenges: [], requireTwoFactorForAll: false };
}

function readState(): AuthState {
  try {
    const raw = fs.readFileSync(dataFile(), 'utf8');
    const parsed: unknown = JSON.parse(raw);
    if (
      parsed &&
      typeof parsed === 'object' &&
      Array.isArray((parsed as AuthState).users) &&
      Array.isArray((parsed as AuthState).sessions)
    ) {
      const state = parsed as Partial<AuthState>;
      return {
        users: (state.users ?? []).map((user) => ({
          ...user,
          twoFactorSecretEncrypted: user.twoFactorSecretEncrypted ?? null,
          twoFactorPendingSecretEncrypted: user.twoFactorPendingSecretEncrypted ?? null,
          twoFactorEnabled: user.twoFactorEnabled ?? false,
          recoveryCodeHashes: user.recoveryCodeHashes ?? [],
          twoFactorFailedAttempts: user.twoFactorFailedAttempts ?? 0,
          twoFactorLockedUntil: user.twoFactorLockedUntil ?? null,
        })),
        sessions: state.sessions ?? [],
        challenges: state.challenges ?? [],
        requireTwoFactorForAll: state.requireTwoFactorForAll ?? false,
      };
    }
  } catch (error) {
    if (!(error instanceof Error && 'code' in error && error.code === 'ENOENT')) {
      throw new Error('Không thể đọc dữ liệu xác thực trên máy chủ.', { cause: error });
    }
  }
  return emptyState();
}

function writeState(state: AuthState): void {
  const file = dataFile();
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  const tempFile = `${file}.tmp`;
  fs.writeFileSync(tempFile, JSON.stringify(state), { encoding: 'utf8', mode: 0o600 });
  fs.renameSync(tempFile, file);
}

function tokenDigest(token: string): string {
  return createHash('sha256').update(token).digest('hex');
}

export function sanitizeUser(user: AuthUser): AuthenticatedUser {
  const {
    passwordHash: _passwordHash,
    failedLoginAttempts: _failed,
    lockedUntil: _locked,
    twoFactorSecretEncrypted: _secret,
    twoFactorPendingSecretEncrypted: _pendingSecret,
    recoveryCodeHashes: _recoveryCodes,
    twoFactorFailedAttempts: _twoFactorFailures,
    twoFactorLockedUntil: _twoFactorLockedUntil,
    ...safeUser
  } = user;
  return safeUser;
}

export function validatePassword(password: string): boolean {
  return password.length >= 10 &&
    /[a-z]/.test(password) &&
    /[A-Z]/.test(password) &&
    /\d/.test(password);
}

export async function createInitialOwner(input: {
  username: string;
  email: string;
  fullName: string;
  password: string;
}): Promise<AuthUser | null> {
  if (!validatePassword(input.password)) {
    throw new Error('Mật khẩu phải có ít nhất 10 ký tự, gồm chữ hoa, chữ thường và số.');
  }
  const passwordHash = await bcrypt.hash(input.password, 12);
  const state = readState();
  if (state.users.length > 0) return null;
  const now = new Date().toISOString();
  const user: AuthUser = {
    id: randomUUID(),
    username: input.username.trim(),
    email: input.email.trim().toLowerCase(),
    fullName: input.fullName.trim(),
    role: 'Chủ sở hữu',
    partyGroup: 'Ban điều hành',
    organization: 'Chủ sở hữu hệ thống',
    employeeId: '',
    assignedProjectIds: [],
    active: true,
    passwordHash,
    failedLoginAttempts: 0,
    lockedUntil: null,
    mustChangePassword: false,
    twoFactorEnabled: false,
    twoFactorSecretEncrypted: null,
    twoFactorPendingSecretEncrypted: null,
    recoveryCodeHashes: [],
    twoFactorFailedAttempts: 0,
    twoFactorLockedUntil: null,
  };
  state.users.push(user);
  writeState(state);
  return user;
}

export function hasUsers(): boolean {
  return readState().users.length > 0;
}

export function listUsers(): AuthUser[] {
  return readState().users;
}

export async function createManagedUser(input: {
  username: string;
  email: string;
  fullName: string;
  role: UserRole;
  partyGroup?: AuthUser['partyGroup'];
  organization?: string;
  employeeId?: string;
  assignedProjectIds: string[];
  password: string;
}): Promise<AuthUser> {
  if (!validatePassword(input.password)) {
    throw new Error('Mật khẩu phải có ít nhất 10 ký tự, gồm chữ hoa, chữ thường và số.');
  }
  const passwordHash = await bcrypt.hash(input.password, 12);
  const state = readState();
  const username = input.username.trim();
  const email = input.email.trim().toLowerCase();
  if (state.users.some((user) =>
    user.username.toLowerCase() === username.toLowerCase() || user.email.toLowerCase() === email
  )) {
    throw new Error('Tên đăng nhập hoặc email đã được sử dụng.');
  }
  const user: AuthUser = {
    id: randomUUID(),
    username,
    email,
    fullName: input.fullName.trim(),
    role: input.role,
    partyGroup: input.partyGroup,
    organization: input.organization,
    employeeId: input.employeeId ?? '',
    assignedProjectIds: input.assignedProjectIds,
    active: true,
    passwordHash,
    failedLoginAttempts: 0,
    lockedUntil: null,
    mustChangePassword: true,
    twoFactorEnabled: false,
    twoFactorSecretEncrypted: null,
    twoFactorPendingSecretEncrypted: null,
    recoveryCodeHashes: [],
    twoFactorFailedAttempts: 0,
    twoFactorLockedUntil: null,
  };
  state.users.push(user);
  writeState(state);
  return user;
}

export async function updateManagedUser(
  userId: string,
  input: Partial<{
    username: string;
    email: string;
    fullName: string;
    role: UserRole;
    partyGroup: AuthUser['partyGroup'];
    organization: string;
    employeeId: string;
    assignedProjectIds: string[];
    active: boolean;
    password: string;
  }>
): Promise<AuthUser | null> {
  const state = readState();
  const user = state.users.find((item) => item.id === userId);
  if (!user || user.role === 'Chủ sở hữu') return null;
  if (input.password !== undefined) {
    if (!validatePassword(input.password)) {
      throw new Error('Mật khẩu phải có ít nhất 10 ký tự, gồm chữ hoa, chữ thường và số.');
    }
    user.passwordHash = await bcrypt.hash(input.password, 12);
    user.mustChangePassword = true;
    state.sessions = state.sessions.filter((session) => session.userId !== user.id);
  }
  if (input.username !== undefined) user.username = input.username.trim();
  if (input.email !== undefined) user.email = input.email.trim().toLowerCase();
  if (input.fullName !== undefined) user.fullName = input.fullName.trim();
  if (input.role !== undefined) user.role = input.role;
  if (input.partyGroup !== undefined) user.partyGroup = input.partyGroup;
  if (input.organization !== undefined) user.organization = input.organization;
  if (input.employeeId !== undefined) user.employeeId = input.employeeId;
  if (input.assignedProjectIds !== undefined) user.assignedProjectIds = input.assignedProjectIds;
  if (input.active !== undefined) user.active = input.active;
  if (state.users.some((other) =>
    other.id !== user.id &&
    (other.username.toLowerCase() === user.username.toLowerCase() || other.email.toLowerCase() === user.email.toLowerCase())
  )) {
    throw new Error('Tên đăng nhập hoặc email đã được sử dụng.');
  }
  writeState(state);
  return user;
}

export function deleteManagedUser(userId: string): boolean {
  const state = readState();
  const user = state.users.find((item) => item.id === userId);
  if (!user || user.role === 'Chủ sở hữu') return false;
  state.users = state.users.filter((item) => item.id !== userId);
  state.sessions = state.sessions.filter((session) => session.userId !== userId);
  writeState(state);
  return true;
}

export function findUser(username: string): AuthUser | undefined {
  const key = username.trim().toLowerCase();
  return readState().users.find(
    (user) => user.username.trim().toLowerCase() === key || user.email.toLowerCase() === key
  );
}

export async function verifyPassword(user: AuthUser, password: string): Promise<boolean> {
  return bcrypt.compare(password, user.passwordHash);
}

export function recordLoginFailure(userId: string): boolean {
  const state = readState();
  const user = state.users.find((item) => item.id === userId);
  if (!user) return false;
  user.failedLoginAttempts += 1;
  const locked = user.failedLoginAttempts >= 5;
  if (locked) {
    user.failedLoginAttempts = 0;
    user.lockedUntil = new Date(Date.now() + 15 * 60 * 1000).toISOString();
  }
  writeState(state);
  return locked;
}

export function recordLoginSuccess(userId: string): void {
  const state = readState();
  const user = state.users.find((item) => item.id === userId);
  if (!user) return;
  user.failedLoginAttempts = 0;
  user.lockedUntil = null;
  writeState(state);
}

export function isUserLocked(user: AuthUser): boolean {
  return Boolean(user.lockedUntil && Date.parse(user.lockedUntil) > Date.now());
}

export function createSession(user: AuthUser, userAgent: string, ipAddress: string): {
  token: string;
  expiresAt: string;
} {
  const state = readState();
  const now = new Date();
  const expiresAt = new Date(now.getTime() + SESSION_LIFETIME_MS).toISOString();
  const token = randomBytes(32).toString('base64url');
  state.sessions = state.sessions.filter((session) => Date.parse(session.expiresAt) > now.getTime());
  state.sessions.push({
    id: randomUUID(),
    userId: user.id,
    tokenHash: tokenDigest(token),
    createdAt: now.toISOString(),
    expiresAt,
    userAgent,
    ipAddress,
  });
  writeState(state);
  return { token, expiresAt };
}

export function findUserBySession(token: string): AuthUser | undefined {
  const state = readState();
  const digest = tokenDigest(token);
  const session = state.sessions.find(
    (item) => item.tokenHash === digest && Date.parse(item.expiresAt) > Date.now()
  );
  return session?.userId
    ? state.users.find((user) => user.id === session.userId && user.active)
    : undefined;
}

export function twoFactorIsRequired(user: AuthUser): boolean {
  const state = readState();
  return user.twoFactorEnabled ||
    user.role === 'Chủ sở hữu' ||
    user.role === 'Quản trị viên' ||
    state.requireTwoFactorForAll;
}

export function setRequireTwoFactorForAll(ownerId: string, required: boolean): boolean {
  const state = readState();
  const owner = state.users.find((user) => user.id === ownerId && user.role === 'Chủ sở hữu');
  if (!owner || (required && !isTwoFactorSetupComplete(owner))) return false;
  state.requireTwoFactorForAll = required;
  writeState(state);
  return true;
}

export function revokeSessionById(sessionId: string, userId?: string): boolean {
  const state = readState();
  const before = state.sessions.length;
  state.sessions = state.sessions.filter(
    (session) => session.id !== sessionId || (userId && session.userId !== userId)
  );
  if (state.sessions.length === before) return false;
  writeState(state);
  return true;
}

export function listUserSessions(userId: string): StoredSession[] {
  const now = Date.now();
  return readState().sessions.filter(
    (session) => session.userId === userId && Date.parse(session.expiresAt) > now
  );
}

export function beginTwoFactorSetup(userId: string): { secret: string; uri: string } {
  const state = readState();
  const user = state.users.find((item) => item.id === userId);
  if (!user || user.twoFactorEnabled) throw new Error('Không thể bắt đầu thiết lập 2FA cho tài khoản này.');
  const secret = newTotpSecret();
  user.twoFactorPendingSecretEncrypted = encryptTotpSecret(secret);
  writeState(state);
  return { secret, uri: createTotpUri(secret, user.email) };
}

function checkSecondFactor(user: AuthUser, code: string): boolean {
  if (user.twoFactorLockedUntil && Date.parse(user.twoFactorLockedUntil) > Date.now()) return false;
  if (user.twoFactorSecretEncrypted) {
    try {
      if (verifyTotpCode(code, decryptTotpSecret(user.twoFactorSecretEncrypted))) return true;
    } catch (error) {
      if (error instanceof Error && error.message.includes('APP_SECRET_KEY')) throw error;
      throw new Error('Không thể giải mã khóa xác thực 2 lớp đã lưu.', { cause: error });
    }
  }
  const matchedIndex = user.recoveryCodeHashes.findIndex((hash) => recoveryCodeMatches(code, hash));
  if (matchedIndex >= 0) {
    user.recoveryCodeHashes.splice(matchedIndex, 1);
    return true;
  }
  return false;
}

function countTwoFactorFailure(user: AuthUser, state: AuthState): void {
  user.twoFactorFailedAttempts += 1;
  if (user.twoFactorFailedAttempts >= 5) {
    user.twoFactorFailedAttempts = 0;
    user.twoFactorLockedUntil = new Date(Date.now() + 15 * 60 * 1000).toISOString();
    state.sessions = state.sessions.filter((session) => session.userId !== user.id);
  }
}

export function confirmTwoFactorSetup(userId: string, code: string): string[] | null {
  const state = readState();
  const user = state.users.find((item) => item.id === userId);
  if (!user?.twoFactorPendingSecretEncrypted) return null;
  if (user.twoFactorLockedUntil && Date.parse(user.twoFactorLockedUntil) > Date.now()) return null;
  const secret = decryptTotpSecret(user.twoFactorPendingSecretEncrypted);
  if (!verifyTotpCode(code, secret)) {
    countTwoFactorFailure(user, state);
    writeState(state);
    return null;
  }
  const recoveryCodes = Array.from({ length: 10 }, createRecoveryCode);
  user.twoFactorSecretEncrypted = user.twoFactorPendingSecretEncrypted;
  user.twoFactorPendingSecretEncrypted = null;
  user.twoFactorEnabled = true;
  user.twoFactorFailedAttempts = 0;
  user.twoFactorLockedUntil = null;
  user.recoveryCodeHashes = recoveryCodes.map(hashRecoveryCode);
  writeState(state);
  return recoveryCodes;
}

export function createLoginChallenge(user: AuthUser): string {
  const state = readState();
  const token = randomBytes(32).toString('base64url');
  state.challenges = state.challenges.filter((challenge) => Date.parse(challenge.expiresAt) > Date.now());
  state.challenges.push({
    userId: user.id,
    tokenHash: tokenDigest(token),
    expiresAt: new Date(Date.now() + 5 * 60 * 1000).toISOString(),
    failedAttempts: 0,
  });
  writeState(state);
  return token;
}

export function verifyLoginChallenge(token: string, code: string): AuthUser | null {
  const state = readState();
  const digest = tokenDigest(token);
  const challenge = state.challenges.find(
    (item) => item.tokenHash === digest && Date.parse(item.expiresAt) > Date.now()
  );
  const user = challenge && state.users.find((item) => item.id === challenge.userId);
  if (!challenge || !user || (user.twoFactorLockedUntil && Date.parse(user.twoFactorLockedUntil) > Date.now())) {
    return null;
  }
  if (checkSecondFactor(user, code)) {
    user.twoFactorFailedAttempts = 0;
    user.twoFactorLockedUntil = null;
    state.challenges = state.challenges.filter((item) => item !== challenge);
    writeState(state);
    return user;
  }
  countTwoFactorFailure(user, state);
  challenge.failedAttempts += 1;
  if (challenge.failedAttempts >= 5) {
    state.challenges = state.challenges.filter((item) => item !== challenge);
  }
  if (user.twoFactorLockedUntil) {
    state.sessions = state.sessions.filter((session) => session.userId !== user.id);
  }
  writeState(state);
  return null;
}

export async function changeOwnPassword(
  userId: string,
  currentPassword: string,
  newPassword: string,
  verificationCode: string,
  currentSessionToken: string
): Promise<AuthUser | null> {
  if (!validatePassword(newPassword)) {
    throw new Error('Mật khẩu mới phải có ít nhất 10 ký tự, gồm chữ hoa, chữ thường và số.');
  }
  const state = readState();
  const user = state.users.find((item) => item.id === userId);
  if (!user || !(await bcrypt.compare(currentPassword, user.passwordHash))) return null;
  if (user.twoFactorEnabled && !checkSecondFactor(user, verificationCode)) {
    countTwoFactorFailure(user, state);
    writeState(state);
    return null;
  }
  user.passwordHash = await bcrypt.hash(newPassword, 12);
  user.mustChangePassword = false;
  user.failedLoginAttempts = 0;
  user.lockedUntil = null;
  const currentDigest = tokenDigest(currentSessionToken);
  state.sessions = state.sessions.filter(
    (session) => session.userId !== user.id || session.tokenHash === currentDigest
  );
  writeState(state);
  return user;
}

export function disableTwoFactor(userId: string, password: string, code: string): boolean {
  const state = readState();
  const user = state.users.find((item) => item.id === userId);
  if (!user || twoFactorRequiredInState(user, state) || !user.twoFactorSecretEncrypted) return false;
  if (
    (user.twoFactorLockedUntil && Date.parse(user.twoFactorLockedUntil) > Date.now()) ||
    !bcrypt.compareSync(password, user.passwordHash) ||
    !checkSecondFactor(user, code)
  ) {
    countTwoFactorFailure(user, state);
    if (user.twoFactorLockedUntil) {
      state.sessions = state.sessions.filter((session) => session.userId !== user.id);
    }
    writeState(state);
    return false;
  }
  user.twoFactorSecretEncrypted = null;
  user.twoFactorPendingSecretEncrypted = null;
  user.twoFactorEnabled = false;
  user.recoveryCodeHashes = [];
  user.twoFactorFailedAttempts = 0;
  user.twoFactorLockedUntil = null;
  writeState(state);
  return true;
}

function twoFactorRequiredInState(user: AuthUser, state: AuthState): boolean {
  return user.role === 'Chủ sở hữu' || user.role === 'Quản trị viên' || state.requireTwoFactorForAll;
}

export function isTwoFactorSetupComplete(user: AuthUser): boolean {
  return Boolean(user.twoFactorEnabled && user.twoFactorSecretEncrypted);
}

export function revokeSession(token: string): void {
  const state = readState();
  const digest = tokenDigest(token);
  state.sessions = state.sessions.filter((session) => session.tokenHash !== digest);
  writeState(state);
}

export function roleCanBeAssigned(actorRole: UserRole, targetRole: UserRole): boolean {
  const ranks: Record<UserRole, number> = {
    'Chủ sở hữu': 5,
    'Quản trị viên': 4,
    'Quản lý dự án': 3,
    'Nhân viên': 2,
    'Người xem': 1,
  };
  return ranks[actorRole] > ranks[targetRole];
}
