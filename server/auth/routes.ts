import { createHash } from 'node:crypto';
import { Router } from 'express';
import { rateLimit } from 'express-rate-limit';
import { z } from 'zod';
import QRCode from 'qrcode';
import {
  beginTwoFactorSetup,
  changeOwnPassword,
  confirmTwoFactorSetup,
  createInitialOwner,
  createLoginChallenge,
  createSession,
  disableTwoFactor,
  findUser,
  hasUsers,
  isTwoFactorSetupComplete,
  isUserLocked,
  listUserSessions,
  listAllSessions,
  recordLoginFailure,
  recordLoginSuccess,
  revokeSessionById,
  revokeSession,
  sanitizeUser,
  twoFactorIsRequired,
  setRequireTwoFactorForAll,
  verifyPassword,
  verifyLoginChallenge,
} from './store.ts';
import { currentUser, readSessionCookie, requireAuth, SESSION_COOKIE } from './middleware.ts';

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 30,
  standardHeaders: 'draft-8',
  legacyHeaders: false,
  message: { ok: false, error: 'Không thể đăng nhập lúc này. Vui lòng thử lại sau.' },
});

const setupSchema = z.object({
  username: z.string().trim().min(3).max(80),
  email: z.string().trim().email().max(254),
  fullName: z.string().trim().min(2).max(120),
  password: z.string().min(10).max(256),
});

const loginSchema = z.object({
  username: z.string().trim().min(1).max(254),
  password: z.string().min(1).max(256),
});

const secondFactorSchema = z.object({
  challengeToken: z.string().min(20).max(200),
  code: z.string().trim().min(6).max(30),
});

const setupCodeSchema = z.object({ code: z.string().regex(/^\d{6}$/) });
const disableSchema = z.object({
  password: z.string().min(1).max(256),
  code: z.string().trim().min(6).max(30),
});
const requirementSchema = z.object({ required: z.boolean() });
const changePasswordSchema = z.object({
  currentPassword: z.string().min(1).max(256),
  newPassword: z.string().min(10).max(256),
  code: z.string().trim().max(30).optional().default(''),
});

function setSessionCookie(res: import('express').Response, token: string): void {
  const secure = process.env.NODE_ENV === 'production' ? '; Secure' : '';
  res.setHeader(
    'Set-Cookie',
    `${SESSION_COOKIE}=${encodeURIComponent(token)}; HttpOnly; SameSite=Strict; Path=/; Max-Age=28800${secure}`
  );
}

export function createAuthRouter(): Router {
  const router = Router();

  router.get('/status', (_req, res) => {
    res.json({ setupRequired: !hasUsers(), demoMode: process.env.DEMO_MODE === 'true' });
  });

  router.post('/setup', loginLimiter, async (req, res, next) => {
    const parsed = setupSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ ok: false, error: 'Thông tin thiết lập chưa hợp lệ.' });
      return;
    }
    try {
      const owner = await createInitialOwner(parsed.data);
      if (!owner) {
        res.status(409).json({ ok: false, error: 'Hệ thống đã được thiết lập.' });
        return;
      }
      const { token } = createSession(owner, req.get('user-agent') ?? '', req.ip ?? 'unknown');
      setSessionCookie(res, token);
      res.status(201).json({ ok: true, user: sanitizeUser(owner) });
    } catch (error) {
      next(error);
    }
  });

  router.post('/login', loginLimiter, async (req, res) => {
    const parsed = loginSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(401).json({ ok: false, error: 'Tên đăng nhập hoặc mật khẩu không chính xác.' });
      return;
    }
    const user = findUser(parsed.data.username);
    if (!user || !user.active || isUserLocked(user) || !(await verifyPassword(user, parsed.data.password))) {
      if (user && !isUserLocked(user)) recordLoginFailure(user.id);
      res.status(401).json({ ok: false, error: 'Tên đăng nhập hoặc mật khẩu không chính xác.' });
      return;
    }
    recordLoginSuccess(user.id);
    if (twoFactorIsRequired(user) && !isTwoFactorSetupComplete(user)) {
      const { token } = createSession(user, req.get('user-agent') ?? '', req.ip ?? 'unknown');
      setSessionCookie(res, token);
      res.json({ ok: true, twoFactorSetupRequired: true, user: sanitizeUser(user) });
      return;
    }
    if (twoFactorIsRequired(user)) {
      res.json({
        ok: true,
        requiresTwoFactor: true,
        challengeToken: createLoginChallenge(user),
      });
      return;
    }
    const { token } = createSession(user, req.get('user-agent') ?? '', req.ip ?? 'unknown');
    setSessionCookie(res, token);
    if (user.mustChangePassword) {
      res.json({ ok: true, mustChangePassword: true, user: sanitizeUser(user) });
      return;
    }
    res.json({ ok: true, user: sanitizeUser(user), mustChangePassword: user.mustChangePassword });
  });

  router.post('/verify-2fa', loginLimiter, (req, res) => {
    const parsed = secondFactorSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(401).json({ ok: false, error: 'Mã xác thực không chính xác hoặc đã hết hạn.' });
      return;
    }
    const user = verifyLoginChallenge(parsed.data.challengeToken, parsed.data.code);
    if (!user || !user.active) {
      res.status(401).json({ ok: false, error: 'Mã xác thực không chính xác hoặc đã hết hạn.' });
      return;
    }
    const { token } = createSession(user, req.get('user-agent') ?? '', req.ip ?? 'unknown');
    setSessionCookie(res, token);
    res.json({ ok: true, user: sanitizeUser(user), mustChangePassword: user.mustChangePassword });
  });

  router.get('/me', requireAuth, (req, res) => {
    res.json({ ok: true, user: currentUser(req) });
  });

  router.post('/logout', requireAuth, (req, res) => {
    const token = readSessionCookie(req);
    if (token) revokeSession(token);
    res.setHeader(
      'Set-Cookie',
      `${SESSION_COOKIE}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0${process.env.NODE_ENV === 'production' ? '; Secure' : ''}`
    );
    res.status(204).end();
  });

  router.post('/refresh', requireAuth, (req: import('express').Request & { authUser?: import('./store.ts').AuthUser }, res) => {
    const token = readSessionCookie(req);
    if (token) revokeSession(token);
    const user = req.authUser;
    if (!user) {
      res.status(401).json({ ok: false, error: 'Phiên đăng nhập đã hết hạn.' });
      return;
    }
    const { token: refreshedToken } = createSession(user, req.get('user-agent') ?? '', req.ip ?? 'unknown');
    setSessionCookie(res, refreshedToken);
    res.json({ ok: true });
  });

  router.post('/2fa/setup', requireAuth, async (req: import('express').Request & { authUser?: import('./store.ts').AuthUser }, res, next) => {
    try {
      const result = beginTwoFactorSetup(req.authUser!.id);
      const qrCodeDataUrl = await QRCode.toDataURL(result.uri, { errorCorrectionLevel: 'M' });
      res.json({ ok: true, secret: result.secret, qrCodeDataUrl });
    } catch (error) {
      next(error);
    }
  });

  router.post('/password/change', requireAuth, async (req: import('express').Request & { authUser?: import('./store.ts').AuthUser }, res, next) => {
    const parsed = changePasswordSchema.safeParse(req.body);
    const token = readSessionCookie(req);
    if (!parsed.success || !token || !req.authUser) {
      res.status(400).json({ ok: false, error: 'Thông tin đổi mật khẩu chưa hợp lệ.' });
      return;
    }
    try {
      const user = await changeOwnPassword(
        req.authUser.id,
        parsed.data.currentPassword,
        parsed.data.newPassword,
        parsed.data.code,
        token
      );
      if (!user) {
        res.status(403).json({ ok: false, error: 'Mật khẩu hiện tại hoặc mã xác thực không chính xác.' });
        return;
      }
      res.json({ ok: true, user: sanitizeUser(user) });
    } catch (error) {
      next(error);
    }
  });

  router.post('/2fa/confirm', requireAuth, (req: import('express').Request & { authUser?: import('./store.ts').AuthUser }, res) => {
    const parsed = setupCodeSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ ok: false, error: 'Mã xác thực phải gồm đúng 6 chữ số.' });
      return;
    }
    const recoveryCodes = confirmTwoFactorSetup(req.authUser!.id, parsed.data.code);
    if (!recoveryCodes) {
      res.status(400).json({ ok: false, error: 'Mã xác thực không hợp lệ. Hãy thử lại.' });
      return;
    }
    res.json({ ok: true, recoveryCodes });
  });

  router.post('/2fa/disable', requireAuth, (req: import('express').Request & { authUser?: import('./store.ts').AuthUser }, res) => {
    const parsed = disableSchema.safeParse(req.body);
    if (!parsed.success || !disableTwoFactor(req.authUser!.id, parsed.data.password, parsed.data.code)) {
      res.status(403).json({ ok: false, error: 'Không thể tắt 2FA. Hãy kiểm tra quyền, mật khẩu và mã xác thực.' });
      return;
    }
    res.json({ ok: true });
  });

  router.get('/sessions', requireAuth, (req: import('express').Request & { authUser?: import('./store.ts').AuthUser }, res) => {
    const user = req.authUser!;
    const currentToken = readSessionCookie(req);
    const visibleSessions = user.role === 'Chủ sở hữu' ? listAllSessions() : listUserSessions(user.id);
    const sessions = visibleSessions.map((session) => ({
      id: session.id,
      userId: user.role === 'Chủ sở hữu' ? session.userId : undefined,
      createdAt: session.createdAt,
      expiresAt: session.expiresAt,
      userAgent: session.userAgent,
      ipAddress: session.ipAddress,
      current: Boolean(currentToken && session.tokenHash === createHashForSession(currentToken)),
    }));
    res.json({ sessions });
  });

  router.delete('/sessions/:sessionId', requireAuth, (req: import('express').Request & { authUser?: import('./store.ts').AuthUser }, res) => {
    const actor = req.authUser!;
    const sessions = actor.role === 'Chủ sở hữu' ? listAllSessions() : listUserSessions(actor.id);
    const targetSession = sessions.find((session) => session.id === req.params.sessionId);
    const ownedByActor = targetSession?.userId === actor.id;
    if (
      !targetSession ||
      (actor.role !== 'Chủ sở hữu' && !ownedByActor) ||
      !revokeSessionById(targetSession.id, actor.role === 'Chủ sở hữu' ? undefined : actor.id)
    ) {
      res.status(404).json({ ok: false, error: 'Không tìm thấy phiên đăng nhập.' });
      return;
    }
    res.status(204).end();
  });

  router.put('/security/require-2fa', requireAuth, (req: import('express').Request & { authUser?: import('./store.ts').AuthUser }, res) => {
    const parsed = requirementSchema.safeParse(req.body);
    if (
      !parsed.success ||
      req.authUser?.role !== 'Chủ sở hữu' ||
      !setRequireTwoFactorForAll(req.authUser.id, parsed.data.required)
    ) {
      res.status(403).json({ ok: false, error: 'Chỉ Chủ sở hữu đã bật 2FA mới được thay đổi chính sách này.' });
      return;
    }
    res.json({ ok: true, required: parsed.data.required });
  });

  return router;
}

function createHashForSession(token: string): string {
  return createHash('sha256').update(token).digest('hex');
}
