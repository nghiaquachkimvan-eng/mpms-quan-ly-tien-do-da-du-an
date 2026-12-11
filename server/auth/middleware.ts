import type { NextFunction, Request, Response } from 'express';
import {
  findUserBySession,
  isTwoFactorSetupComplete,
  sanitizeUser,
  twoFactorIsRequired,
} from './store.ts';
import type { AuthUser } from './store.ts';

export interface AuthenticatedRequest extends Request {
  authUser?: AuthUser;
}

export const SESSION_COOKIE = 'mpms_session';

export function readSessionCookie(req: Request): string | null {
  const cookieHeader = req.headers.cookie;
  if (!cookieHeader) return null;
  const encodedName = `${SESSION_COOKIE}=`;
  const entry = cookieHeader.split(';').map((part) => part.trim()).find((part) => part.startsWith(encodedName));
  if (!entry) return null;
  try {
    return decodeURIComponent(entry.slice(encodedName.length));
  } catch {
    return null;
  }
}

export function requireAuth(req: AuthenticatedRequest, res: Response, next: NextFunction): void {
  const token = readSessionCookie(req);
  const user = token ? findUserBySession(token) : undefined;
  if (!user) {
    res.status(401).json({ ok: false, error: 'Vui lòng đăng nhập để tiếp tục.' });
    return;
  }
  const routePath = `${req.baseUrl}${req.path}`;
  const allowedDuringSetup = [
    '/api/auth/me',
    '/api/auth/logout',
    '/api/auth/refresh',
    '/api/auth/2fa/setup',
    '/api/auth/2fa/confirm',
    '/api/auth/password/change',
  ].includes(routePath);
  if (twoFactorIsRequired(user) && !isTwoFactorSetupComplete(user) && !allowedDuringSetup) {
    res.status(403).json({ ok: false, error: 'Hãy hoàn tất thiết lập xác thực 2 lớp để tiếp tục.' });
    return;
  }
  const allowedDuringPasswordChange = [
    '/api/auth/me',
    '/api/auth/logout',
    '/api/auth/refresh',
    '/api/auth/password/change',
    '/api/auth/2fa/setup',
    '/api/auth/2fa/confirm',
  ].includes(routePath);
  if (user.mustChangePassword && !allowedDuringPasswordChange) {
    res.status(403).json({ ok: false, error: 'Bạn phải đổi mật khẩu tạm thời trước khi tiếp tục.' });
    return;
  }
  req.authUser = user;
  next();
}

export function currentUser(req: AuthenticatedRequest) {
  return req.authUser ? sanitizeUser(req.authUser) : null;
}
