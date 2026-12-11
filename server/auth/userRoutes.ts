import { Router } from 'express';
import { z } from 'zod';
import type { StakeholderParty, UserRole } from '../../src/types/pm.ts';
import { requireAuth, type AuthenticatedRequest } from './middleware.ts';
import {
  createManagedUser,
  deleteManagedUser,
  listUsers,
  roleCanBeAssigned,
  revokeAllSessionsForUser,
  sanitizeUser,
  updateManagedUser,
} from './store.ts';
import { hasPermission, canAccessProject } from '../permissions/index.ts';

const roles: UserRole[] = ['Chủ sở hữu', 'Quản trị viên', 'Quản lý dự án', 'Nhân viên', 'Người xem'];
const accountSchema = z.object({
  username: z.string().trim().min(3).max(80),
  email: z.string().trim().email().max(254),
  fullName: z.string().trim().min(2).max(120),
  role: z.enum(roles as [UserRole, ...UserRole[]]),
  partyGroup: z.enum(['Ban điều hành', 'Quản lý dự án', 'Đội ngũ triển khai', 'Đối tác & Nhà thầu', 'Chủ đầu tư & Giám sát'] as [StakeholderParty, ...StakeholderParty[]]).optional(),
  organization: z.string().max(200).optional(),
  employeeId: z.string().max(80).optional(),
  assignedProjectIds: z.array(z.string().max(120)).max(500),
  active: z.boolean().optional(),
  password: z.string().min(10).max(256).optional(),
});

function authorizeAccountManagement(req: AuthenticatedRequest, res: import('express').Response): boolean {
  const actor = req.authUser!;
  if (!hasPermission(actor, 'Người dùng', 'sửa')) {
    res.status(403).json({ ok: false, error: 'Bạn không có quyền quản lý tài khoản.' });
    return false;
  }
  return true;
}

export function createUserRouter(): Router {
  const router = Router();
  router.use(requireAuth);

  router.get('/', (req: AuthenticatedRequest, res) => {
    if (!hasPermission(req.authUser!, 'Người dùng', 'xem')) {
      res.status(403).json({ ok: false, error: 'Bạn không có quyền xem tài khoản.' });
      return;
    }
    const actor = req.authUser!;
    res.json({
      users: listUsers()
        .filter((user) =>
          actor.role === 'Chủ sở hữu' ||
          actor.role === 'Quản trị viên' ||
          user.id === actor.id ||
          user.assignedProjectIds.some((projectId) => canAccessProject(actor, projectId))
        )
        .map(sanitizeUser),
    });
  });

  router.post('/', async (req: AuthenticatedRequest, res, next) => {
    if (!authorizeAccountManagement(req, res)) return;
    const parsed = accountSchema.safeParse(req.body);
    if (!parsed.success || !parsed.data.password) {
      res.status(400).json({ ok: false, error: 'Thông tin tài khoản chưa hợp lệ.' });
      return;
    }
    const actor = req.authUser!;
    const input = { ...parsed.data, password: parsed.data.password };
    if (
      input.role === 'Chủ sở hữu' ||
      !roleCanBeAssigned(actor.role, input.role) ||
      input.assignedProjectIds.some((projectId) => !canAccessProject(actor, projectId))
    ) {
      res.status(403).json({ ok: false, error: 'Bạn không được cấp vai trò hoặc phạm vi dự án này.' });
      return;
    }
    try {
      const user = await createManagedUser(input);
      res.status(201).json({ ok: true, user: sanitizeUser(user) });
    } catch (error) {
      if (error instanceof Error && error.message.includes('đã')) {
        res.status(409).json({ ok: false, error: error.message });
        return;
      }
      next(error);
    }
  });

  router.patch('/:userId', async (req: AuthenticatedRequest, res, next) => {
    if (!authorizeAccountManagement(req, res)) return;
    const parsed = accountSchema.partial().safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ ok: false, error: 'Thông tin tài khoản chưa hợp lệ.' });
      return;
    }
    const actor = req.authUser!;
    const existing = listUsers().find((user) => user.id === req.params.userId);
    if (
      !existing ||
      !roleCanBeAssigned(actor.role, existing.role) ||
      (parsed.data.role !== undefined && !roleCanBeAssigned(actor.role, parsed.data.role)) ||
      parsed.data.role === 'Chủ sở hữu' ||
      parsed.data.assignedProjectIds?.some((projectId) => !canAccessProject(actor, projectId))
    ) {
      res.status(403).json({ ok: false, error: 'Bạn không được sửa tài khoản hoặc phạm vi này.' });
      return;
    }
    try {
      const updated = await updateManagedUser(req.params.userId, parsed.data);
      if (!updated) {
        res.status(404).json({ ok: false, error: 'Không tìm thấy tài khoản.' });
        return;
      }
      res.json({ ok: true, user: sanitizeUser(updated) });
    } catch (error) {
      if (error instanceof Error && error.message.includes('đã')) {
        res.status(409).json({ ok: false, error: error.message });
        return;
      }
      next(error);
    }
  });

  router.delete('/:userId', (req: AuthenticatedRequest, res) => {
    if (!authorizeAccountManagement(req, res)) return;
    const actor = req.authUser!;
    const target = listUsers().find((user) => user.id === req.params.userId);
    if (!target || target.id === actor.id || !roleCanBeAssigned(actor.role, target.role)) {
      res.status(403).json({ ok: false, error: 'Bạn không được xóa tài khoản này.' });
      return;
    }
    deleteManagedUser(target.id);
    res.status(204).end();
  });

  router.post('/:userId/sessions/logout', (req: AuthenticatedRequest, res) => {
    if (req.authUser?.role !== 'Chủ sở hữu') {
      res.status(403).json({ ok: false, error: 'Chỉ Chủ sở hữu được buộc đăng xuất người dùng khác.' });
      return;
    }
    const target = listUsers().find((user) => user.id === req.params.userId);
    if (!target) {
      res.status(404).json({ ok: false, error: 'Không tìm thấy tài khoản.' });
      return;
    }
    res.json({ ok: true, revokedSessions: revokeAllSessionsForUser(target.id) });
  });

  return router;
}
