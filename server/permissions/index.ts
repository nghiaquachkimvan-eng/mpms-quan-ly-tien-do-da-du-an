import type {
  AuthenticatedUser,
  PermissionAction,
  PermissionMatrix,
  PermissionModule,
  UserRole,
} from '../../src/types/pm.ts';

export const PERMISSION_MODULES: PermissionModule[] = [
  'Dự án',
  'Công việc',
  'Gantt',
  'Nguồn lực',
  'Mốc',
  'Ngân sách & Chi phí',
  'Báo cáo',
  'Người dùng',
  'Nhật ký',
  'Cài đặt bảo mật',
];

export const PERMISSION_ACTIONS: PermissionAction[] = [
  'xem',
  'tạo',
  'sửa',
  'xóa',
  'xuất',
  'nhập Excel',
  'sao lưu',
  'phục hồi',
];

const actions = (...allowed: PermissionAction[]) =>
  Object.fromEntries(PERMISSION_ACTIONS.map((action) => [action, allowed.includes(action)]));

function matrix(
  grants: Partial<Record<PermissionModule, PermissionAction[]>>
): PermissionMatrix {
  return Object.fromEntries(
    PERMISSION_MODULES.map((module) => [module, actions(...(grants[module] ?? []))])
  ) as PermissionMatrix;
}

const view = ['xem'] as const;
const edit = ['xem', 'tạo', 'sửa'] as const;
const manage = ['xem', 'tạo', 'sửa', 'xóa', 'xuất', 'nhập Excel', 'sao lưu', 'phục hồi'] as const;

export const DEFAULT_ROLE_PERMISSIONS: Record<UserRole, PermissionMatrix> = {
  'Chủ sở hữu': matrix(Object.fromEntries(PERMISSION_MODULES.map((module) => [module, [...manage]]))),
  'Quản trị viên': matrix({
    'Dự án': [...manage],
    'Công việc': [...manage],
    Gantt: [...manage],
    'Nguồn lực': [...manage],
    Mốc: [...manage],
    'Ngân sách & Chi phí': [...manage],
    'Báo cáo': [...manage],
    'Người dùng': [...manage],
    'Nhật ký': ['xem', 'xuất'],
  }),
  'Quản lý dự án': matrix({
    'Dự án': ['xem', 'sửa'],
    'Công việc': [...manage],
    Gantt: [...manage],
    'Nguồn lực': [...edit],
    Mốc: [...manage],
    'Ngân sách & Chi phí': [...edit],
    'Báo cáo': ['xem', 'xuất'],
    'Nhật ký': ['xem'],
  }),
  'Nhân viên': matrix({
    'Dự án': [...view],
    'Công việc': ['xem', 'sửa'],
    Gantt: ['xem', 'sửa'],
    'Nguồn lực': [...view],
    Mốc: [...view],
    'Báo cáo': [...view],
  }),
  'Người xem': matrix({
    'Dự án': [...view],
    'Công việc': [...view],
    Gantt: [...view],
    'Nguồn lực': [...view],
    Mốc: [...view],
    'Báo cáo': [...view],
  }),
};

let configuredRolePermissions = DEFAULT_ROLE_PERMISSIONS;

export function setRolePermissions(
  permissions: Record<UserRole, PermissionMatrix>
): void {
  configuredRolePermissions = permissions;
}

export function getRolePermissions(): Record<UserRole, PermissionMatrix> {
  return configuredRolePermissions;
}

export function hasPermission(
  user: Pick<AuthenticatedUser, 'role' | 'permissions'>,
  module: PermissionModule,
  action: PermissionAction
): boolean {
  return user.permissions?.[module]?.[action] ??
    configuredRolePermissions[user.role][module]?.[action] ??
    false;
}

export function canAccessProject(
  user: Pick<AuthenticatedUser, 'role' | 'assignedProjectIds'>,
  projectId: string
): boolean {
  if (user.role === 'Chủ sở hữu' || user.role === 'Quản trị viên') return true;
  return user.assignedProjectIds.includes(projectId);
}

export function permissionMiddleware(
  module: PermissionModule,
  action: PermissionAction,
  getProjectId?: (req: { params: Record<string, string>; body?: unknown }) => string | null
) {
  return (req: import('express').Request & { authUser?: AuthenticatedUser }, res: import('express').Response, next: import('express').NextFunction) => {
    const user = req.authUser;
    if (!user || !hasPermission(user, module, action)) {
      res.status(403).json({ ok: false, error: 'Bạn không có quyền thực hiện thao tác này.' });
      return;
    }
    const projectId = getProjectId?.(req);
    if (projectId && !canAccessProject(user, projectId)) {
      res.status(403).json({ ok: false, error: 'Bạn không được phân công vào dự án này.' });
      return;
    }
    next();
  };
}
