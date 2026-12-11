import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import { z } from 'zod';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type { AppDatabaseSnapshot } from './src/types/pm.ts';
import { isValidSnapshotShape, mergeWorkspaceSnapshots } from './src/utils/syncMerge.ts';
import { createWorkspaceStore, type StoredWorkspaceState } from './server/db/index.ts';
import { createAuthRouter } from './server/auth/routes.ts';
import { createUserRouter } from './server/auth/userRoutes.ts';
import { requireAuth, type AuthenticatedRequest } from './server/auth/middleware.ts';
import { canAccessProject, hasPermission } from './server/permissions/index.ts';

interface SyncPushBody {
  clientId?: string;
  actorName?: string;
  baseRevision?: number;
  baseSnapshot?: unknown;
  snapshot?: unknown;
  mode?: 'merge' | 'replace';
}

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const DATA_DIR = path.resolve(process.env.DATA_DIR || '.data');
const WORKSPACE_FILE = path.join(DATA_DIR, 'mpms-shared-workspace.json');
const workspaceStore = createWorkspaceStore(path.join(DATA_DIR, 'mpms.sqlite'), WORKSPACE_FILE);
let workspaceState = workspaceStore.load();
const sseClients = new Set<express.Response>();

function broadcastSyncEvent(payload: {
  revision: number;
  updatedAt: string;
  updatedBy: string;
  clientId: string;
}): void {
  const dataLine = `event: sync\ndata: ${JSON.stringify(payload)}\n\n`;
  for (const res of sseClients) {
    try {
      res.write(dataLine);
    } catch {
      sseClients.delete(res);
    }
  }
}

async function startServer(): Promise<void> {
  const app = express();
  const port = Number(process.env.PORT) || 3000;
  const isProduction = process.env.NODE_ENV === 'production';

  const allowedOrigins = (process.env.ALLOWED_ORIGINS ?? '')
    .split(',')
    .map((origin) => origin.trim())
    .filter(Boolean);

  app.disable('x-powered-by');
  app.use(helmet());
  if (allowedOrigins.length) {
    app.use(cors({
      origin(origin, callback) {
        if (!origin || allowedOrigins.includes(origin)) {
          callback(null, true);
          return;
        }
        callback(new Error('Nguồn truy cập không được phép.'));
      },
      credentials: true,
    }));
  }
  app.use(express.json({ limit: '15mb' }));
  app.use('/api/auth', createAuthRouter());
  app.use('/api/users', createUserRouter());

  const syncPushSchema = z.object({
    clientId: z.string().max(120).optional(),
    actorName: z.string().max(120).optional(),
    baseRevision: z.number().int().nonnegative().optional(),
    baseSnapshot: z.unknown().optional(),
    snapshot: z.unknown(),
    mode: z.enum(['merge', 'replace']).optional(),
  }).strict();
  const syncDeltaQuerySchema = z.object({
    cursor: z.coerce.number().int().nonnegative().default(0),
  }).strict();

  function filterSnapshotForUser(
    snapshot: AppDatabaseSnapshot | null,
    actor: NonNullable<AuthenticatedRequest['authUser']>
  ): AppDatabaseSnapshot | null {
    if (!snapshot) return null;
    const projectIds = new Set(
      snapshot.projects
        .filter((project) => canAccessProject(actor, project.id))
        .map((project) => project.id)
    );
    const taskIds = new Set(snapshot.tasks.filter((task) => projectIds.has(task.projectId)).map((task) => task.id));
    const visibleTasks = snapshot.tasks.filter((task) => projectIds.has(task.projectId));
    const visibleEmployeeIds = actor.role === 'Chủ sở hữu' || actor.role === 'Quản trị viên'
      ? new Set(snapshot.employees.map((employee) => employee.id))
      : new Set([
      ...visibleTasks.flatMap((task) => [task.assigneeId, task.supervisorId]),
      ...snapshot.projects.filter((project) => projectIds.has(project.id)).map((project) => project.managerId),
      ...snapshot.milestones
        .filter((milestone) => projectIds.has(milestone.projectId))
        .map((milestone) => milestone.ownerId),
      ]);
    const visibleEmployees = snapshot.employees.filter((employee) => visibleEmployeeIds.has(employee.id));
    const visibleDepartmentIds = new Set([
      ...visibleEmployees.map((employee) => employee.departmentId),
      ...snapshot.resources
        .filter((resource) => !resource.projectId || projectIds.has(resource.projectId))
        .map((resource) => resource.departmentId),
    ]);
    const visible: AppDatabaseSnapshot = {
      ...snapshot,
      departments: snapshot.departments.filter((department) => visibleDepartmentIds.has(department.id)),
      employees: visibleEmployees,
      projects: snapshot.projects.filter((project) => projectIds.has(project.id)),
      phases: snapshot.phases.filter((phase) => projectIds.has(phase.projectId)),
      tasks: visibleTasks,
      subtasks: snapshot.subtasks.filter((subtask) => taskIds.has(subtask.taskId)),
      dependencies: snapshot.dependencies.filter((dependency) => projectIds.has(dependency.projectId)),
      milestones: snapshot.milestones.filter((milestone) => projectIds.has(milestone.projectId)),
      budgets: hasPermission(actor, 'Ngân sách & Chi phí', 'xem')
        ? snapshot.budgets.filter((budget) => projectIds.has(budget.projectId))
        : [],
      expenses: hasPermission(actor, 'Ngân sách & Chi phí', 'xem')
        ? snapshot.expenses.filter((expense) => projectIds.has(expense.projectId))
        : [],
      resources: snapshot.resources.filter((resource) => !resource.projectId || projectIds.has(resource.projectId)),
      users: [],
      activityLogs: actor.role === 'Chủ sở hữu' || actor.role === 'Quản trị viên'
        ? snapshot.activityLogs
        : snapshot.activityLogs.filter((log) => log.userId === actor.id),
    };
    return visible;
  }

  function changedRecordsAllowed(
    previous: AppDatabaseSnapshot | null,
    incoming: AppDatabaseSnapshot,
    actor: NonNullable<AuthenticatedRequest['authUser']>
  ): boolean {
    if (previous && JSON.stringify(previous.users) !== JSON.stringify(incoming.users)) return false;
    const taskProjectIds = new Map(
      [...(previous?.tasks ?? []), ...incoming.tasks].map((task) => [task.id, task.projectId])
    );
    type ScopedRecord = { id: string; projectId?: string | null; taskId?: string };
    const projectFor = (collection: string, item: ScopedRecord) =>
      collection === 'projects'
        ? item.id
        : item.projectId ?? (item.taskId ? taskProjectIds.get(item.taskId) : undefined);
    const collections = [
      ['projects', 'Dự án'],
      ['phases', 'Dự án'],
      ['tasks', 'Công việc'],
      ['subtasks', 'Công việc'],
      ['dependencies', 'Gantt'],
      ['resources', 'Nguồn lực'],
      ['employees', 'Nguồn lực'],
      ['departments', 'Nguồn lực'],
      ['milestones', 'Mốc'],
      ['budgets', 'Ngân sách & Chi phí'],
      ['expenses', 'Ngân sách & Chi phí'],
    ] as const;
    for (const [collection, module] of collections) {
      const oldItems = new Map(
        ((previous?.[collection] ?? []) as unknown as ScopedRecord[]).map((item) => [item.id, item])
      );
      const newItems = new Map(
        (incoming[collection] as unknown as ScopedRecord[]).map((item) => [item.id, item])
      );
      for (const [id, item] of newItems) {
        const old = oldItems.get(id);
        if (old && JSON.stringify(old) === JSON.stringify(item)) continue;
        const action = old ? 'sửa' : 'tạo';
        const projectId = projectFor(collection, item);
        if (!hasPermission(actor, module, action)) return false;
        if (projectId && !canAccessProject(actor, projectId)) return false;
        if (module === 'Ngân sách & Chi phí' && !hasPermission(actor, module, 'xem')) return false;
      }
      for (const [id, item] of oldItems) {
        if (newItems.has(id)) continue;
        if (!hasPermission(actor, module, 'xem')) continue;
        const projectId = projectFor(collection, item);
        if (projectId && !canAccessProject(actor, projectId)) continue;
        if (!hasPermission(actor, module, 'xóa')) return false;
      }
    }
    return true;
  }

  function mergeWithinUserScope(
    previous: AppDatabaseSnapshot | null,
    incoming: AppDatabaseSnapshot,
    actor: NonNullable<AuthenticatedRequest['authUser']>
  ): AppDatabaseSnapshot {
    if (!previous) return { ...incoming, users: [], activityLogs: [] };
    type ScopedRecord = { id: string; projectId?: string | null; taskId?: string };
    const taskProjectIds = new Map(previous.tasks.map((task) => [task.id, task.projectId]));
    const projectFor = (collection: string, item: ScopedRecord) =>
      collection === 'projects'
        ? item.id
        : item.projectId ?? (item.taskId ? taskProjectIds.get(item.taskId) : undefined);
    const mergeCollection = <K extends keyof AppDatabaseSnapshot>(
      key: K,
      module: 'Dự án' | 'Công việc' | 'Gantt' | 'Nguồn lực' | 'Mốc' | 'Ngân sách & Chi phí'
    ): AppDatabaseSnapshot[K] => {
      const currentItems = previous[key] as unknown as ScopedRecord[];
      const nextItems = incoming[key] as unknown as ScopedRecord[];
      if (!hasPermission(actor, module, 'xem')) return previous[key];
      const incomingIds = new Set(nextItems.map((item) => item.id));
      const retained = currentItems.filter((item) => {
        if (incomingIds.has(item.id)) return false;
        const projectId = projectFor(String(key), item);
        return Boolean(projectId && !canAccessProject(actor, projectId));
      });
      return [...retained, ...nextItems] as unknown as AppDatabaseSnapshot[K];
    };
    const canEditResources = hasPermission(actor, 'Nguồn lực', 'sửa') ||
      hasPermission(actor, 'Nguồn lực', 'tạo') ||
      hasPermission(actor, 'Nguồn lực', 'xóa');
    return {
      ...previous,
      projects: mergeCollection('projects', 'Dự án'),
      phases: mergeCollection('phases', 'Dự án'),
      tasks: mergeCollection('tasks', 'Công việc'),
      subtasks: mergeCollection('subtasks', 'Công việc'),
      dependencies: mergeCollection('dependencies', 'Gantt'),
      resources: mergeCollection('resources', 'Nguồn lực'),
      employees: canEditResources ? incoming.employees : previous.employees,
      departments: canEditResources ? incoming.departments : previous.departments,
      milestones: mergeCollection('milestones', 'Mốc'),
      budgets: mergeCollection('budgets', 'Ngân sách & Chi phí'),
      expenses: mergeCollection('expenses', 'Ngân sách & Chi phí'),
      users: [],
      activityLogs: previous.activityLogs,
    };
  }

  app.get('/api/health', (_req, res) => {
    res.json({
      ok: true,
      revision: workspaceState.revision,
      hasSnapshot: workspaceState.snapshot !== null,
      updatedAt: workspaceState.updatedAt,
    });
  });

  app.get('/api/sync/state', requireAuth, (req: AuthenticatedRequest, res) => {
    const actor = req.authUser!;
    if (!hasPermission(actor, 'Dự án', 'xem')) {
      res.status(403).json({ ok: false, error: 'Bạn không có quyền xem dữ liệu dự án.' });
      return;
    }
    res.json({
      revision: workspaceState.revision,
      cursor: workspaceStore.latestCursor(),
      updatedAt: workspaceState.updatedAt,
      updatedBy: workspaceState.updatedBy,
      hasSnapshot: workspaceState.snapshot !== null,
      snapshot: filterSnapshotForUser(workspaceState.snapshot, actor),
    });
  });

  app.get('/api/sync/delta', requireAuth, (req: AuthenticatedRequest, res) => {
    const query = syncDeltaQuerySchema.safeParse(req.query);
    if (!query.success) {
      res.status(400).json({ ok: false, error: 'Con trỏ đồng bộ không hợp lệ.' });
      return;
    }
    const actor = req.authUser!;
    if (!hasPermission(actor, 'Dự án', 'xem')) {
      res.status(403).json({ ok: false, error: 'Bạn không có quyền xem dữ liệu dự án.' });
      return;
    }

    const moduleByEntity = {
      projects: 'Dự án',
      phases: 'Dự án',
      tasks: 'Công việc',
      subtasks: 'Công việc',
      dependencies: 'Gantt',
      resources: 'Nguồn lực',
      employees: 'Nguồn lực',
      departments: 'Nguồn lực',
      milestones: 'Mốc',
      budgets: 'Ngân sách & Chi phí',
      expenses: 'Ngân sách & Chi phí',
      users: 'Người dùng',
      activityLogs: 'Nhật ký',
    } as const;
    const privileged = actor.role === 'Chủ sở hữu' || actor.role === 'Quản trị viên';
    const page = workspaceStore.changesSince(query.data.cursor);
    const changes = page
      .filter((change) => {
        const module = moduleByEntity[change.entity as keyof typeof moduleByEntity];
        if (!module || !hasPermission(actor, module, 'xem')) return false;
        if (change.projectId) {
          if (!canAccessProject(actor, change.projectId)) return false;
        } else if (!privileged) {
          return false;
        }
        if (
          change.entity === 'activityLogs' &&
          !privileged &&
          (change.data as { userId?: string } | null)?.userId !== actor.id
        ) {
          return false;
        }
        return true;
      });
    const nextCursor = page.at(-1)?.cursor ?? query.data.cursor;
    const latestCursor = workspaceStore.latestCursor();
    res.json({
      changes,
      cursor: nextCursor,
      latestCursor,
      hasMore: nextCursor < latestCursor,
    });
  });

  app.post('/api/sync/push', requireAuth, (req: AuthenticatedRequest, res) => {
    const parsedBody = syncPushSchema.safeParse(req.body);
    if (!parsedBody.success) {
      res.status(400).json({ ok: false, error: 'Dữ liệu đồng bộ không đúng cấu trúc hệ thống.' });
      return;
    }
    const body = parsedBody.data as SyncPushBody;
    if (!isValidSnapshotShape(body.snapshot)) {
      res.status(400).json({ ok: false, error: 'Dữ liệu đồng bộ không đúng cấu trúc hệ thống.' });
      return;
    }
    if (body.mode === 'replace' && !hasPermission(req.authUser!, 'Dự án', 'phục hồi')) {
      res.status(403).json({ ok: false, error: 'Bạn không có quyền phục hồi dữ liệu.' });
      return;
    }
    if (!changedRecordsAllowed(workspaceState.snapshot, body.snapshot, req.authUser!)) {
      res.status(403).json({ ok: false, error: 'Thay đổi chứa dữ liệu ngoài quyền hoặc phạm vi dự án của bạn.' });
      return;
    }

    const clientId = typeof body.clientId === 'string' ? body.clientId : 'unknown-client';
    const actorName =
      typeof body.actorName === 'string' && body.actorName.trim()
        ? body.actorName.trim()
        : 'Thành viên nhóm';
    const mode = body.mode === 'replace' ? 'replace' : 'merge';
    const baseRevision = typeof body.baseRevision === 'number' ? body.baseRevision : 0;

    let nextSnapshot: AppDatabaseSnapshot;
    let merged = false;

    if (mode === 'replace' || workspaceState.snapshot === null) {
      nextSnapshot = { ...body.snapshot, users: [], activityLogs: workspaceState.snapshot?.activityLogs ?? [] };
    } else {
      const baseSnap = isValidSnapshotShape(body.baseSnapshot) ? body.baseSnapshot : null;
      const previousVisible = filterSnapshotForUser(workspaceState.snapshot, req.authUser!)!;
      const incomingVisible = baseRevision >= workspaceState.revision
        ? body.snapshot
        : mergeWorkspaceSnapshots(baseSnap, body.snapshot, previousVisible);
      nextSnapshot = mergeWithinUserScope(workspaceState.snapshot, incomingVisible, req.authUser!);
      merged = true;
    }

    const nextState: StoredWorkspaceState = {
      revision: workspaceState.revision + 1,
      updatedAt: new Date().toISOString(),
      updatedBy: actorName,
      snapshot: nextSnapshot,
    };

    workspaceState = nextState;
    workspaceStore.save(nextState);

    broadcastSyncEvent({
      revision: nextState.revision,
      updatedAt: nextState.updatedAt,
      updatedBy: nextState.updatedBy,
      clientId,
    });

    res.json({
      ok: true,
      merged,
      revision: nextState.revision,
      updatedAt: nextState.updatedAt,
      updatedBy: nextState.updatedBy,
      snapshot: filterSnapshotForUser(nextState.snapshot, req.authUser!),
    });
  });

  app.get('/api/sync/stream', requireAuth, (req: AuthenticatedRequest, res) => {
    res.setHeader('Content-Type', 'text/event-stream');
    res.setHeader('Cache-Control', 'no-cache, no-transform');
    res.setHeader('Connection', 'keep-alive');
    res.flushHeaders?.();

    res.write(
      `event: init\ndata: ${JSON.stringify({
        revision: workspaceState.revision,
        updatedAt: workspaceState.updatedAt,
        updatedBy: workspaceState.updatedBy,
      })}\n\n`
    );

    sseClients.add(res);
    const keepAlive = setInterval(() => {
      try {
        res.write(': ping\n\n');
      } catch {
        clearInterval(keepAlive);
        sseClients.delete(res);
      }
    }, 25000);

    req.on('close', () => {
      clearInterval(keepAlive);
      sseClients.delete(res);
    });
  });

  app.use((error: unknown, req: express.Request, res: express.Response, _next: express.NextFunction) => {
    console.error('Yêu cầu API thất bại:', error);
    if (req.path.startsWith('/api/')) {
      const configurationError =
        error instanceof Error && error.message.includes('APP_SECRET_KEY');
      res.status(configurationError ? 503 : 500).json({
        ok: false,
        error: configurationError ? error.message : 'Đã xảy ra lỗi trên máy chủ.',
      });
      return;
    }
    res.status(500).send('Đã xảy ra lỗi trên máy chủ.');
  });

  if (!isProduction) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: {
        middlewareMode: true,
      },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(port, '0.0.0.0', () => {
    console.log(`MPMS Server running on http://0.0.0.0:${port}`);
  });
}

void startServer();
