import type { UserAccount } from '../types/pm';

interface ApiResponse {
  ok?: boolean;
  error?: string;
  user?: UserAccount;
  requiresTwoFactor?: boolean;
  twoFactorSetupRequired?: boolean;
  challengeToken?: string;
  qrCodeDataUrl?: string;
  secret?: string;
  recoveryCodes?: string[];
}

async function request(path: string, init?: RequestInit): Promise<Response> {
  return fetch(path, {
    ...init,
    credentials: 'same-origin',
    headers: {
      ...(init?.body ? { 'Content-Type': 'application/json' } : {}),
      ...init?.headers,
    },
  });
}

async function parseResponse(response: Response): Promise<ApiResponse> {
  if (response.status === 204) return { ok: true };
  const data = (await response.json()) as ApiResponse;
  if (!response.ok) throw new Error(data.error ?? 'Yêu cầu không thành công.');
  return data;
}

export async function getAuthStatus(): Promise<{ setupRequired: boolean }> {
  const response = await request('/api/auth/status');
  if (!response.ok) throw new Error('Không thể kiểm tra trạng thái thiết lập hệ thống.');
  return response.json() as Promise<{ setupRequired: boolean }>;
}

export async function loginWithPassword(username: string, password: string): Promise<ApiResponse> {
  return parseResponse(await request('/api/auth/login', {
    method: 'POST',
    body: JSON.stringify({ username, password }),
  }));
}

export async function verifyTwoFactorLogin(challengeToken: string, code: string): Promise<UserAccount> {
  const data = await parseResponse(await request('/api/auth/verify-2fa', {
    method: 'POST',
    body: JSON.stringify({ challengeToken, code }),
  }));
  if (!data.user) throw new Error('Mã xác thực không chính xác hoặc đã hết hạn.');
  return data.user;
}

export async function setupInitialOwner(input: {
  fullName: string;
  email: string;
  password: string;
}): Promise<UserAccount> {
  const data = await parseResponse(await request('/api/auth/setup', {
    method: 'POST',
    body: JSON.stringify({ ...input, username: input.email }),
  }));
  if (!data.user) throw new Error('Không thể thiết lập Chủ sở hữu.');
  return data.user;
}

export async function getCurrentUser(): Promise<UserAccount | null> {
  try {
    const response = await request('/api/auth/me');
    if (response.status === 401) return null;
    const data = await parseResponse(response);
    return data.user ?? null;
  } catch {
    return null;
  }
}

export async function logoutFromServer(): Promise<void> {
  await parseResponse(await request('/api/auth/logout', { method: 'POST' }));
}

export async function refreshServerSession(): Promise<void> {
  await parseResponse(await request('/api/auth/refresh', { method: 'POST' }));
}

export async function beginTwoFactorSetup(): Promise<{ qrCodeDataUrl: string; secret: string }> {
  const data = await parseResponse(await request('/api/auth/2fa/setup', { method: 'POST', body: '{}' }));
  if (!data.qrCodeDataUrl || !data.secret) throw new Error('Máy chủ không trả về mã thiết lập 2FA.');
  return { qrCodeDataUrl: data.qrCodeDataUrl, secret: data.secret };
}

export async function confirmTwoFactorSetup(code: string): Promise<string[]> {
  const data = await parseResponse(await request('/api/auth/2fa/confirm', {
    method: 'POST',
    body: JSON.stringify({ code }),
  }));
  if (!data.recoveryCodes) throw new Error('Máy chủ không trả về mã khôi phục.');
  return data.recoveryCodes;
}

export async function changeOwnPassword(input: {
  currentPassword: string;
  newPassword: string;
  code?: string;
}): Promise<UserAccount> {
  const data = await parseResponse(await request('/api/auth/password/change', {
    method: 'POST',
    body: JSON.stringify(input),
  }));
  if (!data.user) throw new Error('Máy chủ không trả về thông tin tài khoản.');
  return data.user;
}

export async function fetchManagedUsers(): Promise<UserAccount[]> {
  const response = await request('/api/users');
  const data = await parseResponse(response);
  return Array.isArray((data as ApiResponse & { users?: UserAccount[] }).users)
    ? (data as ApiResponse & { users: UserAccount[] }).users
    : [];
}

export async function saveManagedUser(
  user: Omit<UserAccount, 'id'> & { id?: string; password?: string }
): Promise<UserAccount> {
  const { id, password, ...userFields } = user;
  const body = password ? { ...userFields, password } : userFields;
  const response = await request(id ? `/api/users/${encodeURIComponent(id)}` : '/api/users', {
    method: id ? 'PATCH' : 'POST',
    body: JSON.stringify(body),
  });
  const data = await parseResponse(response);
  if (!data.user) throw new Error('Máy chủ không trả về thông tin tài khoản.');
  return data.user;
}

export async function deleteManagedUser(userId: string): Promise<void> {
  await parseResponse(await request(`/api/users/${encodeURIComponent(userId)}`, { method: 'DELETE' }));
}
