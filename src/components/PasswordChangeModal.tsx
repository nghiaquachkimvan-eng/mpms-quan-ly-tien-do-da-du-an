import React, { useState } from 'react';
import { useApp } from '../context/AppContext';

export const PasswordChangeModal: React.FC = () => {
  const { activeUser, changeOwnPassword } = useApp();
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmation, setConfirmation] = useState('');
  const [code, setCode] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  const submit = async (event: React.FormEvent) => {
    event.preventDefault();
    setError('');
    if (newPassword !== confirmation) {
      setError('Mật khẩu xác nhận không khớp.');
      return;
    }
    if (newPassword.length < 10 || !/[a-z]/.test(newPassword) || !/[A-Z]/.test(newPassword) || !/\d/.test(newPassword)) {
      setError('Mật khẩu phải có ít nhất 10 ký tự, gồm chữ hoa, chữ thường và số.');
      return;
    }
    setBusy(true);
    const changed = await changeOwnPassword(currentPassword, newPassword, code);
    setBusy(false);
    if (!changed) setError('Không thể đổi mật khẩu. Kiểm tra mật khẩu hiện tại và mã 2FA.');
  };

  return (
    <div className="fixed inset-0 z-[110] flex items-center justify-center bg-slate-950/75 p-4">
      <div className="w-full max-w-md rounded-xl border border-slate-200 bg-white p-6 shadow-2xl">
        <p className="text-xs font-semibold uppercase tracking-wide text-amber-700">Yêu cầu bảo mật</p>
        <h2 className="mt-1 text-xl font-bold text-slate-900">Đổi mật khẩu tạm thời</h2>
        <p className="mt-2 text-sm text-slate-600">
          {activeUser?.mustChangePassword
            ? 'Bạn cần đổi mật khẩu được cấp trước khi tiếp tục sử dụng hệ thống.'
            : 'Tạo mật khẩu mới để bảo vệ tài khoản.'}
        </p>
        <form onSubmit={submit} className="mt-5 space-y-3">
          <label className="block text-sm font-medium text-slate-700" htmlFor="current-password">Mật khẩu hiện tại</label>
          <input id="current-password" required type="password" autoComplete="current-password" value={currentPassword}
            onChange={(event) => setCurrentPassword(event.target.value)} className="w-full rounded-md border border-slate-300 px-3 py-2.5 text-sm" />
          <label className="block text-sm font-medium text-slate-700" htmlFor="new-password">Mật khẩu mới</label>
          <input id="new-password" required type="password" autoComplete="new-password" value={newPassword}
            onChange={(event) => setNewPassword(event.target.value)} className="w-full rounded-md border border-slate-300 px-3 py-2.5 text-sm" />
          <label className="block text-sm font-medium text-slate-700" htmlFor="confirm-password">Nhập lại mật khẩu mới</label>
          <input id="confirm-password" required type="password" autoComplete="new-password" value={confirmation}
            onChange={(event) => setConfirmation(event.target.value)} className="w-full rounded-md border border-slate-300 px-3 py-2.5 text-sm" />
          {activeUser?.twoFactorEnabled && (
            <>
              <label className="block text-sm font-medium text-slate-700" htmlFor="password-2fa-code">Mã xác thực 2FA</label>
              <input id="password-2fa-code" required autoComplete="one-time-code" value={code}
                onChange={(event) => setCode(event.target.value)} className="w-full rounded-md border border-slate-300 px-3 py-2.5 font-mono text-sm" />
            </>
          )}
          {error && <p role="alert" className="rounded-md bg-red-50 px-3 py-2 text-sm text-red-700">{error}</p>}
          <button type="submit" disabled={busy} className="w-full rounded-md bg-blue-600 px-4 py-2.5 text-sm font-semibold text-white hover:bg-blue-700 disabled:opacity-50">
            {busy ? 'Đang đổi mật khẩu...' : 'Đổi mật khẩu và tiếp tục'}
          </button>
        </form>
      </div>
    </div>
  );
};
