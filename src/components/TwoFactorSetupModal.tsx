import React, { useEffect, useState } from 'react';
import { beginTwoFactorSetup, confirmTwoFactorSetup } from '../utils/authClient';
import { useApp } from '../context/AppContext';

interface TwoFactorSetupModalProps {
  onClose: () => void;
}

export const TwoFactorSetupModal: React.FC<TwoFactorSetupModalProps> = ({ onClose }) => {
  const { refreshAuthenticatedUser } = useApp();
  const [qrCodeDataUrl, setQrCodeDataUrl] = useState('');
  const [secret, setSecret] = useState('');
  const [code, setCode] = useState('');
  const [recoveryCodes, setRecoveryCodes] = useState<string[] | null>(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    let active = true;
    void beginTwoFactorSetup()
      .then((setup) => {
        if (!active) return;
        setQrCodeDataUrl(setup.qrCodeDataUrl);
        setSecret(setup.secret);
      })
      .catch((cause) => {
        if (active) setError(cause instanceof Error ? cause.message : 'Không thể tạo mã QR 2FA.');
      });
    return () => {
      active = false;
    };
  }, []);

  const confirmCode = async (event: React.FormEvent) => {
    event.preventDefault();
    setError('');
    setBusy(true);
    try {
      const codes = await confirmTwoFactorSetup(code.trim());
      setRecoveryCodes(codes);
      await refreshAuthenticatedUser();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Không thể xác nhận mã 2FA.');
    } finally {
      setBusy(false);
    }
  };

  const downloadRecoveryCodes = () => {
    if (!recoveryCodes) return;
    const blob = new Blob([`MPMS - MÃ KHÔI PHỤC 2FA\n\n${recoveryCodes.join('\n')}\n`], {
      type: 'text/plain;charset=utf-8',
    });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = 'mpms-ma-khoi-phuc-2fa.txt';
    anchor.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="fixed inset-0 z-[100] flex items-center justify-center overflow-y-auto bg-slate-950/75 p-4">
      <div className="my-auto w-full max-w-lg rounded-xl border border-slate-200 bg-white p-5 shadow-2xl sm:p-7">
        <p className="text-xs font-semibold uppercase tracking-wide text-blue-700">Bảo mật tài khoản</p>
        <h2 className="mt-1 text-xl font-bold text-slate-900">Thiết lập xác thực 2 lớp</h2>
        {!recoveryCodes ? (
          <>
            <p className="mt-2 text-sm text-slate-600">
              Quét mã QR bằng Google Authenticator hoặc Microsoft Authenticator. Đây là yêu cầu bắt buộc cho Chủ sở hữu và Quản trị viên.
            </p>
            {qrCodeDataUrl ? (
              <div className="mt-5 flex flex-col items-center rounded-lg border border-slate-200 bg-slate-50 p-4">
                <img src={qrCodeDataUrl} alt="Mã QR thiết lập 2FA MPMS" className="h-48 w-48 rounded bg-white p-2" />
                <p className="mt-3 text-xs font-medium text-slate-600">Khóa thiết lập dự phòng</p>
                <code className="mt-1 break-all rounded bg-white px-2 py-1 font-mono text-sm text-slate-900">{secret}</code>
              </div>
            ) : (
              <div className="mt-5 rounded-md bg-slate-50 p-4 text-sm text-slate-600">
                {error || 'Đang tạo mã QR bảo mật...'}
              </div>
            )}
            <form onSubmit={confirmCode} className="mt-5 space-y-3">
              <label htmlFor="two-factor-setup-code" className="block text-sm font-medium text-slate-700">
                Nhập mã 6 số để xác nhận
              </label>
              <input
                id="two-factor-setup-code"
                required
                inputMode="numeric"
                autoComplete="one-time-code"
                pattern="[0-9]{6}"
                maxLength={6}
                value={code}
                onChange={(event) => setCode(event.target.value.replace(/\D/g, ''))}
                className="w-full rounded-md border border-slate-300 px-3 py-2.5 text-center font-mono text-xl tracking-[0.4em] focus:border-blue-600 focus:outline-none"
                placeholder="000000"
              />
              {error && <p role="alert" className="rounded-md bg-red-50 px-3 py-2 text-sm text-red-700">{error}</p>}
              <button
                type="submit"
                disabled={busy || !qrCodeDataUrl || code.length !== 6}
                className="w-full rounded-md bg-blue-600 px-4 py-2.5 text-sm font-semibold text-white hover:bg-blue-700 disabled:cursor-not-allowed disabled:opacity-50"
              >
                {busy ? 'Đang xác nhận...' : 'Xác nhận và bật 2FA'}
              </button>
            </form>
          </>
        ) : (
          <>
            <p className="mt-2 text-sm text-slate-600">
              Lưu các mã này ở nơi an toàn. Mỗi mã chỉ sử dụng được một lần và sẽ không thể xem lại sau khi đóng cửa sổ này.
            </p>
            <div className="mt-4 grid grid-cols-2 gap-2 rounded-lg border border-amber-200 bg-amber-50 p-4 font-mono text-sm text-slate-900">
              {recoveryCodes.map((recoveryCode) => <code key={recoveryCode}>{recoveryCode}</code>)}
            </div>
            <div className="mt-5 flex flex-wrap justify-end gap-2">
              <button type="button" onClick={() => window.print()} className="rounded-md border border-slate-300 px-4 py-2 text-sm font-semibold text-slate-700 hover:bg-slate-50">
                In mã
              </button>
              <button type="button" onClick={downloadRecoveryCodes} className="rounded-md border border-slate-300 px-4 py-2 text-sm font-semibold text-slate-700 hover:bg-slate-50">
                Tải mã
              </button>
              <button type="button" onClick={onClose} className="rounded-md bg-blue-600 px-4 py-2 text-sm font-semibold text-white hover:bg-blue-700">
                Tôi đã lưu mã
              </button>
            </div>
          </>
        )}
      </div>
    </div>
  );
};
