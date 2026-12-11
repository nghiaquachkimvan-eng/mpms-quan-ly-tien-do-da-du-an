# Multi-Project Management System (MPMS)

**Hệ thống Quản lý Tiến độ Đa Dự án Chuyên nghiệp** — ứng dụng quản trị dự án toàn diện bằng tiếng Việt, chạy được cả trên **trình duyệt web** và đóng gói thành **phần mềm Desktop Windows (`.exe`)** bằng Electron.

## Tính năng chính

- **Tổng quan đa dự án (Dashboard & Multi-Project):** Theo dõi KPI dự án, công việc, ngân sách, tiến độ kế hoạch vs thực tế, cảnh báo chậm tiến độ và phát hiện xung đột/quá tải nhân sự liên dự án.
- **Quản lý Dự án & Công việc phân cấp:** Phân rã `Dự án → Giai đoạn → Công việc → Công việc con`, quản lý phụ thuộc tiền nhiệm (FS), sao chép dự án/công việc, tính thời lượng ngày làm việc và tỷ lệ hoàn thành có trọng số.
- **Biểu đồ Gantt tương tác:** Kéo/điều chỉnh lịch trình công việc, hiển thị phụ thuộc, thanh tiến độ và mốc quan trọng.
- **Nguồn lực, Mốc tiến độ & Ngân sách:** Quản lý phòng ban, nhân sự, tài nguyên, kế hoạch ngân sách, khoản chi thực tế và kiểm soát vượt chi.
- **Cảnh báo tự động & Nhật ký:** 7 nhóm cảnh báo tiến độ/quá tải/ngân sách và nhật ký thay đổi dữ liệu theo hệ thống vai trò (`Chủ sở hữu`, `Quản trị viên`, `Quản lý dự án`, `Nhân viên`, `Người xem`).
- **Báo cáo, Excel & PDF:** Xuất sổ làm việc Excel **10 sheet**, nhập dữ liệu `.xlsx` có kiểm tra lỗi, và xuất báo cáo PDF/PNG.
- **Lưu trữ cục bộ & Sao lưu/Phục hồi:** Dữ liệu dự án được lưu bằng **IndexedDB**; hỗ trợ tạo bản sao lưu và phục hồi qua tệp `.json`.

## Xác thực máy chủ và thiết lập Chủ sở hữu

Đăng nhập web được xác thực ở Express bằng phiên cookie `HttpOnly`, mật khẩu bcrypt cost 12, khóa đăng nhập sau 5 lần sai, giới hạn tốc độ, Helmet, CORS và kiểm tra đầu vào Zod. Vai trò Chủ sở hữu/Quản trị viên phải bật TOTP trước khi được phép gọi các API dữ liệu.

1. Tạo `.env` từ `.env.example`; tạo `APP_SECRET_KEY` ngẫu nhiên dài tối thiểu 32 ký tự (ví dụ `openssl rand -hex 32`) và đặt `DATA_DIR` trên ổ lưu trữ bền vững.
2. Đặt `ALLOWED_ORIGINS` thành domain triển khai chính xác, phân tách bằng dấu phẩy nếu có nhiều domain.
3. Chạy `npm install` rồi `npm run dev`; lần truy cập đầu tiên sẽ hiển thị **Thiết lập lần đầu** để tạo duy nhất Chủ sở hữu bằng email và mật khẩu mạnh.
4. Quét QR bằng Google Authenticator/Microsoft Authenticator, nhập mã 6 số và lưu 10 mã khôi phục. Khóa 2FA được mã hóa AES-256-GCM; `APP_SECRET_KEY` cần được sao lưu an toàn và giữ cố định.

`DEMO_MODE` mặc định tắt; không còn tài khoản mẫu hoặc đăng nhập nhanh bằng mật khẩu cố định. Workspace phía máy chủ được lưu trong SQLite tại `${DATA_DIR}/mpms.sqlite`; lần khởi động đầu tiên tự nhập dữ liệu từ `mpms-shared-workspace.json` cũ nếu tệp này tồn tại. Các thay đổi đã ghi nhận version, người cập nhật và xóa mềm; API đọc delta đã có, nhưng ứng dụng hiện vẫn đồng bộ snapshot và chưa giải quyết xung đột theo từng trường. Tài khoản/phiên xác thực vẫn được lưu trong tệp JSON riêng. Bản Electron chưa hỗ trợ đăng nhập cục bộ ngoại tuyến, và chưa có lịch sao lưu tự động.

## Cấu trúc thư mục

```text
├── .github/workflows/build-windows-exe.yml  # Workflow tự động build .exe trên GitHub Actions
├── electron/                                # Tiến trình chính (main.cjs), preload (preload.cjs) và biểu tượng (resources/icon.ico)
├── src/                                     # Mã nguồn React + TypeScript + Tailwind CSS
├── build-windows-exe.bat                    # Script build .exe nhanh trên Windows 10/11
├── electron-builder.yml                     # Cấu hình trình cài đặt NSIS & bản Portable
├── HUONG_DAN_DONG_GOI_WINDOWS_EXE.md        # Hướng dẫn đóng gói phần mềm Windows chi tiết
└── package.json                             # Cấu hình phụ thuộc và các lệnh build
```

## Chạy thử phiên bản Web

```bash
npm install
npm run dev
```

Mở trình duyệt tại `http://localhost:3000`.

## Đóng gói thành ứng dụng Windows (.exe)

### Cách 1: Tự động trên GitHub (Khuyên dùng)
1. Đẩy mã nguồn này lên repository GitHub (nhánh `main` hoặc `master`).
2. Vào tab **Actions** trên GitHub — workflow **Build Windows Desktop (.exe)** sẽ tự động chạy trên máy chủ `windows-latest` (hoặc bấm **Run workflow** thủ công).
3. Khi hoàn tất, tải xuống mục **Artifacts → `MPMS-Windows-Installers`** để nhận 2 tệp:
   - `MPMS-Setup-1.0.0-x64.exe` (Trình cài đặt Windows 10/11 tiếng Việt)
   - `MPMS-Portable-1.0.0-x64.exe` (Bản chạy ngay không cần cài đặt)

### Cách 2: Đóng gói trực tiếp trên máy Windows 10/11
Yêu cầu máy đã cài **Node.js 20 LTS** trở lên, sau đó nhấp đúp tệp **`build-windows-exe.bat`** hoặc chạy:

```bash
npm install
npm install --no-save electron electron-builder
npm run electron:build:win
```

Tệp `.exe` đầu ra nằm trong thư mục `release/`. Xem thêm chi tiết tại [`HUONG_DAN_DONG_GOI_WINDOWS_EXE.md`](./HUONG_DAN_DONG_GOI_WINDOWS_EXE.md).
