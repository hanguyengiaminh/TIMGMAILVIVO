# 🔍 Tool Tìm Tên Tài Khoản Gmail (Vivo / Windows)

![Platform](https://img.shields.io/badge/Platform-Windows%2010%2F11-0078D6?logo=windows)
![PowerShell](https://img.shields.io/badge/PowerShell-5.1%2B-5391FE?logo=powershell)
![Offline](https://img.shields.io/badge/Mode-100%25%20Offline-brightgreen)
![Dependencies](https://img.shields.io/badge/Dependencies-None-success)

Công cụ gọn nhẹ hỗ trợ tìm lại địa chỉ Gmail bị quên từ dữ liệu sao lưu hoặc điện thoại Android (đặc biệt tối ưu cho Vivo). Chạy hoàn toàn **offline** trên Windows 10/11 bằng PowerShell 5.1 và **Windows OCR** tích hợp sẵn — **không cần cài Python hay phần mềm bên thứ ba**.

> 🔒 **Cam kết bảo mật:** Tool chỉ đọc dữ liệu hợp lệ cục bộ trên máy tính/thiết bị của bạn, không can thiệp hệ thống và tuyệt đối không gửi dữ liệu ra ngoài.

---

## ✨ Tính năng chính

* **Không cần cài đặt môi trường:** Sử dụng trực tiếp PowerShell và Windows Media OCR có sẵn trên Windows 10/11.
* **Quét đa định dạng & OCR ảnh:** Tự động trích xuất email từ file văn bản, danh bạ, file nén, tài liệu Office và đọc chữ từ ảnh chụp màn hình.
* **Hỗ trợ 2 chế độ linh hoạt:** Quét thư mục sao lưu trên PC (khuyên dùng) hoặc quét trực tiếp qua cáp USB bằng ADB.
* **Xuất báo cáo chi tiết:** Tự động lưu kết quả dưới dạng `.txt` (dễ đọc, kèm ngữ cảnh/dòng OCR nghi ngờ) và `.csv` (mở trực tiếp bằng Excel).

---

## 📂 Cấu trúc thư mục

```text
├── Chay_Tool_Tim_Gmail.bat   # File chạy chính (nháy đúp mở menu hoặc kéo-thả thư mục vào)
├── TimGmail.ps1              # Script PowerShell xử lý quét ADB, quét thư mục & Windows OCR
├── platform-tools/           # (Tùy chọn) Chứa adb.exe nếu sử dụng chế độ quét qua cáp USB
└── ket_qua/                  # Thư mục tự động tạo để lưu báo cáo .txt và .csv sau khi quét
```

---

## 🚀 Hướng dẫn sử dụng

### Cách 1: Quét thư mục sao lưu trên PC + OCR ảnh chụp màn hình *(Khuyên dùng)*

Phù hợp khi điện thoại không bật được Gỡ lỗi USB hoặc bạn đã chép dữ liệu sang máy tính:

1. Kết nối điện thoại Vivo với máy tính qua cáp USB, chọn chế độ **Truyền tệp (File Transfer / MTP)**.
2. Chép các thư mục thường chứa thông tin tài khoản sang một thư mục trên máy tính (ví dụ: `D:\VivoBackupData\`), ưu tiên:
   * `Download`
   * `Documents`
   * `DCIM\Screenshots` và `Pictures\Screenshots`
   * `VivoBackup` (hoặc các file sao lưu danh bạ `.vcf`)
   * Thư mục tải về của Zalo / WhatsApp / Messenger (nếu từng gửi email qua tin nhắn)
3. **Kéo thả thư mục vừa chép** trực tiếp lên file `Chay_Tool_Tim_Gmail.bat` *(hoặc nháy đúp `Chay_Tool_Tim_Gmail.bat` -> nhấn phím `2` -> chọn thư mục)*.
4. Tool sẽ tự động quét và lọc ra các địa chỉ `@gmail.com` (cùng các dòng nghi ngờ chứa từ khóa `gmail` để bạn tự đối chiếu):
   * **File văn bản & danh bạ:** `.txt`, `.vcf`, `.csv`, `.json`, `.html`, `.xml`, `.eml`, `.mbox`, `.log`...
   * **File nén & Office:** `.zip`, `.docx`, `.xlsx` (đọc trực tiếp trên RAM, không giải nén rác ra ổ cứng).
   * **Hình ảnh (Windows OCR):** `.png`, `.jpg`, `.jpeg`, `.bmp`, `.webp`, `.tif`.

---

### Cách 2: Quét trực tiếp qua cáp USB (ADB)

1. **Bật Gỡ lỗi USB trên điện thoại Vivo:**
   * Vào **Cài đặt** -> **Giới thiệu điện thoại** -> chạm 7 lần vào **Số phiên bản (Build number)**.
   * Quay lại **Cài đặt hệ thống** -> **Tùy chọn nhà phát triển** -> bật **Gỡ lỗi USB (USB debugging)**.
2. **Cài đặt ADB:**
   * Tải [SDK Platform-Tools for Windows](https://developer.android.com/tools/releases/platform-tools) từ trang chính thức của Google.
   * Giải nén thư mục `platform-tools` đặt vào cùng thư mục chứa tool (sao cho đường dẫn là `platform-tools\adb.exe`).
3. **Kết nối & Quét:**
   * Cắm cáp USB vào máy tính, mở khóa màn hình điện thoại và chọn **Cho phép gỡ lỗi USB**.
   * Nháy đúp `Chay_Tool_Tim_Gmail.bat` -> nhấn phím `1`.
4. Tool sẽ truy vấn an toàn (chỉ đọc) các nguồn sau:
   * Thông tin hệ thống: `dumpsys account`, `dumpsys backup`, `dumpsys autofill`
   * Danh bạ cục bộ: `raw_contacts`, `data`
   * Các file `.txt`, `.vcf`, `.html`, `.json` trong bộ nhớ `/sdcard`

---

## 💻 Chạy bằng dòng lệnh (PowerShell CLI)

Nếu muốn tích hợp vào script khác hoặc chạy nhanh qua Terminal, mở PowerShell tại thư mục chứa tool và dùng các lệnh sau:

```powershell
# 1. Quét trực tiếp một thư mục
powershell -ExecutionPolicy Bypass -File ".\TimGmail.ps1" -Mode Folder -Path "D:\VivoBackupData"

# 2. Chỉ lấy @gmail.com / @googlemail.com (ẩn các tên miền email khác)
powershell -ExecutionPolicy Bypass -File ".\TimGmail.ps1" -Mode Folder -Path "D:\VivoBackupData" -GmailOnly

# 3. Quét trực tiếp thiết bị qua ADB
powershell -ExecutionPolicy Bypass -File ".\TimGmail.ps1" -Mode ADB
```

---

## 📊 Kết quả đầu ra

Sau mỗi lần quét, ngoài việc hiển thị trực tiếp trên cửa sổ dòng lệnh, tool tự động lưu 2 file báo cáo vào thư mục `ket_qua\`:

* `ket_qua_tim_gmail_<ngay_gio>.txt` — Báo cáo tổng hợp đầy đủ danh sách Gmail tìm thấy, các dòng OCR nghi ngờ và đường dẫn file nguồn xuất hiện.
* `ket_qua_tim_gmail_<ngay_gio>.csv` — Dữ liệu dạng bảng có thể mở và lọc trực tiếp bằng Microsoft Excel.