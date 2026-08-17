# Chính sách xác thực & bảo mật hệ thống LMS

**Phạm vi áp dụng:** Toàn bộ tài khoản Sinh viên, Giảng viên, Quản lý đào tạo, Quản trị viên
**Cơ chế xác thực:** JWT (Access Token) + Refresh Token
**Ngôn ngữ tài liệu:** Tiếng Việt

---

## 1. Chính sách mật khẩu

| Tiêu chí | Quy định |
|---|---|
| Độ dài tối thiểu | 10 ký tự (Admin/Training Manager: tối thiểu 12 ký tự) |
| Độ dài tối đa | 72 ký tự (giới hạn kỹ thuật của Bcrypt) |
| Chữ hoa, chữ thường | Bắt buộc có ít nhất 1 chữ hoa và 1 chữ thường |
| Chữ số | Bắt buộc có ít nhất 1 chữ số |
| Ký tự đặc biệt | Bắt buộc có ít nhất 1 ký tự đặc biệt (`!@#$%^&*...`) |
| Không trùng thông tin cá nhân | Không được chứa email, họ tên, ngày sinh, MSSV/mã GV |
| Không dùng lại mật khẩu cũ | Lưu hash của **5 mật khẩu gần nhất**; không cho đặt trùng khi đổi mật khẩu |
| Kiểm tra mật khẩu phổ biến | Đối chiếu với danh sách mật khẩu yếu/rò rỉ phổ biến (vd. `Have I Been Pwned API`, hoặc danh sách offline nội bộ), từ chối nếu trùng |
| Băm mật khẩu | Bcrypt (cost factor ≥ 12) hoặc Argon2id; **không bao giờ** lưu plaintext |
| Bắt buộc đổi mật khẩu định kỳ | Không bắt buộc đổi định kỳ cho Student/Teacher (theo khuyến nghị NIST hiện đại — đổi định kỳ ép buộc thường khiến người dùng đặt mật khẩu yếu hơn); **Admin/Training Manager** bắt buộc đổi mỗi 180 ngày do quyền hạn cao |
| Đổi mật khẩu lần đầu | Bắt buộc đổi mật khẩu tạm ngay lần đăng nhập đầu tiên (áp dụng cho tài khoản do trường cấp sẵn) |
| Xử lý khi nhập sai nhiều lần | Xem mục 2.3 – Chính sách đăng nhập |

---

## 2. Chính sách Access Token (JWT)

### 2.1. Thời gian tồn tại (TTL)

| Loại token | TTL | Ghi chú |
|---|---|---|
| Access Token | 15–30 phút | Càng ngắn càng giảm thiệt hại nếu bị đánh cắp |
| Refresh Token | 7 ngày (Student/Teacher) / 1 ngày (Admin/Training Manager) | Lưu **hash** trong DB, hỗ trợ thu hồi; áp dụng **rotation** — mỗi lần refresh sinh token mới, token cũ bị vô hiệu ngay |

### 2.2. Thông tin được phép lưu trong Payload

```json
{
  "sub": "user_id",
  "role": "student | teacher | training_manager | admin",
  "token_version": 3,
  "iat": 1737000000,
  "exp": 1737001800,
  "jti": "uuid-duy-nhat-cua-token"
}
```

- `sub`: ID người dùng (không dùng email làm định danh chính)
- `role`: vai trò, phục vụ authorization ở tầng middleware
- `token_version`: đối chiếu với giá trị lưu trong DB — dùng để **vô hiệu hóa hàng loạt token** khi cần (xem 2.4)
- `jti`: ID duy nhất của token, phục vụ blacklist/thu hồi từng token riêng lẻ
- `iat`, `exp`: thời điểm phát hành và hết hạn

### 2.3. Thông tin TUYỆT ĐỐI không được lưu trong Payload

- Mật khẩu hoặc password hash
- Số điện thoại, CMND/CCCD, địa chỉ, thông tin nhạy cảm cá nhân
- Điểm số, dữ liệu học tập chi tiết
- Bất kỳ dữ liệu nào có thể dùng trực tiếp để mạo danh hoặc truy cập hệ thống khác

> **Lý do:** JWT chỉ được *encode* (Base64), không được *mã hóa* — bất kỳ ai có token đều đọc được toàn bộ payload.

### 2.4. Xử lý khi token hết hạn

1. Client gọi API với Access Token đã hết hạn → Server trả `401 Unauthorized` kèm mã lỗi `TOKEN_EXPIRED`
2. Client tự động gọi endpoint `/auth/refresh` kèm Refresh Token
3. Server kiểm tra Refresh Token: còn hạn, chưa bị thu hồi, `token_version` khớp DB
4. Nếu hợp lệ → cấp Access Token mới + Refresh Token mới (rotation), vô hiệu Refresh Token cũ
5. Nếu Refresh Token cũng hết hạn/không hợp lệ → yêu cầu đăng nhập lại từ đầu

### 2.5. Xử lý khi tài khoản bị khóa nhưng Access Token còn hạn

Đây là lỗ hổng phổ biến nếu chỉ dựa vào `exp` của JWT. Giải pháp:

- Mỗi request quan trọng, middleware **kiểm tra lại trạng thái tài khoản trong DB/cache** (không chỉ tin vào payload)
- Dùng cơ chế **`token_version`**: khi Admin khóa/vô hiệu hóa tài khoản, tăng `token_version` trong DB → mọi Access Token cũ (có `token_version` cũ hơn) lập tức bị coi là không hợp lệ dù `exp` chưa tới
- Với các thao tác cực nhạy cảm (đổi mật khẩu, khóa tài khoản, thu hồi quyền admin), dùng thêm **blacklist theo `jti`** lưu trong Redis với TTL bằng thời gian còn lại của token

---

## 3. Chính sách đăng nhập

| Tiêu chí | Quy định |
|---|---|
| Số lần đăng nhập sai cho phép | 5 lần liên tiếp trong 15 phút |
| CAPTCHA | Bắt buộc từ lần sai thứ 3 trở đi (trước khi bị khóa hẳn) |
| Thời gian khóa tài khoản | 15 phút, tăng dần nếu tái phạm (15 → 30 → 60 phút — *exponential backoff*) |
| Khóa theo IP | Nếu 1 IP thử sai trên nhiều tài khoản khác nhau (dấu hiệu dò mật khẩu hàng loạt) → chặn IP tạm thời độc lập với khóa tài khoản |
| Lưu lịch sử đăng nhập | **Có** — lưu mọi lần đăng nhập (thành công lẫn thất bại): thời gian, IP, User-Agent/thiết bị, kết quả |
| Thông báo thiết bị lạ | **Có** — so khớp fingerprint thiết bị (User-Agent + IP + cookie định danh) với danh sách thiết bị đã biết; nếu lạ → gửi email/thông báo trong app kèm nút "Không phải tôi" để khóa khẩn cấp tài khoản |
| Thông báo đăng nhập thành công bất thường | Cảnh báo nếu đăng nhập từ quốc gia khác thường lệ, hoặc 2 phiên đăng nhập cách nhau bất hợp lý về mặt địa lý/thời gian ("impossible travel") |

---

## 4. Chính sách phân quyền (RBAC)

| Chức năng | Student | Teacher | Training Manager | Admin |
|---|:---:|:---:|:---:|:---:|
| Xem thông tin cá nhân | ✅ | ✅ | ✅ | ✅ |
| Sửa thông tin cá nhân (không gồm email/vai trò) | ✅ | ✅ | ✅ | ✅ |
| Xem điểm cá nhân | ✅ | ❌ | ✅ | ✅ |
| Xem điểm của lớp mình phụ trách | ❌ | ✅ | ✅ | ✅ |
| Nhập điểm | ❌ | ✅ (chỉ lớp được phân công) | ✅ | ✅ |
| Sửa điểm sau khi đã công bố | ❌ | ❌ (phải gửi yêu cầu duyệt) | ✅ (duyệt yêu cầu sửa điểm) | ✅ |
| Tạo/sửa khóa học, phân công giảng dạy | ❌ | ❌ | ✅ | ✅ |
| Quản lý tài khoản (tạo/khóa/xóa) | ❌ | ❌ | ⚠️ Hạn chế: chỉ tài khoản Student/Teacher, không đụng đến Admin | ✅ Toàn quyền |
| Cấp/thu hồi quyền admin | ❌ | ❌ | ❌ | ✅ |
| Xem nhật ký bảo mật (security log) toàn hệ thống | ❌ | ❌ | ⚠️ Chỉ log liên quan phạm vi quản lý | ✅ |
| Cấu hình chính sách bảo mật hệ thống | ❌ | ❌ | ❌ | ✅ |

**Nguyên tắc thiết kế:**
- Áp dụng **Principle of Least Privilege** — mỗi role chỉ có quyền tối thiểu cần thiết
- Kiểm tra quyền ở **cả tầng API (middleware)** lẫn **tầng dữ liệu** (vd. Teacher chỉ sửa điểm lớp mình dạy, kiểm tra bằng `teacher_id` gắn với `course_id`, không chỉ dựa vào role)
- Training Manager có quyền "hạn chế" trên quản lý tài khoản cần được kiểm soát rõ bằng danh sách hành động cụ thể được phép (allowlist), tránh quy định mơ hồ

---

## 5. Sơ đồ luồng xác thực

Sơ đồ chi tiết ở file đính kèm `auth-flow.mermaid`, tóm tắt các bước chính:

```
Nhập email/mật khẩu
      ↓
Kiểm tra email tồn tại? ──(không)──→ Lỗi chung "Email hoặc mật khẩu không đúng"
      ↓ (có)
Tài khoản có đang bị khóa? ──(có)──→ Từ chối, báo thời gian mở khóa
      ↓ (không)
So khớp mật khẩu bằng Bcrypt ──(sai)──→ Tăng bộ đếm sai → đủ ngưỡng → khóa tài khoản/CAPTCHA
      ↓ (đúng)
Nhận diện thiết bị → lạ thì cảnh báo email
      ↓
Tài khoản bật 2FA? ──(có)──→ Yêu cầu OTP
      ↓ (qua được / không bật 2FA)
Reset bộ đếm đăng nhập sai
      ↓
Sinh Access Token (ngắn hạn) + Refresh Token (dài hạn, lưu hash)
      ↓
Ghi lịch sử đăng nhập
      ↓
Trả token về Client → Client gửi kèm mỗi request
      ↓
Server verify token → còn hạn? hợp lệ? tài khoản còn active? đủ quyền?
      ↓
Cho phép / Từ chối truy cập tương ứng
```

---

## 6. Các cơ chế bổ sung (sáng tạo)

### 6.1. Xác thực hai lớp (2FA)
- Bắt buộc với **Admin và Training Manager**; khuyến khích (tùy chọn bật) với Teacher/Student
- Hỗ trợ TOTP qua ứng dụng Authenticator (Google Authenticator, Authy) làm phương thức chính
- OTP qua email làm phương thức dự phòng khi mất thiết bị

### 6.2. Refresh Token có Rotation
- Mỗi lần dùng Refresh Token để lấy Access Token mới, hệ thống cấp luôn Refresh Token mới và **vô hiệu hóa Refresh Token cũ ngay lập tức**
- Nếu phát hiện một Refresh Token đã bị vô hiệu hóa nhưng vẫn được dùng để gọi refresh → đây là dấu hiệu token bị đánh cắp → tự động thu hồi **toàn bộ** Refresh Token của user đó và buộc đăng nhập lại trên mọi thiết bị

### 6.3. Theo dõi thiết bị đăng nhập
- Lưu danh sách thiết bị đã xác thực (device fingerprint, tên thiết bị do người dùng đặt, lần đăng nhập gần nhất)
- Cho phép người dùng xem và **tự thu hồi phiên đăng nhập** trên từng thiết bị từ trang cài đặt tài khoản

### 6.4. Thu hồi token (Token Revocation)
- Cơ chế `token_version` + blacklist theo `jti` (Redis, TTL = thời gian còn lại của token) như mô tả ở mục 2.5
- Áp dụng khi: người dùng bấm "Đăng xuất khỏi mọi thiết bị", Admin khóa tài khoản, phát hiện đăng nhập bất thường, người dùng đổi mật khẩu

### 6.5. Cảnh báo đăng nhập bất thường
- Đăng nhập từ thiết bị/vị trí địa lý mới
- Nhiều lần đăng nhập thất bại trong thời gian ngắn
- "Impossible travel": 2 lần đăng nhập thành công cách nhau về địa lý nhiều hơn mức di chuyển hợp lý trong khoảng thời gian đó
- Kênh cảnh báo: email + thông báo trong ứng dụng, kèm nút hành động nhanh "Không phải tôi → khóa tài khoản ngay"

### 6.6. Nhật ký bảo mật (Security Audit Log)
Ghi lại tối thiểu các sự kiện sau, **không bao giờ ghi mật khẩu/token vào log**:

| Sự kiện | Dữ liệu ghi lại |
|---|---|
| Đăng nhập thành công/thất bại | user_id (hoặc email nếu chưa xác định), IP, User-Agent, thời gian, kết quả |
| Đổi mật khẩu | user_id, thời gian, IP |
| Khóa/mở khóa tài khoản | user_id bị tác động, admin thực hiện, lý do, thời gian |
| Thay đổi quyền hạn (role) | user_id bị tác động, admin thực hiện, quyền cũ → quyền mới |
| Thu hồi token / đăng xuất toàn bộ thiết bị | user_id, lý do (chủ động / bị nghi ngờ xâm nhập) |
| Truy cập bị từ chối do thiếu quyền | user_id, endpoint, role hiện tại, thời gian |

- Log lưu tối thiểu 90 ngày, chỉ Admin (và Training Manager với phạm vi giới hạn) được truy cập
- Log cần **bất biến** (append-only) để phục vụ điều tra khi có sự cố

### 6.7. CAPTCHA sau nhiều lần đăng nhập sai
- Kích hoạt từ lần sai thứ 3 trở đi (trước ngưỡng khóa tài khoản ở lần thứ 5)
- Dùng CAPTCHA dạng invisible (vd. reCAPTCHA v3 / hCaptcha) để giảm ma sát trải nghiệm, chỉ hiện thử thách rõ ràng khi điểm rủi ro cao
