# BaTrit ABI 1.0.0 — Balanced Ternary Interface

Chuẩn tham chiếu thử nghiệm cho hiển thị và giao tiếp dữ liệu CVNSS4.0, Base27, ASCII/UTF-8, byte và VM. Không phải ISA phần cứng, không phải native OS ABI, không phải codec nén.

## Dùng ngay (Node.js 22+, không phụ thuộc npm)

```sh
node cli.cjs encode --grouped cvss "toiy iwy vidf"
node cli.cjs encode cvss "toiy iwy vidf"
node cli.cjs decode cvss "+-0 00+ -++ ++- +++ -++ +00 ++- +++ +0- -++ -0- -0+"
node cli.cjs assemble examples/add.bta > add.btc
node cli.cjs run add.btc
node cli.cjs number "00+ -+-"
npm test
```

Lệnh number nhận đúng 6 trit (ví dụ `00+ -+-` là số 20). Raw stdout chỉ có ASCII + - 0, không newline; grouped có dấu cách và newline. Decode và number là lệnh xem kết quả thông thường. Khi chuyển hướng binary hoặc raw text, dùng shell không tự đổi encoding (PowerShell 7.4+ hoặc cmd.exe; kiểm tra byte). 

## CVNSS4.0

```sh
node cli.cjs vi --grouped "tôi yêu việt"
node cli.cjs cqn "+-0 00+ -++ ++- +++ -++ +00 ++- +++ +0- -++ -0- -0+"
node cli.cjs vi-pack "Tôi yêu tiếng Việt!" > vi.btr
node cli.cjs vi-unpack vi.btr
```

Converter gốc 5.0.0-audit-safe được nhúng nguyên bản theo yêu cầu của chủ dự án, khóa SHA-256. Không thay đổi quyền hoặc giấy phép của converter; Chữ VN song song 4.0 do Kiều Trường Lâm và Trần Tư Bình đồng sáng tác. CVSS compact chỉ nhận a-z và dấu cách; không tự bỏ hoa, dấu câu. CQN canonical có mơ hồ; vi-pack giữ nguyên source, không tuyên bố khả nghịch ngữ nghĩa tự nhiên. 

Xem [đặc tả ABI](docs/ABI.md), [B27](https://github.com/xulytiengviet/B27/blob/main/FORMAT_SPEC.md), [CIR](https://github.com/xulytiengviet/CVNSS4.0-CIR), [TinyKk](https://github.com/xulytiengviet/TinyKk/blob/main/specs/unified-ecosystem.v1.json). 

## BaTrit Studio — ma trận quy đổi

[Trang Studio](https://xulytiengviet.github.io/BaTrit/) (cần bật GitHub Pages). Chạy python -m http.server 8000 tại bản clone và mở http://localhost:8000 để dùng ngoại tuyến. 18 profile, giới hạn 4 KiB, xác minh byte-for-byte, giữ byte 00 đầu. Dung lượng cột là UTF-8 của encoding raw. Base27 chữ giữ dấu cách; CVSS compact không tự chuyển Quốc ngữ. Các hệ số 2/3/4/8/10/16/27/36 dùng block cố định theo byte, không phải biểu diễn số nguyên tối giản.

## Studio 1.2

External decoder, explicit BilaScript v7 byte profile, pinned vocabulary and opcode browser, static EVM/BAT-VM disassembly, local fingerprint-verified CVNSS converter. [Interop spec](docs/BILASCRIPT.md).

## Studio 1.3 — embedded CVNSS core

Không cần upload converter. Browser dùng SRI và 23 self-tests, CLI/SDK kiểm SHA-256 trước khi nạp. Lệnh cũ nhận đường dẫn oracle vẫn tương thích. `require('.')` có API `cvnss.convert`, `cvnss.pack`, `cvnss.unpack`. Bảo toàn nguyên văn dùng pack/unpack, canonical không luôn khả nghịch. Nguồn converter: [CVNSS4.0/assets/cvnss-converter.js](https://github.com/xulytiengviet/CVNSS4.0/blob/main/assets/cvnss-converter.js), blob `1d9d336bf19d8aa59807761cf02f99f35718748e`.

## Studio 1.4 — JSON output

Mục CVNSS4.0 có nút Tải JSON / Sao chép JSON sau khi chuyển đổi. SDK `cvnss.convert` trả cả `hex` (uppercase) và `base64` (RFC 4648 padded) cùng `bilascript6`, mã hóa chính xác byte UTF-8 của `cvss`. Có chiều giải mã HEX/Base64 → CVSS → CQN canonical. Tải JSON UTF-8, không nén và không tự thay đổi Unicode. Pack/unpack nguyên văn vẫn là chế độ riêng.
