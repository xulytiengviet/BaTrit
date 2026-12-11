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
node cli.cjs vi --grouped /path/licensed-converter.js "tôi yêu việt"
node cli.cjs cqn /path/licensed-converter.js "+-0 00+ -++ ++- +++ -++ +00 ++- +++ +0- -++ -0- -0+"
node cli.cjs vi-pack /path/licensed-converter.js "Tôi yêu tiếng Việt!" > vi.btr
node cli.cjs vi-unpack /path/licensed-converter.js vi.btr
```

Converter gốc không phân phối lại; dùng file được cấp phép 5.0.0-audit-safe với SHA-256 cố định. CVSS compact chỉ nhận a-z và dấu cách; không tự bỏ hoa, dấu câu. CQN canonical có mơ hồ; vi-pack giữ nguyên source, không tuyên bố khả nghịch ngữ nghĩa tự nhiên. 

Xem [đặc tả ABI](docs/ABI.md), [B27](https://github.com/xulytiengviet/B27/blob/main/FORMAT_SPEC.md), [CIR](https://github.com/xulytiengviet/CVNSS4.0-CIR), [TinyKk](https://github.com/xulytiengviet/TinyKk/blob/main/specs/unified-ecosystem.v1.json). 

## BaTrit Studio — ma trận quy đổi

[Trang Studio](https://xulytiengviet.github.io/BaTrit/) (cần bật GitHub Pages). Mở index.html từ bản clone để dùng ngoại tuyến. 17 profile, giới hạn 4 KiB, xác minh byte-for-byte, giữ byte 00 đầu. Dung lượng cột là UTF-8 của encoding raw. Base27 chữ giữ dấu cách; CVSS compact không tự chuyển Quốc ngữ. Các hệ số 2/3/4/8/10/16/27/36 dùng block cố định theo byte, không phải biểu diễn số nguyên tối giản.

## Studio 1.2

External decoder, explicit BilaScript v7 byte profile, pinned vocabulary and opcode browser, static EVM/BAT-VM disassembly, local fingerprint-verified CVNSS converter. [Interop spec](docs/BILASCRIPT.md).
