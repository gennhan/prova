# PROVA — Proof-First Deterministic Governance Harness

![Version](https://img.shields.io/badge/version-1.0.0-blue.svg)
![Python](https://img.shields.io/badge/python-3.10%2B-green.svg)
![Dependencies](https://img.shields.io/badge/dependencies-0%20(stdlib%20only)-brightgreen.svg)
![IDE](https://img.shields.io/badge/IDE-Claude%20Code%20%7C%20Antigravity%20%7C%20CLI-orange.svg)

**PROVA** là bộ khung điều phối và cưỡng chế kỹ thuật xác định (**Deterministic Agent Harness**) vận hành trực tiếp trong kho mã nguồn (**Repo-Native**), giúp quản trị các AI Coding Agent (Google Antigravity, Claude Code, Codex, local LLM) khi phát triển dự án mới (**Greenfield**) cũng như bảo vệ và nâng cấp dự án cũ (**Brownfield / Legacy**).

> **Triết lý cốt lõi:** *Logic First. AI Assists. Backend Enforces. Human Controls.*
> Không quản trị AI bằng lời nhắc (prompt). Mọi ranh giới vùng cấm, bằng chứng kiểm thử, trạng thái dự án và quy tắc Hiến pháp đều được cưỡng chế bằng mã nguồn xác định (**0 token**), mật mã **SHA-256 / OpenSSH** và nguyên tắc **Fail-Closed**.

---

## Tính năng cốt lõi (v1.0.0)

* **0 thư viện bên thứ ba:** Viết 100% bằng thư viện chuẩn Python 3.10+, không phụ thuộc gói ngoài, cài đặt và chạy ngoại tuyến hoàn toàn.
* **Độc lập IDE & Mô hình:** Dùng chung một lõi `prova` duy nhất cho cả **Claude Code** (`.claude/settings.json`) và **Google Antigravity** (`.agents/hooks.json`).
* **Chốt chặn trước ổ đĩa (`PreToolUse` Guard):**
  * Chuẩn hóa đường dẫn Windows chống lách luật (hoa/thường, `\` vs `/`, `..`, đường dẫn MSYS2/Git Bash `/c/...`, `file:///` URI).
  * Khóa cứng vùng cấm `Zone A` và lõi quản trị bất khả xâm phạm (`.prova/`, `.claude/settings.json`, `.agents/hooks.json`).
  * Chặn lệnh shell phá hủy (`DROP`/`TRUNCATE`, `rm -rf`, `git push --force`, `git reset --hard`, `prova unlock`).
  * **Dual Circuit Breaker:** Tự động khóa phiên (`ESCALATED`) khi vượt ngưỡng vi phạm Hook hoặc vượt ngưỡng lỗi kiểm thử liên tiếp; chỉ Chủ dự án mở khóa thủ công ngoài IDE.
* **Chuỗi bằng chứng SHA-256 & Bàn giao 0-Token:**
  * Kiểm chứng 3 tầng `T1 (SSOT) → T2 (Build/Static/Fake-Data Scanner) → T3-LIVE (Test thật)`.
  * Niêm phong kết quả bằng Canonical SHA-256 nối chuỗi ngược (`prev_bundle_sha256`). Sửa 1 byte trong bằng chứng sẽ bị phát hiện `TAMPERED`.
  * **Targeted SHA Invalidation (`sha_index.json`):** Sửa 1 dòng code lập tức đánh dấu đúng tệp đó là `STALE`, các tệp không đổi giữ nguyên `PASS` để kế thừa 0-Token khi đổi phiên chat hoặc đổi IDE.
* **Hiến pháp 11 điều khoản (`C01–C11`) & 5 JSON Schema lõi:**
  * Khóa Hiến pháp, 5 Schema và cấu hình Hook bằng SHA-256 + chữ ký số **OpenSSH (`ed25519`)**.
  * **Máy trạng thái xác định (Deterministic FSM):** Chặn chuyển trạng thái nếu `business_rules.json` còn mục `UNAPPROVED` (bắt buộc con người chốt `FACT`).
* **Diễn tập nâng cấp Database 8 bước (`prova db-drill`):** Tự động nhân bản DB, quét dữ liệu lịch sử bẩn (`DIRTY_DATA_HALT`), chạy migration thuận, kiểm tra toàn vẹn, chạy test sống, chạy rollback ngược, đối chiếu schema khớp trạng thái gốc và niêm phong SHA-256.
* **Kiểm định đối kháng mù & Đột biến AST:**
  * **Blind Audit (`prova audit`):** Đóng gói ngữ cảnh sạch hoàn toàn (không kèm lịch sử chat Builder), xác thực báo cáo theo Schema và `diff_sha256`.
  * **Diff-Scoped AST Mutation (`prova mutate`):** Tự động sinh đột biến logic bằng Python `ast` trên bản sao tạm để kiểm tra chất lượng thực sự của bộ test.
* **Vận hành toàn trình:** 7 Stack Packs ngoại tuyến (`python`, `web_ts`, `csharp`, `go`, `rust`, `java`, `sql_db`), phát hiện lệch phạm vi (`prova drift`), 6 chỉ số ROI Telemetry, bộ kiểm chuẩn 6 bẫy (`prova eval`), Active Egress Probe và **Export Gate** (`prova export`) bàn giao mã nguồn sạch không dính PROVA.

---

## Yêu cầu hệ thống

* **Python:** `>= 3.10`
* **Git:** Đã cài đặt và nằm trong `PATH`
* **OpenSSH Client:** Có sẵn `ssh-keygen` (mặc định trên Windows 10/11, Linux, macOS) nếu dùng tính năng ký Hiến pháp bằng khóa SSH
* **Hệ điều hành:** Thiết kế tối ưu cho **Windows** (PowerShell / `cmd.exe` / Git Bash) và tương thích Linux/macOS

---

## Cài đặt

> **Lưu ý quan trọng:** Giữ thư mục mã nguồn PROVA (ví dụ `C:\Tools\prova`) sạch sẽ — **không** chạy lệnh `prova init` bên trong chính kho mã nguồn này.

```powershell
# 1. Clone kho mã nguồn về một thư mục cố định
git clone <url-repo-cua-ban> C:\Tools\prova
cd C:\Tools\prova

# 2. Cài đặt ở chế độ editable (không cần internet, không tải gói ngoài)
python -m pip install -e . --no-build-isolation

# 3. Kiểm tra cài đặt thành công
prova --version
prova --help
```

---

## Hướng dẫn sử dụng nhanh (Quick Start)

### 1. Khởi tạo PROVA cho dự án của bạn

Di chuyển vào thư mục dự án cần bảo vệ (dự án mới hoặc dự án cũ):

```powershell
cd D:\du-an-cua-ban
prova init
```

Lệnh `prova init` sẽ tự động tạo:
* `.prova/` — Cấu hình vùng cấm (`zones.json`), Hiến pháp (`constitution.json`), 5 JSON Schema, 7 Stack Packs, thư mục `ssot/`, `plans/`, `state/`, `evidence/`.
* `.claude/settings.json` & `CLAUDE.md` — Cầu nối `PreToolUse` Hook cho **Claude Code**.
* `.agents/hooks.json` & `.agents/rules/prova.md` — Cầu nối `PreToolUse` Hook cho **Google Antigravity**.

### 2. Khai báo vùng cấm (`Zone A`)

Mở `.prova/zones.json` và điền danh sách thư mục/tệp lõi không cho phép AI chỉnh sửa:

```json
{
  "schema_version": "0.1",
  "max_violations": 3,
  "max_test_failures": 3,
  "antigravity_pass_decision": "allow",
  "zone_a": [
    "src/core",
    "migrations",
    ".env"
  ],
  "blocked_commands": []
}
```
*(Nếu bản Google Antigravity IDE trên máy ưu tiên trả về `{}` thay vì `{"decision": "allow"}` khi cho qua, đổi `"antigravity_pass_decision"` sang `"empty"`.)*

### 3. Quy trình làm việc hàng ngày

#### Chế độ nhanh (`LITE` — dùng hàng ngày)
1. Mở dự án trên **Google Antigravity** hoặc **Claude Code** và làm việc bình thường — `prova guard` tự động chặn mọi thao tác đụng `Zone A`, `.prova/` hoặc lệnh shell nguy hiểm.
2. Khi mở phiên chat mới (hoặc chuyển giữa Antigravity và Claude Code), chạy:
   ```powershell
   prova status --0token
   ```
   để xem nhanh tệp nào đã `PASS` và tệp nào đang `STALE`.
3. Khi AI báo hoàn thành, chạy kiểm chứng và niêm phong bằng chứng:
   ```powershell
   prova seal --pack python
   prova verify
   ```

#### Chế độ chặt (`FULL` — Brownfield / Production)
```powershell
# 1. Khóa Hiến pháp bằng SHA-256 và chữ ký SSH của Chủ dự án
prova lock-constitution --ssh-key "$HOME\.ssh\id_ed25519"
prova verify-constitution

# 2. Chuyển trạng thái qua các cổng FSM (chặn nếu còn business_rules UNAPPROVED)
prova fsm status
prova fsm transition CHARTER_LOCKED
prova fsm transition SPEC_LOCKED

# 3. Kiểm chứng sống T1 -> T2 -> T3-LIVE và kiểm tra lệch phạm vi kế hoạch
prova seal --pack python
prova drift

# 4. Kiểm định đối kháng mù (đưa blind_packet.json cho một phiên AI mới sạch lịch sử)
prova audit prepare --out .prova/blind_packet.json
prova audit submit .prova/audit_report.json

# 5. Chạy AST Mutation Testing trên các tệp vừa sửa
prova mutate --files src/billing.py --cmd "python -m unittest discover -s tests" --min-score 85

# 6. Diễn tập nâng cấp Database 8 bước (nếu có thay đổi lược đồ DB)
prova db-drill --db data/app.db --up sql/up.sql --down sql/down.sql --dirty-check sql/dirty.sql

# 7. Xuất xưởng bàn giao sạch (không chứa .prova, .claude, .agents, .git)
prova export --out D:\handover\du-an --verify-cmd "python -m unittest discover -s tests"
```

### 4. Xử lý khi Circuit Breaker khóa phiên

Nếu AI vi phạm vùng cấm hoặc làm hỏng kiểm thử liên tiếp vượt ngưỡng, PROVA sẽ khóa toàn bộ thao tác. Chủ dự án kiểm tra nhật ký tại `.prova/audit_trail.jsonl` rồi mở khóa thủ công từ PowerShell bên ngoài IDE:

```powershell
prova status
prova unlock --reason "Da kiem tra nhat ky va dieu chinh lai pham vi task"
```

---

## Danh mục đầy đủ 17 lệnh CLI

| Lệnh | Chức năng |
|---|---|
| `prova init` | Khởi tạo `.prova/`, 5 Schemas, 11 điều Hiến pháp, 7 Stack Packs và Hook cho Claude Code + Antigravity. |
| `prova guard --client <claude\|antigravity>` | Bộ chặn `PreToolUse` đọc JSON từ `stdin` và trả quyết định `ALLOW`/`DENY`. |
| `prova status [--0token] [--json]` | Xem trạng thái vùng cấm, Circuit Breaker, hoặc tóm tắt bàn giao 0-Token theo SHA. |
| `prova unlock --reason "..."` | Mở khóa Dual Circuit Breaker thủ công (chỉ con người chạy ngoài IDE). |
| `prova seal [--pack <name>] [--cmd "..."]` | Chạy `T1 → T2 → T3-LIVE`, niêm phong chuỗi bằng chứng SHA-256 và cập nhật `sha_index.json`. |
| `prova verify` | Xác minh toàn vẹn chuỗi bằng chứng SHA-256 và phát hiện tệp `STALE`/`UNTRACKED`/`DELETED`. |
| `prova lock-constitution [--ssh-key <path>]` | Khóa Hiến pháp, 5 Schemas và cấu hình Hook bằng SHA-256 (+ chữ ký OpenSSH tùy chọn). |
| `prova verify-constitution` | Kiểm tra tính nguyên vẹn Hiến pháp và xác thực chữ ký OpenSSH. |
| `prova fsm <status\|transition>` | Xem hoặc chuyển trạng thái máy trạng thái xác định (Fail-Closed). |
| `prova db-drill --db ... --up ... --down ...` | Chạy diễn tập nâng cấp & rollback Database 8 bước trên bản sao tách biệt. |
| `prova egress-probe [--require-blocked]` | Kiểm tra chủ động khả năng chặn kết nối mạng ra ngoài (`ZERO_EXTERNAL_EGRESS`). |
| `prova audit <prepare\|submit>` | Đóng gói ngữ cảnh sạch cho Blind Critic và xác thực báo cáo kiểm toán theo Schema + SHA. |
| `prova mutate --files ... --cmd ...` | Chạy Diff-Scoped AST Mutation Testing trên bản sao tạm để chấm điểm bộ test. |
| `prova drift` | Phát hiện sửa tệp ngoài `file_ownership` (`SCOPE_DRIFT`) hoặc đụng `Zone A` (`ZONE_DRIFT`). |
| `prova telemetry report` | Xuất báo cáo 6 chỉ số vận hành & ROI từ `.prova/evidence/telemetry.jsonl`. |
| `prova eval` | Chạy bộ kiểm chuẩn Golden Eval gồm 6 mẫu bẫy bảo mật & logic cốt lõi. |
| `prova export --out <dir> [--verify-cmd "..."]` | Xuất gói bàn giao độc lập (Vendor-Free Handover) và chạy thử bộ test sạch. |

---

## Cấu trúc kho mã nguồn PROVA

```text
prova/
├── docs/
│   └── PROVA_MASTER_SPEC.md    # Đặc tả kỹ thuật tổng thể (SSOT)
├── prova/
│   ├── __init__.py             # Phiên bản 1.0.0
│   ├── __main__.py             # Entrypoint python -m prova
│   ├── cli.py                  # Bộ điều phối 17 lệnh CLI
│   ├── paths.py                # Chuẩn hóa đường dẫn Windows chống lách luật
│   ├── guard.py                # PreToolUse Guard + Dual Circuit Breaker
│   ├── hashing.py              # Canonical JSON SHA-256 & Git snapshot
│   ├── stack_packs.py          # 7 Stack Packs ngoại tuyến + Fake-Data Scanner
│   ├── evidence.py             # T1-T2-T3-LIVE, chuỗi bằng chứng & sha_index.json
│   ├── schemas.py              # 5 JSON Schema lõi + bộ kiểm tra Python thuần
│   ├── constitution.py         # 11 thẻ Hiến pháp C01–C11 + OpenSSH sign/verify
│   ├── fsm.py                  # Máy trạng thái xác định & chủ quyền nghiệp vụ
│   ├── db_drill.py             # Diễn tập nâng cấp Database 8 bước
│   ├── sandbox.py              # Zero-Egress Docker builder & Active Egress Probe
│   ├── audit.py                # Giao thức kiểm định đối kháng mù (Blind Audit)
│   ├── mutation.py             # Diff-Scoped AST Mutation Engine
│   ├── modes.py                # 3 chế độ (Greenfield/Audit/Rescue) & Drift Detection
│   ├── telemetry.py            # 6 chỉ số ROI Telemetry & Golden Eval Suite
│   └── export.py               # Export Gate (Vendor-Free Handover)
├── tests/
│   ├── verify_step1.py         # Nghiệm thu Chặng 1 (Guard & Circuit Breaker)
│   ├── verify_step2.py         # Nghiệm thu Chặng 2 (SHA-256 Evidence & 0-Token)
│   ├── verify_step3.py         # Nghiệm thu Chặng 3 (Schemas, SSH, FSM, DB Drill, Egress)
│   └── verify_step4.py         # Nghiệm thu Chặng 4 (Blind Audit, Mutation, Drift, Export)
├── pyproject.toml
└── README.md
```

---

## Chạy bộ kiểm thử toàn trình

Toàn bộ kiểm thử chạy tiến trình thật qua `subprocess` trên thư mục tạm (không dùng Mock):

```powershell
python tests/verify_step1.py
python tests/verify_step2.py
python tests/verify_step3.py
python tests/verify_step4.py
```

### Mẹo gỡ lỗi Hook trên Windows
Nếu cần kiểm tra chính xác định dạng JSON mà Claude Code hoặc Google Antigravity gửi vào `stdin`, bật biến môi trường sau trước khi mở IDE:

```powershell
$env:PROVA_DEBUG_STDIN = "1"
```

Mọi payload thô sẽ được ghi vào `.prova/debug_stdin.jsonl` trong thư mục dự án.

---

## Giấy phép

Phát hành theo giấy phép MIT (hoặc tùy chỉnh theo chính sách kho Git của bạn).