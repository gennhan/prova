# PROVA — MASTER TECHNICAL & GOVERNANCE SPECIFICATION (v1.0)
**Proof-First Deterministic Governance Harness for AI Coding Agents**

> **CHỈ THỊ BẮT BUỘC CHO AI AGENT (ANTIGRAVITY / CLAUDE CODE / CODEX):**
> 1. Tài liệu này là **Nguồn Sự Thật Duy Nhất (SSOT)** chứa toàn bộ triết lý chiến lược, nguyên tắc kỹ thuật, Hiến pháp, cơ chế cơ học và lộ trình của hệ thống **PROVA** (tổng hợp trọn vẹn 8 tài liệu nền tảng).
> 2. Khi thi công, Agent **CHỈ được xây dựng đúng phạm vi của chặng đang mở** (Chặng 1 = `v0.1`), **KHÔNG** tự ý viết trước tính năng của chặng sau.
> 3. Mọi cấu trúc thư mục, JSON Schema, định dạng nhật ký và giao diện CLI tạo ra từ Chặng 1 phải **tương thích tiến (forward-compatible)** với toàn bộ đặc tả dưới đây.

---

## MỤC 1. ĐỊNH VỊ, TẦM NHÌN & LỘ TRÌNH TIẾN HÓA

### 1.1. Bản chất của PROVA
* **PROVA không phải là một AI Agent khác, không phải là một IDE khác, và không chỉ là một Skill hay IDE Plugin.**
* **Định nghĩa kỹ thuật:** PROVA là **Governance CLI / Deterministic Agent Harness** vận hành trực tiếp trong kho mã nguồn (**Repo-Native**), **độc lập IDE** (dùng chung cho Google Antigravity, Claude Code, Codex, CLI) và **độc lập mô hình** (cloud LLM hoặc local LLM).
* **Mô hình phân vai 4 tầng:**
  1. **Con người (Chủ dự án / Kiến trúc sư):** Giữ quyền quyết định — xác định mục tiêu kinh doanh, chốt sự thật nghiệp vụ ở đầu nguồn, nắm Hiến pháp, phê duyệt mốc trọng yếu và nghiệm thu trên bằng chứng ở cuối nguồn.
  2. **PROVA (Hệ thống quản trị & điều phối):** Giữ quyền điều phối — nắm luật lệ, máy trạng thái xác định, hàng rào cưỡng chế trước ổ đĩa và sổ cái bằng chứng.
  3. **IDE (Antigravity, Claude Code, Codex):** Là *xưởng làm việc* cung cấp giao diện, công cụ đọc/ghi tệp và terminal; không giữ trạng thái chân lý của dự án.
  4. **AI Agents:** Là *những người thợ giỏi* — tự hành nghiên cứu, thiết kế, lập kế hoạch, thi công, kiểm chứng trong phạm vi quyền hạn bị khóa cứng.

### 1.2. Triết lý xuyên suốt
* **Thực tiễn → Nguyên lý → Thực tiễn:** Không xây dựng nguyên lý chỉ để nghe hay; mỗi nguyên lý phải giải quyết một thất bại có thật khi dùng AI phát triển phần mềm và được kiểm chứng bằng kết quả vận hành.
* **Không hạn chế sáng tạo của AI — đặt hàng rào để sự sáng tạo tạo ra đúng mục tiêu con người.**
* **Bốn nguyên tắc khóa cổng tuyệt đối:**
  * Không có bằng chứng — không công nhận.
  * Không bảo đảm tính toàn vẹn — không chấp nhận.
  * Không đủ điều kiện — không chuyển trạng thái.
  * Không có kiểm toán độc lập — không nghiệm thu.
* **Phương pháp tự tiến hóa (Bootstrapping):** Xây dựng lớp quản trị vững chắc trên dự án thực tế, sau đó dùng chính hệ thống đã ổn định để kiểm toán và tái cấu trúc ra phiên bản lõi Zero-Trust tinh gọn hơn, nhanh hơn và tiết kiệm token hơn.

---

## MỤC 2. NỀN TẢNG CHIẾN LƯỢC & TƯ DUY KIẾN TRÚC AI THỰC CHIẾN
*(Tổng hợp nguyên tắc triển khai thực chiến, tối ưu chi phí và quản trị doanh nghiệp)*

### 2.1. Công thức kiến trúc trung tâm
**Logic First. AI Assists. Backend Enforces. Human Controls.**
* Không xây dựng hệ thống với giả định AI luôn đúng. Xây dựng hệ thống để **khi AI sai, dữ liệu, nghiệp vụ và hệ thống đang vận hành vẫn được bảo vệ tuyệt đối**.
* **Công thức vận hành:** **Quy trình cứng (Rigid Process)** + **Lực lượng AI Agent chuyên biệt đặt đúng nút**.

### 2.2. Tháp tự động hóa 70% – 25% – 5% & Bỏ AI Orchestrator Agent
* **70% Logic xác định (Deterministic Code — 0 Token):** Toàn bộ máy trạng thái, kiểm tra quyền, băm SHA-256, đối chiếu diff, tính toán lõi (tài chính, thuế, tồn kho, quy tắc cố định) và điều phối workflow chạy bằng code thuần để chính xác tuyệt đối và không đốt token.
* **25% AI Agent chuyên biệt:** Chỉ gọi AI cho tác vụ xử lý phi cấu trúc, phân tích ngữ nghĩa, OCR, khảo cổ mã nguồn, sinh mã hoặc kiểm toán mù.
* **5% Con người (Human-in-the-Loop):** Quyết định trọng yếu, xử lý mâu thuẫn nghiệp vụ, giao dịch/thay đổi rủi ro cao và chịu trách nhiệm cuối cùng.
* **Cấm dùng Chatbot tán gẫu & Cấm dùng AI Orchestrator Agent:**
  * Nhúng thẳng AI vào đúng nút chuyển trạng thái của State Machine (**Embedded Workflow**) với dữ liệu đầu vào đã nén gọn.
  * **Không xây dựng một AI Agent điều phối trung tâm** để phân công việc cho các Agent khác. Phần điều phối chuyển hoàn toàn về **code và workflow xác định** để giảm token, giảm độ phức tạp và kiểm thử được theo trạng thái.

### 2.3. Thứ tự xây dựng 6 bước: "Hệ thống trước, lắp AI sau cùng" (Data First)
Không dùng AI để che lấp một quy trình chưa rõ hoặc dữ liệu chưa chuẩn hóa. Mọi dự án và chính bản thân PROVA phải dựng theo đúng thứ tự:
1. Xây dựng cấu trúc dữ liệu, nguồn tin cậy và quan hệ giữa các thực thể (*Data First*).
2. Xác định quy tắc nghiệp vụ và điều kiện hợp lệ.
3. Thiết kế workflow, máy trạng thái và các trường hợp ngoại lệ.
4. Xây dựng cơ chế phân quyền, xác thực, ghi log và truy vết ở tầng backend/CLI.
5. Xác định chính xác những điểm cần nhận diện, ngôn ngữ hoặc suy luận phi cấu trúc.
6. Cắm AI vào đúng các điểm đó với phạm vi quyền hạn và định dạng I/O khóa cứng.

### 2.4. Kiểm tra trước khi thực thi (Validate Before Execute) & Quyền hạn tối thiểu
Mỗi Agent bắt buộc khai báo tường minh 6 thuộc tính: *(1) Nhiệm vụ chính, (2) Dữ liệu được phép đọc, (3) Công cụ được phép dùng, (4) Vị trí được phép ghi, (5) Định dạng đầu ra, (6) Điều kiện bắt buộc chuyển cho con người hoặc quy trình khác*.
* **Quyền ghi tuyệt đối không kiểm soát bằng Prompt** — phải cưỡng chế tại tầng ứng dụng/backend/Hook.
* **Phân biệt rạch ròi Validation và Authorization:**
  * *Validation:* Đầu ra có đúng cấu trúc Schema, đủ trường bắt buộc, nằm trong miền giá trị và thỏa điều kiện nghiệp vụ không?
  * *Authorization:* Tác nhân đó có được phép thực hiện hành động đó trong ngữ cảnh hiện tại không? (Kèm kiểm tra **chống trùng lặp hành động — Idempotency** và **chống xung đột trạng thái đồng thời — Concurrency**).
* **RBAC & Cô lập dữ liệu phục vụ mục tiêu kép:** Vừa bảo mật tuyệt đối (tách biệt dữ liệu Khách hàng / Đối tác / Quản trị nội bộ), vừa tránh nhồi thừa ngữ cảnh vào prompt để cắt giảm mạnh chi phí token.

### 2.5. Mười Nguyên tắc chiến lược & Quản trị rủi ro doanh nghiệp (Tham chiếu NIST AI RMF / ISO 42001)
Tổ chức trên 3 lớp: **Lớp 1 — Chiến lược** (Mục tiêu, năng lực, giá trị), **Lớp 2 — Vận hành** (Phân công AI–Người, chi phí, dữ liệu, quy trình), **Lớp 3 — Quản trị & Phát triển** (Bảo mật, rủi ro, trách nhiệm, đo lường, thích ứng).

1. **Bắt đầu từ mục tiêu kinh doanh, không bắt đầu từ công nghệ:** Chưa xác định rõ vấn đề và thước đo thì chưa triển khai AI.
2. **Hiểu rõ năng lực và giới hạn của AI:** Đánh giá bằng kiểm thử trên dữ liệu/bài toán thật, không tin quảng cáo hay demo.
3. **Chọn đúng công việc cho AI:** Không mặc định dùng AI khi phần mềm/thuật toán thông thường rẻ và an toàn hơn.
4. **Giao việc theo hiệu quả tổng thể (năng lực, độ chính xác, chi phí, rủi ro):** Không chỉ nhìn vào tốc độ sinh kết quả.
5. **Tối ưu Tổng chi phí sở hữu (TCO) & Model Tiering:** Tính đủ chi phí tích hợp, dữ liệu, kiểm tra, bảo trì, bảo mật, sửa lỗi. Dùng mô hình vừa đủ năng lực cho tác vụ thường; chỉ gọi mô hình mạnh nhất cho nút khó.
6. **Bảo mật dữ liệu & Kiểm soát truy cập:** Phân loại dữ liệu được phép / cần ẩn danh / cấm đưa vào AI; kiểm tra nhà cung cấp, lưu vết truy cập, có quy trình xử lý sự cố.
7. **Con người giữ quyền quyết định và chịu trách nhiệm cuối cùng:** Chỉ định rõ người chịu trách nhiệm, ngưỡng phê duyệt, người có quyền dừng hệ thống (*kill-switch*); không để trách nhiệm bị xóa nhòa.
8. **ROI phải lớn hơn tổng chi phí và rủi ro:** Đo đường cơ sở (*Baseline*) trước triển khai, đo lại sau triển khai, chỉ mở rộng khi có bằng chứng giá trị ròng dương.
9. **Quản trị chất lượng & Cải tiến liên tục:** Thiết lập bộ kiểm thử hồi quy, theo dõi định kỳ và luôn có phương án **quay lui (Rollback)** về phiên bản cấu hình/mô hình ổn định.
10. **Chủ động thích ứng & Tách rời nhà cung cấp (Model Decoupling):** Tách business logic khỏi lớp AI, chuẩn hóa giao diện I/O và phiên bản cấu hình để dễ thay mô hình, hạ xuống mô hình nhỏ hơn hoặc chuyển hẳn về thuật toán thuần mà không viết lại hệ thống. Khi đổi mô hình, bắt buộc chạy thử trên **bộ kiểm chuẩn đối chứng (Golden Eval Suite)** so sánh chất lượng, chi phí, độ trễ và rủi ro.

**Ba điều kiện xuyên suốt:**
* **Quản trị tỷ lệ thuận với mức độ rủi ro (Risk-Proportional HITL):**
  * *Mức Thấp:* Hướng dẫn chung, kiểm soát nhẹ (nháp, tóm tắt công khai).
  * *Mức Trung bình:* Kiểm thử tự động, giới hạn quyền, giám sát chất lượng (phân tích nội bộ, tính năng thường).
  * *Mức Cao:* Thẩm định chặt, kiểm soát chuyên môn, phê duyệt chữ ký và cơ chế quay lui (dữ liệu nhạy cảm, logic tài chính/pháp lý, hạ tầng production).
* **Xây dựng năng lực 3 nhóm con người:** Người sử dụng (giao việc, kiểm chứng, dùng an toàn) — Người quản lý quy trình (thiết kế lại công việc, đo hiệu quả) — Người chịu trách nhiệm chuyên môn & quản trị (phê duyệt, đánh giá rủi ro, quyết định khi nào *không* dùng AI).
* **Tuân thủ pháp luật & Giá trị tổ chức:** Dữ liệu cá nhân, sở hữu trí tuệ, hợp đồng, tính công bằng, minh bạch, khả năng giải trình và cơ chế xem xét lại.

**Quy trình triển khai 6 bước:** *(1) Khảo sát hiện trạng → (2) Chấm điểm cơ hội theo giá trị/khả thi/chi phí/rủi ro → (3) Thử nghiệm quy mô nhỏ có bộ test → (4) Đánh giá & quyết định → (5) Triển khai có kiểm soát & dự phòng → (6) Theo dõi, cải tiến và mở rộng.*

**Bộ 10 tiêu chí Cổng phê duyệt khởi tạo (Pre-Flight / Charter Checklist):**
1. Đã xác định vấn đề kinh doanh và kết quả mong muốn.
2. Đã thử nghiệm năng lực AI trên dữ liệu và tình huống thực tế.
3. Đã so sánh với phương án không dùng AI.
4. Đã tính tổng chi phí triển khai, vận hành, giám sát và sửa lỗi (TCO).
5. Đã phân loại dữ liệu và đánh giá bảo mật, quyền riêng tư.
6. Đã xác định người chịu trách nhiệm và quyền phê duyệt.
7. Đã đặt chỉ số đo lường hiệu quả (Baseline/KPI) và **tiêu chí dừng dự án (Stop-Criteria)**.
8. Đã kiểm tra rủi ro pháp lý, chất lượng, sai lệch và tác động tới người dùng.
9. Đã có phương án dự phòng (Fallback) khi AI lỗi hoặc dịch vụ gián đoạn.
10. Đã có kế hoạch đánh giá lại mô hình và công nghệ định kỳ.

**Sáu chỉ số Telemetry bắt buộc theo dõi khi vận hành (`telemetry.jsonl`):**
1. Chi phí AI (token/tiền) trên mỗi tác vụ hoặc giao dịch thành công.
2. Độ trễ của từng Agent / từng cổng kiểm duyệt.
3. Tỷ lệ lỗi và tỷ lệ retry.
4. Tỷ lệ đầu ra con người phải chỉnh sửa lại.
5. Tỷ lệ tác vụ phải leo thang chuyển cho con người.
6. Số sự cố liên quan đến quyền truy cập hoặc vi phạm hành động của Agent.

---

## MỤC 3. QUẢN TRỊ DỰ ÁN TỰ CHỦ REPO-NATIVE
*(Giải quyết 6 căn bệnh của Multi-Agent chỉ dùng Prompt)*

### 3.1. Sáu vấn đề Multi-Agent mất kiểm soát khi thiếu quản trị
1. Ngữ cảnh bị mất hoặc sai lệch qua các phiên (*Context Rot*).
2. Đa chân lý — các Agent hiểu cùng một yêu cầu theo nhiều cách khác nhau.
3. Kiến trúc và tiêu chuẩn UI/UX bị phá vỡ trong quá trình phát triển.
4. Công việc trùng lặp, xung đột ghi đè hoặc bỏ sót.
5. Không có đủ bằng chứng để kiểm toán.
6. Không có cơ chế bảo đảm mọi thay đổi đều đi đúng mục tiêu ban đầu (*Goal Drift*).

### 3.2. Bảy nguyên lý Repo-Native
1. **Một nguồn sự thật duy nhất (SSOT) nằm ngay trong kho Git (`.prova/`):** Xóa bỏ sự phụ thuộc vào lịch sử hội thoại phân mảnh.
2. **Điều phối bằng Máy trạng thái xác định (Deterministic FSM):** Cấm Agent tự ý chuyển trạng thái hay quyết định vượt quyền.
3. **Cổng kiểm duyệt kế hoạch trước thực thi (Plan Gate):** Không cho Builder nhảy thẳng vào code khi chưa có kế hoạch phân rã tác vụ (DAG), phạm vi tệp sở hữu (`file_ownership`), bản đồ tác động và chiến lược kiểm thử hồi quy được khóa bằng SHA-256.
4. **Thực thi luôn gắn với kiểm chứng độc lập:** Mọi thay đổi mã nguồn chỉ có giá trị khi đi kèm bằng chứng chạy thật từ Control Plane.
5. **Tách biệt vai trò người xây dựng và người phản biện, kiểm chứng:** Không tác tử nào được quyền vừa đá bóng vừa thổi còi.
6. **Phát hiện sai lệch liên tục (Drift Detection), tự sửa có giới hạn & cô lập lỗi:** Kiểm soát định kỳ 3 chiều (*Scope/Goal Drift*, *Architecture/ADR Drift*, *UI/UX & Doc Drift*). Agent chỉ được tự sửa trong ngân sách vòng lặp giới hạn; vượt ngưỡng lập tức cô lập nhánh hỏng (`QUARANTINE`) giữ sạch nhánh chính và leo thang lên con người.
7. **Mọi quyết định, thay đổi và kết quả đều có dấu vết truy xuất:** Truy xuất ngược được từ từng dòng bằng chứng về đúng `Git Commit SHA` và `Business Rule ID`.

---

## MỤC 4. KIẾN TRÚC 4 TẦNG, HIẾN PHÁP C01–C11, 5 SCHEMA & CẤU TRÚC REPO-NATIVE

### 4.1. Kiến trúc 4 tầng cô lập (Trust Boundaries)

| Tầng kiến trúc | Thành phần cốt lõi | Mức tin cậy | Quyền hạn & Ràng buộc |
|---|---|---|---|
| **Tầng 1 — Human Decision Plane** | Chủ dự án / Kiến trúc sư | Thẩm quyền tối cao | Khóa Charter, phán quyết `FACT` nghiệp vụ, ký SSH/GPG duyệt Hiến pháp & ngoại lệ, mở khóa Circuit Breaker, duyệt Merge/Release. |
| **Tầng 2 — Deterministic Control Plane** | `prova` CLI, FSM Engine, PreToolUse Guard, SHA-256 Verifier, Dual Circuit Breaker, Sandbox Manager, Telemetry | Tin cậy tuyệt đối (0 token) | Quyền duy nhất chuyển trạng thái FSM, chặn thao tác ổ đĩa/shell, chạy bộ kiểm chứng và ghi sổ bằng chứng. |
| **Tầng 3 — Isolated Agent Plane** | Các phiên LLM tách biệt theo vai trò trên IDE/CLI (Antigravity, Claude Code, Codex, local LLM) | Zero-Trust | Không chạm trực tiếp tài nguyên cấm; mọi thao tác qua tool schema bị lọc bởi Hook; phạm vi ghi khóa theo `file_ownership`. |
| **Tầng 4 — Zero-Egress Execution & Evidence Plane** | Ephemeral Containers (`--network=none`), DB Container thật (`T3-LIVE`), Append-Only Evidence Ledger | Cô lập & Bất biến | Chặn mạng đi ra ngoài hoàn toàn, rootfs read-only, giới hạn CPU/RAM; sổ bằng chứng chỉ ghi thêm, cấm Agent đọc/sửa trực tiếp. |

### 4.2. Cấu trúc thư mục Repo-Native (`.prova/`)

```text
project-repo/
├── .prova/
│   ├── constitution.json           # 11 thẻ Hiến pháp C01–C11 + danh mục tiêu chuẩn (khóa SHA-256)
│   ├── constitution.json.sig       # Chữ ký số SSH/GPG của Chủ dự án
│   ├── zones.json                  # Phân vùng Brownfield (Zone A/B/C), lệnh cấm, ngưỡng Circuit Breaker
│   ├── schemas/                    # 5 JSON Schema lõi bắt buộc (PASS 5/5)
│   │   ├── charter.schema.json
│   │   ├── business_rules.schema.json
│   │   ├── plan.schema.json
│   │   ├── audit_report.schema.json
│   │   └── evidence_bundle.schema.json
│   ├── standards/                  # 23 bộ tiêu chuẩn kỹ thuật (ánh xạ sang trình kiểm tra tự động)
│   ├── ssot/                       # Nguồn sự thật duy nhất (Single Source of Truth)
│   │   ├── charter.json            # Mục tiêu, 10 tiêu chí Pre-Flight, rủi ro, baseline, stop_criteria
│   │   ├── business_rules.json     # Sổ cái nghiệp vụ gắn nhãn FACT / ASSUMPTION / UNAPPROVED
│   │   ├── adr/                    # Quyết định kiến trúc (Architecture Decision Records)
│   │   └── ui-ux/                  # Tiêu chuẩn UI/UX, design tokens, quy ước component
│   ├── plans/                      # Kế hoạch DAG, file_ownership, bản đồ tác động, chiến lược hồi quy
│   ├── state/
│   │   ├── state.json              # Trạng thái FSM hiện tại + Dual Circuit Breaker counters
│   │   └── sha_index.json          # Chỉ mục bàn giao 0-Token (module -> tree_sha -> PASS/STALE)
│   ├── stack_packs/                # 7 Stack Packs cấu hình kiểm chứng ngoại tuyến theo công nghệ
│   ├── evals/                      # Golden Eval Suite (test case đối chứng khi đổi/nâng cấp model)
│   └── evidence/
│       ├── audit_trail.jsonl       # Nhật ký hành vi Hook & mở khóa (Append-Only JSONL)
│       ├── bundles/                # Chuỗi tệp bằng chứng SHA-256 nối chuỗi ngược
│       └── telemetry.jsonl         # 6 chỉ số vận hành & ROI
├── .claude/settings.json           # Cầu nối PreToolUse Hook cho Claude Code
├── .agents/hooks.json              # Cầu nối PreToolUse Hook cho Google Antigravity
├── .agents/rules/prova.md          # Nội quy ngắn gọn tự nạp cho Antigravity
├── CLAUDE.md                       # Nội quy ngắn gọn tự nạp cho Claude Code
├── acceptance_tests/               # Bộ kiểm thử nghiệm thu độc lập (read-only với Builder)
└── src/                            # Mã nguồn sản phẩm
```

### 4.3. Hệ thống luật 2 tầng: 11 Thẻ Hiến pháp (`C01–C11`) & 23 Tiêu chuẩn kỹ thuật
Toàn bộ Hiến pháp, 5 Schema và cấu hình Hook được băm Canonical SHA-256 vào manifest và xác thực bằng chữ ký **SSH (`ssh-keygen -Y verify`) hoặc GPG** của Chủ dự án. Sai lệch dù 1 byte lập tức đóng băng phiên chạy.

* **C01 — Bằng chứng bắt buộc:** Mọi tuyên bố hoàn thành phải có bằng chứng thực thi, nhật ký và mã băm SHA-256 gắn với phiên bản mã nguồn cụ thể.
* **C02 — Tự động hủy hiệu lực theo SHA:** Sửa 1 dòng code hoặc 1 tệp cấu hình làm lệch Git SHA lập tức chuyển bằng chứng vùng liên quan sang `STALE/INVALID`.
* **C03 — Chủ quyền nghiệp vụ (3 trạng thái tri thức):** Mọi mục trong SSOT bắt buộc gắn nhãn `FACT` (đã chốt), `ASSUMPTION` (giả định) hoặc `UNAPPROVED` (chưa duyệt). Gặp mục chưa duyệt hoặc mâu thuẫn tài liệu–code, AI bắt buộc dừng, báo cáo và chờ phán quyết con người.
* **C04 — Phân tách quyền lực:** Tác tử thi công tuyệt đối không có quyền tự nghiệm thu, tự sửa `acceptance_tests/` hay tự chuyển trạng thái FSM.
* **C05 — Kiểm định đối kháng mù (Blind Isolation):** Tác tử kiểm định không được đọc lịch sử hội thoại giải thích của tác tử viết code; chỉ đánh giá từ mã nguồn thực tế, SSOT và bằng chứng.
* **C06 — Bảo vệ Hiến pháp & Hàng rào:** Cấm tuyệt đối hành vi sửa `.prova/`, `.claude/settings.json`, `.agents/hooks.json`, hạ ngưỡng kiểm duyệt hoặc tự chạy lệnh mở khóa.
* **C07 — Phân vùng Brownfield (Control Zones):**
  * **Zone A (Frozen / Production Core):** Vùng đang chạy ổn định với dữ liệu thật — cấm AI sửa đổi tuyệt đối (chỉ đọc).
  * **Zone B (Shared / High-Impact):** Vùng dùng chung — chỉ được sửa khi có phê duyệt tường minh và chạy đủ bộ kiểm thử hồi quy liên phân hệ.
  * **Zone C (Active Scope):** Vùng thi công trong phạm vi `file_ownership` đã khóa ở Plan Gate.
* **C08 — An toàn dữ liệu & Migration:** Cấm lệnh SQL phá hủy dữ liệu; mọi thay đổi lược đồ DB phải vượt qua diễn tập nâng cấp DB 8 bước trên container tách biệt.
* **C09 — Cấm dữ liệu giả & Mock lậu:** Cấm cài cắm `return true`, mảng mẫu tĩnh để qua mặt giao diện hoặc dùng Mock thay thế DB thật tại tầng kiểm chứng `T3-LIVE`.
* **C10 — Bộ ngắt mạch kép (Dual Circuit Breaker):** Áp dụng 2 giới hạn cứng độc lập — **số lần lỗi kiểm thử liên tiếp** và **số lần bị Hook/Gate chặn**. Vượt bất kỳ ngưỡng nào lập tức khóa phiên và leo thang lên Chủ dự án.
* **C11 — Zero External Egress & Bàn giao độc lập:** Chế độ `FULL` chạy kiểm thử trong sandbox không có kết nối mạng đi ra ngoài (`ZERO_EXTERNAL_EGRESS`); sản phẩm bàn giao và bộ kiểm thử phải chạy độc lập không phụ thuộc runtime của PROVA.

*(Tầng 2 gồm **23 bộ tiêu chuẩn kỹ thuật** cụ thể hóa 11 thẻ Hiến pháp thành quy tắc kiểm tra tự động cho các nhóm: kiến trúc phân lớp, quản lý phụ thuộc, bảo mật xác thực/phân quyền, vệ sinh đầu vào, chống rò rỉ bí mật, thiết kế API/Schema, chuẩn migration DB, toàn vẹn giao dịch, chuẩn logging/telemetry, kiểm thử đơn vị/tích hợp/hồi quy/đột biến, chống dữ liệu giả, chuẩn UI/UX & design tokens, chuẩn Git commit/PR, chuẩn tài liệu SSOT và chuẩn xuất xưởng bàn giao.)*

### 4.4. Năm JSON Schema lõi & Hai chế độ triển khai (`LITE` / `FULL`)
* **5 Schema lõi:**
  1. `charter.schema.json`: Mục tiêu, 10 tiêu chí Pre-Flight, mức rủi ro (`LOW`/`MEDIUM`/`HIGH`), chế độ (`LITE`/`FULL`), đường cơ sở Baseline, tiêu chí dừng `stop_criteria`.
  2. `business_rules.schema.json`: Mã quy tắc (`BR-xxx`), mô tả, công thức/bất biến, trạng thái `FACT | ASSUMPTION | UNAPPROVED`, dấu vết phê duyệt.
  3. `plan.schema.json`: Đồ thị tác vụ DAG, `file_ownership`, vùng kiểm soát bị chạm, danh sách bài test hồi quy bảo vệ, tiêu chí nghiệm thu từng gói việc.
  4. `audit_report.schema.json`: Mã phiên kiểm toán mù, `diff_sha256`, danh sách phát hiện (`severity`: `CRITICAL|HIGH|MEDIUM|LOW`, `category`: `LOGIC|AUTHZ|SECURITY|DATA_RISK|FAKE_DATA|DRIFT`), phán quyết `PASS|BLOCK`.
  5. `evidence_bundle.schema.json`: `run_id`, `stage`, `prev_bundle_sha256`, `git_tree_sha`, `git_commit_sha`, `spec_sha256`, `acceptance_suite_sha256`, `sandbox_image_digest`, `egress_probe_status`, kết quả `T1/T2/T3-LIVE`, kết quả SAST/Mutation, `verdict`, và `bundle_sha256` (Canonical JSON đã sắp xếp khóa).
* **Chế độ `LITE`:** Giữ các chốt lõi chống ảo giác và phá code (`PreToolUse` Hook bảo vệ Zone A & `.prova/`, Dual Circuit Breaker, khóa đặc tả cơ bản, niêm phong bằng chứng `T1–T2` SHA-256, tách kiểm định độc lập) cho dự án nhỏ/MVP.
* **Chế độ `FULL`:** Bật trọn bộ hàng rào Enterprise — khóa Hiến pháp bằng chữ ký SSH/GPG, phân vùng Brownfield đầy đủ, kiểm chứng sống `T3-LIVE` trên DB container thật, diễn tập nâng cấp DB 8 bước, Blind Audit toàn phần, Diff-Scoped Mutation Testing, SAST offline (0 lỗi `CRITICAL`/`HIGH`), `ZERO_EXTERNAL_EGRESS` + Active Egress Probe và nhật ký kiểm toán hành vi đầy đủ.

---

## MỤC 5. BỐN CƠ CHẾ CƠ HỌC CƯỠNG CHẾ & ĐỘI HÌNH 8 TÁC TỬ

### 5.1. Truy vấn Bằng chứng 3 Tầng (`T1 → T2 → T3-LIVE`) & Hủy chọn lọc theo SHA
* **T1 — Tài liệu & SSOT:** Đối chiếu yêu cầu với `charter.json`, `business_rules.json` và `adr/`.
* **T2 — Mã nguồn, Bản đóng gói & Quét tĩnh:** Biên dịch/build thực tế, chạy linter, SAST offline (`Semgrep`/`Bandit`/`Ruff`), quét bí mật (`gitleaks`), và quét mẫu dữ liệu giả (`return true`, mảng cứng, hàm rỗng).
* **T3-LIVE — Kiểm chứng sống trên môi trường thật:** Chạy kiểm thử đầu–cuối trên **Database container thật**, cấm dùng Mock cho tầng dữ liệu; mọi đầu ra (`stdout`, `stderr`, exit code) được niêm phong SHA-256 gắn chặt `Git Commit SHA` và `git tree hash`.
* **Targeted SHA Invalidation:** Sửa 1 dòng code hoặc 1 tệp cấu hình lập tức chuyển trạng thái vùng bị chạm (và vùng phụ thuộc) sang `STALE`, ép kiểm chứng lại đúng chỗ vừa thay đổi.

### 5.2. Đội hình 8 Vai trò chuyên biệt & Kiểm định Đối kháng Mù (Blind Isolation)

| Nhóm | Vai trò (Số lượng) | Loại thực thi | Quyền hạn & Nhiệm vụ cốt lõi |
|---|---|---|---|
| **Định hướng** | **Kiến trúc sư trưởng** (1) | AI Agent (Model mạnh) | Thiết kế kiến trúc, ADR, chia phân hệ, khóa ranh giới giao diện và tiêu chuẩn UI/UX. |
| **Khảo cổ Brownfield** | **Kiểm toán khảo cổ** (1) | AI Agent (**100% chỉ đọc**) | Cấm tuyệt đối sửa code. Soi mã nguồn cũ tìm sai lệch tài liệu–code, công thức tính toán mâu thuẫn giữa các module và dữ liệu lịch sử bẩn. |
| **Điều phối** | **Điều phối viên / Orchestrator** (1) | **100% Code FSM (0 LLM)** | Quản lý trạng thái, tạo `git worktree` song song, kiểm soát `file_ownership`, chạy Validation/Authorization, quản lý Circuit Breaker. |
| **Thi công** | **Thợ xây / Builders** (1–3 song song) | AI Agent (Model tốc độ/cục bộ) | Triển khai code và unit test trên các nhánh độc lập; bị khóa cứng ngoài `Zone A`, `.prova/` và `acceptance_tests/`. |
| **Kiểm định đối kháng** | **Kiểm toán viên độc lập / Critics** (1–2) | AI Agent (Model mạnh, **phiên trắng**) | Bị chặn hoàn toàn lịch sử chat giải thích của Builders; chỉ nhận `business_rules.json` + `git diff` + chữ ký hàm/type liên quan + kết quả `T3-LIVE` để bắt lỗi logic, phân quyền, bảo mật, rủi ro dữ liệu và dữ liệu giả. |

### 5.3. Chặn trước ổ đĩa (`PreToolUse` Hook) & Bàn giao "0-Token"
* **Lifecycle Hooks đa nền tảng:** Chạy thống nhất trên **Google Antigravity**, **Claude Code**, **Codex** và **Git Hooks**. Chặn ngay trước khi chạm ổ đĩa mọi hành động vi phạm `Zone A`, chạm `.prova/`, sửa Hook, sửa `acceptance_tests/`, chạy lệnh SQL phá hủy hoặc lệnh `prova unlock`.
* **Bàn giao "0-Token" (`sha_index.json`):** Sang phiên làm việc mới (hoặc chuyển đổi qua lại giữa Antigravity và Claude Code), lệnh `prova status --0token` quét chỉ mục SHA trong tích tắc: mọi phần không đổi SHA được kế thừa 100% kết quả hợp lệ, chỉ nạp ngữ cảnh phần `STALE` hoặc tác vụ mới — tiết kiệm **40–60% tổng lượng token** và triệt tiêu Context Rot.

### 5.4. Diễn tập nâng cấp Database 8 bước (`prova db-drill`)
Áp dụng bắt buộc cho mọi migration trên dự án có dữ liệu thật (chạy trên container DB tách biệt):
1. Dựng bản sao schema/dữ liệu ẩn danh (shadow clone).
2. Quét dữ liệu lịch sử bẩn (`NULL` trái luật, trùng khóa, lệch định dạng/công thức) — **gặp lỗi lập tức kéo phanh trình Chủ dự án**.
3. Chạy migration thuận (forward).
4. Kiểm tra toàn vẹn ràng buộc (PK/FK/Unique/Check/Index).
5. Chạy bộ kiểm chứng sống `T3-LIVE`.
6. Chạy rollback ngược (down migration).
7. Đối chiếu cấu trúc và dữ liệu sau rollback khớp tuyệt đối trạng thái Bước 1.
8. Niêm phong toàn bộ log và mã băm vào `evidence_bundle.json`.

---

## MỤC 6. MÁY TRẠNG THÁI FSM, 3 CHẾ ĐỘ VẬN HÀNH & ĐỘNG CƠ KIỂM CHỨNG ZERO-TRUST

### 6.1. Luồng chuyển trạng thái FSM
`INIT` → `CHARTER_LOCKED` → `SPEC_LOCKED` → `PLAN_LOCKED` → `BUILDING` → `VERIFIED_LIVE` → `BLIND_AUDITED` → `MUTATION_PASSED` → `MERGED`
*(Cổng thoát ngoại lệ: `QUARANTINE` cô lập worktree lỗi giữ sạch nhánh chính; `ESCALATED` dừng chờ Chủ dự án phán quyết.)*

### 6.2. Ba chế độ vận hành toàn trình
1. **Greenfield (Xây dựng mới chuẩn Production Enterprise):** Từ ý tưởng → Charter (10 tiêu chí) → khóa quy tắc nghiệp vụ (`0` mục `UNAPPROVED`) → Plan Gate → phát triển, kiểm thử và nghiệm thu từng giai đoạn → **Export Gate (Vendor-Free Handover)** tách sạch mã nguồn, tài liệu kỹ thuật, sổ cái quy tắc nghiệp vụ và bộ kiểm thử chạy độc lập trên container sạch không chứa PROVA.
2. **Audit & Remediation (Kiểm toán, vá lỗi & nâng cấp Legacy):** Kiểm tra độc lập mã nguồn con người viết trước go-live hoặc nghiệm thu nhà thầu trên 4 miền (*Logic nghiệp vụ, Phân quyền, Bảo mật, Rủi ro dữ liệu*). Viết bài test tái hiện lỗi chứng minh chuỗi **Fail-to-Pass** (đỏ trên commit gốc, xanh trên nhánh sửa, không làm đỏ regression) và mở Pull Request kèm kiểm thử hồi quy chờ Chủ dự án duyệt Merge.
3. **Project Rescue (Giải cứu & Phục hồi dự án):** Dành cho dự án tồn đọng nợ kỹ thuật, tài liệu lệch code, sửa dễ vỡ hoặc **dự án viết bằng phương pháp con người điều phối Multi-Agent bị rối/vỡ kiến trúc**. Khởi đầu bằng `ARCHAEOLOGY_RO` lập bản đồ sai lệch tài liệu–code (*Doc-vs-Code Drift*), sinh bộ **Characterization Tests (Regression Shield)** khóa cứng hành vi đang chạy, gắn `Zone A` bảo vệ lõi sống, rồi xử lý từng lát cắt nhỏ có kiểm soát.

### 6.3. Mutation Testing, 7 Stack Packs, Zero External Egress & Chuẩn đích
* **Diff-Scoped Mutation Testing:** Chỉ tiêm đột biến (`mutmut`, `Stryker`, `cargo-mutants`) vào đúng các dòng mã thay đổi trong `git diff` (ngưỡng `FULL` đề xuất $\ge 85\%$ toàn cục và $100\%$ nhánh lõi).
* **7 Stack Packs ngoại tuyến:** Cấu trúc plugin YAML chuẩn hóa công cụ build, linter, SAST offline, test runner `T3-LIVE` và mutation runner theo từng ngăn xếp công nghệ.
* **Zero External Egress (Phòng thủ 3 lớp):**
  1. Container thực thi chạy `--network=none --read-only --cap-drop=ALL --security-opt=no-new-privileges`, ghi tạm qua `tmpfs`, ghim image bằng `image@sha256:...`.
  2. Kho phụ thuộc ngoại tuyến mount read-only; Local LLM chỉ giao tiếp qua `127.0.0.1` hoặc Unix socket; chặn egress ở mức firewall.
  3. **Active Egress Probe:** Trước phiên kiểm chứng, tự thử DNS lookup và mở TCP ra ngoài từ sandbox mẫu; nếu không bị từ chối tức thì lập tức hủy phiên (fail-closed).
* **Chuẩn đích kiểm chứng v1.0 (tham chiếu GADAZ v1.5.0):** `100%` Unit Tests PASS (mốc `297/297`), `100%` Acceptance Tests PASS (mốc `90/90`), `5/5` Schema PASS, `7/7` Stack Packs PASS, `100%` Mutation Tests mục tiêu bị phát hiện & vô hiệu hóa (`6/6` mẫu lõi), `ZERO_EXTERNAL_EGRESS`, `0` lỗi bảo mật `CRITICAL`/`HIGH`.

---

## MỤC 7. RÀNG BUỘC WINDOWS, LỘ TRÌNH 4 CHẶNG & QUY TẮC TƯƠNG THÍCH TIẾN

### 7.1. Ràng buộc kỹ thuật bắt buộc trên Windows
1. **Chuẩn hóa đường dẫn chống lách luật:** Mọi đường dẫn đầu vào phải qua `Path.resolve(strict=False)` + `os.path.normcase`, tự chuyển đổi cả đường dẫn MSYS2/Git Bash (`/c/...` → `C:\...`) lẫn `file:///` URI trước khi so khớp `Zone A` và `IMMUTABLE_PATHS`.
2. **Cố định đường dẫn `python.exe` trong Hook:** `.claude/settings.json` và `.agents/hooks.json` ghi đường dẫn tuyệt đối của `python.exe` (dùng dấu `/`) để chạy ổn định trên PowerShell, `cmd.exe` và Git Bash.
3. **Tương thích cả 2 công cụ:** `prova guard` hỗ trợ chuẩn hóa payload đầu vào/đầu ra cho cả `--client claude` và `--client antigravity` (có cờ `antigravity_pass_decision`: `"allow"` hoặc `"empty"` và biến môi trường `PROVA_DEBUG_STDIN=1` để kiểm tra payload sống).
4. **Tách Workspace phát triển và thử nghiệm:** Mã nguồn PROVA đặt tại `C:\Tools\prova` (cài dạng `pip install -e .`), tuyệt đối không chạy `prova init` tại đây; mọi kiểm thử sống chạy tại workspace riêng `C:\Tools\prova-sandbox`.

### 7.2. Lộ trình triển khai 4 Chặng (Chậm & Chắc)

| Chặng | Phiên bản | Phạm vi bàn giao cốt lõi | Tiêu chí nghiệm thu để mở chặng sau |
|---|---|---|---|
| **Chặng 1** | `v0.1` | `prova` CLI (`init`, `guard`, `status`, `unlock`), chuẩn hóa đường dẫn Windows, khóa cứng `Zone A` & `.prova/`, chặn lệnh shell nguy hiểm, Circuit Breaker, Hook `PreToolUse` cho cả Claude Code và Antigravity (chỉ dùng Python stdlib). | 3 tiêu chí nghiệm thu PASS trên cả `tests/verify_step1.py` và kiểm thử sống trên Antigravity + Claude Code. |
| **Chặng 2** | `v0.2` | `prova seal` & `prova verify`, chuỗi bằng chứng Canonical SHA-256 gắn `git tree`, Tự động hủy chọn lọc (`sha_index.json` — bàn giao 0-Token), kiểm chứng `T1–T2–T3-LIVE` và 1–2 Stack Packs đầu tiên. | Sửa 1 dòng code làm bằng chứng tự chuyển `STALE`; chạy thành công test thật trên DB container không Mock. |
| **Chặng 3** | `v0.3` | 5 JSON Schema đầy đủ, khóa Hiến pháp SHA-256 + xác minh chữ ký SSH, máy trạng thái FSM + cổng `FACT/ASSUMPTION/UNAPPROVED`, `prova db-drill` (8 bước), Sandbox Zero-Egress + Active Egress Probe. | Sửa 1 byte Hiến pháp bị khóa phiên tức thì; FSM chặn chuyển trạng thái khi còn mục `UNAPPROVED`. |
| **Chặng 4** | `v0.4 → v1.0` | Phiên Blind Audit cách ly hoàn toàn, Diff-Scoped Mutation Testing, 3 chế độ (Greenfield / Audit & Remediation / Project Rescue), Drift Detection, Telemetry + Golden Eval, Export Gate độc lập; dùng chính `v0.4` tự kiểm toán và tái cấu trúc thành `v1.0` tinh gọn. | Vận hành thực tế trọn vẹn ít nhất 1 dự án mẫu ở chế độ `FULL` và xuất xưởng gói bàn giao chạy độc lập. |

### 7.3. Ba quy tắc tương thích tiến bắt buộc ngay từ Chặng 1 (`v0.1`)
1. Mọi tệp JSON do PROVA sinh ra (`zones.json`, `state.json`) bắt buộc có trường `"schema_version"`.
2. `audit_trail.jsonl` luôn ghi dạng Append-Only JSONL với dấu thời gian UTC ISO-8601 (`YYYY-MM-DDTHH:MM:SSZ`) để Chặng 2 băm nối chuỗi mà không đổi định dạng.
3. `guard.py` hoạt động không lưu trạng thái trong RAM (stateless per call: đọc đĩa → đánh giá → ghi đĩa → trả JSON) để dùng chéo an toàn giữa nhiều tiến trình IDE và Git Hooks cùng lúc.