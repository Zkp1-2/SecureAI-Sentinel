# SecureAI Sentinel v3.3.0

## Chạy trên Windows

Giải nén, mở Docker Desktop và mở PowerShell trong thư mục chứa docker-compose.yml.

```powershell
if (!(Test-Path .env)) { Copy-Item .env.example .env }
docker compose up --build
```

Mở http://127.0.0.1:5173 và chọn **Trivy JSON**, sau đó **Run Multi-Agent Analysis**. Hoặc dùng **Analyze File** với samples/trivy_sample.json. Dữ liệu mẫu là giả lập. Dừng bằng Ctrl+C. Cấu hình mặc định lưu SQLite trong container. Xuất kết quả trước khi xóa hoặc tạo lại container.

Nếu nâng cấp từ bản cũ, bỏ dòng KNOWLEDGE_BASE_DIR=backend/data/knowledge_base trong .env để dùng đường dẫn tự động. Không đưa .env hoặc dữ liệu thật lên GitHub.

## Cách đọc bảng CVE

- Offline là mặc định. Chọn Online CVE review trước khi phân tích để gửi tối đa 50 mã CVE duy nhất đầu tiên tới FIRST EPSS và tải danh mục CISA KEV từ GitHub. Cache KEV theo giờ UTC trong tiến trình. Không gửi văn bản báo cáo qua hai truy vấn này. Tùy chọn LLM hoạt động riêng và có thể gửi nội dung đến nhà cung cấp đã cấu hình.
- Urgent khi có trong KEV. Elevated khi EPSS từ 10% trở lên và chưa có xác nhận KEV dương tính. Verify khi còn thiếu dữ liệu. Standard khi không có trong danh mục đã tải và EPSS dưới 10%. Đây là quy tắc minh họa của dự án. Kiểm tra ngày nguồn, phiên bản và mức phơi nhiễm trước khi quyết định.
- Bảng chỉ phản ánh mã được nhắc tới trong văn bản đã phân tích. Không tự xác nhận tài sản bị ảnh hưởng. Điểm rủi ro và SLA của toàn báo cáo giữ nguyên. Xem metadata.intelligence trong JSON và bảng trong Markdown.
- API: POST /api/analyze dùng trường JSON online_intel. POST /api/analyze-file dùng query online_intel=true. Mặc định false. Để thử offline, giữ cả hai tùy chọn LLM và online ở trạng thái tắt.
- Tìm kiếm nội bộ kết hợp TF-IDF, BM25 và ưu tiên cụm từ trong tiêu đề. LLM chỉ bổ sung gợi ý dạng văn bản. Findings, bằng chứng và điểm rủi ro do bộ quy tắc quyết định. Luôn kiểm tra gợi ý trước khi sử dụng.

## Kiểm thử

Dùng Python 3.11 trong môi trường ảo và Node 22.12+ hoặc 24. Xem README.md để chạy thủ công.

```powershell
cd backend
python -m pip install -r requirements-test.txt
python -m unittest discover -s tests
python run_benchmark.py
cd ../frontend
npm ci
npm run build
```

Đã thử trên môi trường Python có sẵn, Node 24, Chromium và dữ liệu API mô phỏng. Chưa xác nhận truy vấn trực tiếp thành công, Docker hoặc LLM thật. Benchmark cũ chỉ đo phân loại và mức độ nghiêm trọng, chưa đánh giá chất lượng xếp hạng CVE. Bản này dùng cục bộ. Giữ cổng localhost và không công khai dịch vụ.
