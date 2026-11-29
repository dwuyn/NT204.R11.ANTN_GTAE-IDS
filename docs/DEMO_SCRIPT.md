# Kịch bản quay video demo (6-8 phút)

**Mục tiêu:** chứng minh hệ thống GTAE-IDS chạy thật trên dữ liệu CIC-IDS2017, chỉ ra đúng
các con số trong báo cáo, và giải thích ngắn gọn vì sao con số 99% của paper là artifact.
Không cần phần cứng đặc biệt.

## 0. Quay gì?

Video cần có 4 phần:

1. **Giới thiệu 30-45 giây:** repo, báo cáo PDF, nhóm, mục tiêu.
2. **Demo hệ thống paper:** GTAE encoder + 4 detector + bỏ phiếu trên graph thật.
3. **Kiểm chứng số liệu:** test, audit artefact, đối chiếu 168 con số.
4. **Kết luận:** kết quả tái hiện, artifact hướng, hạn chế.

Nếu thời lượng cho phép, thêm 60-90 giây demo P1 early-exit.

## 1. Trước khi quay

```bash
cd /home/dwyn/Documents/proj/ids-proj
source .venv/bin/activate

# Artefact bắt buộc
ls data/graphs/T_fixed/p8/test.npz
ls experiments/T/p8/seed0/model.pt
```

- Terminal: font 16-18 pt, cửa sổ 1920x1080, theme tối.
- Đóng chat/notification; xoá terminal history nếu có thông tin riêng.
- Micro test 5 giây; quay thử 10 giây rồi nghe lại.
- Chạy thử trước 2 lần để cache Python/OS, video không bị khựng.

## 2. Kịch bản chi tiết

### Cảnh 1 — Giới thiệu (0:00-0:45)

Mở `reports/GTAE-IDS_Nhom8_BaoCao_LaTeX.pdf` trang bìa + mục lục.

Lời nói:

> "Nhóm 8 tái hiện GTAE-IDS trên CIC-IDS2017. Báo cáo gồm tái hiện pipeline, đối chiếu mã
> nguồn tác giả, so sánh với baseline và hai đề xuất cải tiến. Video này demo hệ thống chạy
> thật và các con số trong báo cáo."

### Cảnh 2 — Hệ thống paper chạy thật (0:45-3:00)

Chạy:

```bash
PYTHONPATH=. .venv/bin/python demo/run_paper_demo.py --samples 10
```

Mất khoảng 12-15 giây. Trong lúc chờ, nói:

> "Đây là graph test thật của CIC-IDS2017, 30.907 cạnh. Hệ thống load GTAE đã train, mã hoá
> cạnh thành embedding, fit 4 detector trên benign, rồi bỏ phiếu."

Khi bảng hiện ra, chỉ vào:

- cột `truth` / `attack`: nhãn thật và loại tấn công;
- 4 cột score: IForest, OCSVM, HBOS, INNE;
- `vote` và `decision`: 2/4 trở lên thì ALERT.

Nói thêm:

> "Mẫu 10 flow chỉ để minh hoạ; số chuẩn 3 seed nằm trong báo cáo. Ở p=8, M1 đạt 4,18% TPR
> tại 2,79% FPR; tại FPR 6,56% là 11,54%. Không có cấu hình sạch nào đạt 99%."

### Cảnh 3 — Kiểm chứng số liệu (3:00-4:30)

Chạy lần lượt:

```bash
pytest -q
python scripts/verify_report_numbers.py
python scripts/audit_artifacts.py
```

Kết quả mong đợi:

```
133 passed
OK: 168 report-number checks passed
428/428 checks passed
```

Nói:

> "133 test, 168 con số trong báo cáo khớp CSV, 428 kiểm tra artefact. Mọi bảng số đều sinh
> từ results/*.csv, không có số nhập tay."

### Cảnh 4 — P1 early-exit (tuỳ chọn, 4:30-6:00)

```bash
./demo/run_demo.sh
```

Khoảng 37 giây, 40 flow. Chỉ vào:

- cột `Exit At`: flow attack có thể dừng ở p=2, 4, 6;
- summary: TPR/FPR empirical, APD, early-exit rate.

Nói:

> "P1 dùng conformal + Bonferroni để kiểm soát FPR và dừng sớm. Trên 40 flow, TPR 10%, FPR
> 5%, APD 7,8 gói. Đây là demo nhỏ; số chuẩn là 8,95% TPR @ 3,64% FPR ở alpha=0,05."

### Cảnh 5 — Artifact và kết luận (6:00-7:00)

Mở PDF trang 9 (artifact hướng) hoặc `results/direction_leak_votes.csv`.

Nói:

> "Con số 99,04% chỉ tái lập được khi tạo lại lỗi mã hoá hướng: benign bị dồn nửa sau, attack
> giữ fwd/bwd. Một luật 1 bit đạt 100% TPR, 0% FPR. Cài đặt đúng dừng ở 3,25-20,34% tại FPR
> 6,56%. Đây là kết luận chính của đồ án."

Kết thúc: cảm ơn, nhắc link repo.

## 3. Quay bằng gì?

### Cách 1 — OBS Studio (khuyến nghị)

- Scene: Display Capture 1920x1080 + Audio Input.
- Output: MP4, 30 fps, 1080p; hoặc 720p nếu máy yếu.
- Quay từng cảnh, cắt ghép bằng CapCut/Shotcut; chèn tiêu đề cảnh nếu muốn.

### Cách 2 — ffmpeg (không cần cài OBS)

```bash
ffmpeg -f x11grab -video_size 1920x1080 -framerate 30 -i :0.0 \
       -f pulse -i default -c:v libx264 -preset ultrafast -c:a aac demo.mp4
```

Dừng bằng `q`. Nếu không có mic: bỏ `-f pulse -i default -c:a aac`.

### Cách 3 — chỉ terminal

```bash
asciinema rec demo.cast
```

Phù hợp nếu không cần mic/hình; có thể chèn voice sau.

## 4. Nếu bị hỏi "testbed phần cứng"

Repo **không có testbed phần cứng**; pipeline là offline/stream replay từ pcap, không phải
live traffic. Trả lời trung thực:

> "Nhóm demo trên máy cục bộ bằng replay pcap CIC-IDS2017, không có testbed vật lý. Nếu có
> máy thứ hai, chạy cùng repo trên máy đó để mô phỏng triển khai; nhưng đây vẫn là replay,
> không phải traffic live."

Đừng nói "chạy trên phần cứng thật/live" nếu chỉ replay pcap.

## 5. Sau khi quay

1. Xuất MP4 1080p, kiểm tra âm thanh/hình.
2. Upload YouTube **Unlisted** hoặc Google Drive (quyền "Anyone with the link").
3. Copy link, dán vào README/báo cáo/slide.
4. Kiểm tra link trong tab ẩn danh.
5. Lưu ý: video không chứa token, mật khẩu, thông tin cá nhân.

## 6. Checklist nộp

- [ ] Báo cáo PDF: `reports/GTAE-IDS_Nhom8_BaoCao_LaTeX.pdf` (48 trang).
- [ ] Slide: `reports/slides.pptx`/`slides.pdf` nếu có.
- [ ] Link video demo (YouTube unlisted/Drive).
- [ ] Source code + config: repo GitHub (public) hoặc file zip.
- [ ] Video dài 5-8 phút, có tiếng, thấy rõ terminal và kết quả.
