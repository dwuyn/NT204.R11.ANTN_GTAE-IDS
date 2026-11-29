# Kịch bản quay demo (5-7 phút)

**Mục tiêu:** chứng minh pipeline chạy thật, P1 early-exit hoạt động, và các con số trong
báo cáo khớp artefact. Không cần chạy lại training.

## 0. Chuẩn bị trước khi quay

```bash
cd /home/dwyn/Documents/proj/ids-proj
source .venv/bin/activate

# Artefact bắt buộc (đã có trên máy này):
ls data/graphs/T_fixed/p8/test.npz
ls experiments/T/p8/seed0/model.pt
```

- Terminal: font 16-18 pt, theme sáng/tối tùy ý, cửa sổ 1920×1080 hoặc 1600×900.
- Đóng thông báo, tắt tiếng máy; micro test 5 giây.
- Nếu quay toàn màn hình bằng ffmpeg:

```bash
ffmpeg -f x11grab -video_size 1920x1080 -framerate 30 -i :0.0 \
       -f pulse -i default -c:v libx264 -preset ultrafast -c:a aac demo.mp4
```

- Nếu chỉ cần terminal: `asciinema rec demo.cast` (nhẹ, không có tiếng).

## 1. Mở đầu (20 giây)

Màn hình: mở `reports/GTAE-IDS_Nhom8_BaoCao.pdf` trang bìa + mục lục.

Lời nói gợi ý:

> "Đồ án tái hiện GTAE-IDS trên CIC-IDS2017. Đóng góp chính: tái hiện đúng pipeline, truy vết
> vì sao 99% của paper không tái lập được bằng cài đặt đúng, và đo hai cải tiến A/B."

## 2. Kiểm chứng nhanh (60-90 giây)

Chạy:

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

Nói: "133 test, 168 số trong báo cáo khớp CSV, 428 kiểm tra artefact."

## 3. Demo P1 early-exit (2-3 phút)

Chạy:

```bash
./demo/run_demo.sh
# hoặc chạy trực tiếp:
PYTHONPATH=. .venv/bin/python demo/run_demo.py --samples 40 --alpha 0.05 --seed 0
```

Cần chỉ vào màn hình:

1. Dòng cấu hình: `alpha = 0.05`, `method = bonferroni`, `samples = 40`.
2. Các dòng `p = 2..8`: mã hoá + calibration sẵn sàng.
3. Bảng flow: `ALERT`/`NORMAL`, `Exit At` (p=2..8), p-value; giải thích flow attack có thể
   dừng sớm ở p=2-6.
4. Summary: TPR/FPR empirical, APD attack, early-exit rate.
5. Ghi chú cuối: "demo nhỏ; số canonical 3 seed là Bonferroni α=0,05: TPR 8,95%, FPR 3,64%
   (`reports/P1.md`)."

Lưu ý khi nói: FPR trên 20 benign chỉ là 1-2 flow, nên dao động mạnh; đừng đọc như số cuối.

## 4. Kết quả chính (90 giây)

Mở PDF:

- Trang 4-6: protocol `T`, M1 4,18% @ 2,79%, AUROC 0,594; P_paper 3,25% @ 6,56%.
- Trang 9: artifact hướng — 99,22% @ 6,66% chỉ khi tái tạo lỗi; nói rõ đây là kết luận
  trung tâm.
- Trang 13-16: A2/B2, A+B, P4a (nút = IP thất bại).
- Trang 22-24: checklist 4 yêu cầu.

## 5. Kết thúc (30 giây)

Nhấn mạnh:

- Không có bịa số: mọi bảng sinh từ `results/*.csv`, kiểm bằng `verify_report_numbers.py`.
- Hạn chế đã ghi: `.pkl` tác giả không công khai; P4b không chạy theo cổng; HBOS khác phiên
  bản pyod; 99% chỉ tái lập với artifact.

## Thời lượng gợi ý

| Phần | Thời gian |
|---|---:|
| Mở đầu | 0:20 |
| Kiểm chứng | 1:00-1:30 |
| Demo P1 | 2:00-3:00 |
| Kết quả/PDF | 1:30 |
| Kết thúc | 0:30 |
| **Tổng** | **5:30-6:30** |

## Phương án dự phòng

- Nếu `experiments/T` hoặc `T_fixed` thiếu: **không chạy** demo; chuyển sang trình bày PDF và
  `results/P1_summary.csv`. Nói rõ demo cần artefact cục bộ.
- Nếu terminal quá dài: dùng `--samples 20` để bảng ngắn hơn, nhưng FPR/TPR sẽ rất nhiễu.
- Nếu `--method fisher`: FPR sẽ cao (13,57-22,96% tùy α) — chỉ dùng để minh hoạ "Fisher không
  kiểm soát FPR", đừng dùng làm kết quả chính.
