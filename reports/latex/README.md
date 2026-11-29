# Báo cáo LaTeX

Báo cáo nộp dạng LaTeX, dựa trên template SVUIT `specialized-project` (thư mục
`specialized-project/` của https://github.com/SVUIT/report-templates).

## Cấu trúc

- `main.tex` - preamble, bìa, mục lục, danh sách hình/bảng, các chương.
- `project.cls` - class của template.
- `ref.bib` - tài liệu tham khảo (biblatex backend=bibtex).
- `chapters/` - tóm tắt, giới thiệu, cơ sở lý thuyết, phương pháp, tái hiện, kết quả,
  đối chiếu, so sánh, đề xuất, kết luận, phụ lục.
- `../GTAE-IDS_Nhom8_BaoCao_LaTeX.pdf` - bản PDF đã build (50 trang).

## Build

```bash
cd reports/latex
pdflatex main.tex
bibtex main
pdflatex main.tex
pdflatex main.tex
```

Hoặc `latexmk -pdf main.tex`.

Yêu cầu: TeX Live với `pdflatex`, `biblatex`, `vntex` (gói tiếng Việt), `pgfplots`,
`booktabs`, `tabularx`. Không cần `biber`.

## Lưu ý trước khi nộp

- Trang bìa đang để `GIẢNG VIÊN HƯỚNG DẪN` / `HỌ VÀ TÊN GIẢNG VIÊN`; điền tên giảng viên
  vào `main.tex` nếu cần.
- Nội dung số liệu bám theo `reports/report.md` và `results/*.csv`; nếu sửa số, chạy
  `python scripts/verify_report_numbers.py` trước khi build lại.
