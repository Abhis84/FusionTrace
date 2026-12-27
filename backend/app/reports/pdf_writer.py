"""Dependency-free, standards-compliant PDF 1.4 document writer for forensic reports."""
from __future__ import annotations

import importlib.util
import textwrap


def has_reportlab() -> bool:
    return importlib.util.find_spec("reportlab") is not None


def _pdf_escape(text: str) -> str:
    # Keep printable Latin-1/ASCII so standard Type1 Helvetica renders cleanly in all viewers.
    safe = text.encode("latin-1", errors="replace").decode("latin-1")
    return safe.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


class SimplePDFDocument:
    """Multi-page A4 PDF 1.4 generator with cover banner, sections, bullets, and xref table."""

    PAGE_W = 595
    PAGE_H = 842
    MARGIN = 48
    BODY_WIDTH_CHARS = 92

    def __init__(self, doc_title: str) -> None:
        self.doc_title = doc_title
        self._pages: list[list[str]] = []
        self._y = self.PAGE_H - self.MARGIN
        self._new_page(cover=True)

    def _new_page(self, cover: bool = False) -> None:
        cmds: list[str] = []
        if cover:
            # Dark navy forensic cover banner
            cmds.append("0.06 0.11 0.18 rg")
            cmds.append(f"0 {self.PAGE_H - 180} {self.PAGE_W} 180 re f")
            # Cyan accent line
            cmds.append("0.24 0.82 0.82 rg")
            cmds.append(f"0 {self.PAGE_H - 184} {self.PAGE_W} 4 re f")
            cmds.append("1 1 1 rg")
            cmds.append(f"BT /F2 22 Tf {self.MARGIN} {self.PAGE_H - 78} Td ({_pdf_escape('FUSIONTRACE')}) Tj ET")
            cmds.append("0.72 0.86 0.92 rg")
            cmds.append(f"BT /F1 11 Tf {self.MARGIN} {self.PAGE_H - 102} Td ({_pdf_escape('DIGITAL FORENSIC INVESTIGATION REPORT')}) Tj ET")
            cmds.append("1 1 1 rg")
            cmds.append(f"BT /F2 15 Tf {self.MARGIN} {self.PAGE_H - 144} Td ({_pdf_escape(self.doc_title[:68])}) Tj ET")
            self._y = self.PAGE_H - 220
        else:
            # Running header bar
            cmds.append("0.08 0.14 0.22 rg")
            cmds.append(f"0 {self.PAGE_H - 36} {self.PAGE_W} 36 re f")
            cmds.append("0.88 0.93 0.97 rg")
            cmds.append(f"BT /F2 9 Tf {self.MARGIN} {self.PAGE_H - 22} Td ({_pdf_escape('FUSIONTRACE FORENSIC REPORT')}) Tj ET")
            self._y = self.PAGE_H - 64
        self._pages.append(cmds)

    def _ensure_space(self, needed: int = 20) -> None:
        if self._y - needed < self.MARGIN + 24:
            self._new_page(cover=False)

    def add_section(self, title: str) -> None:
        self._ensure_space(44)
        self._y -= 10
        cmds = self._pages[-1]
        cmds.append("0.92 0.95 0.98 rg")
        cmds.append(f"{self.MARGIN} {self._y - 4} {self.PAGE_W - 2 * self.MARGIN} 20 re f")
        cmds.append("0.07 0.24 0.34 rg")
        cmds.append(f"{self.MARGIN} {self._y - 4} 4 20 re f")
        cmds.append("0.06 0.11 0.18 rg")
        cmds.append(f"BT /F2 11 Tf {self.MARGIN + 10} {self._y + 2} Td ({_pdf_escape(title[:82])}) Tj ET")
        self._y -= 24

    def add_paragraph(self, text: str, font_size: int = 9, bold: bool = False) -> None:
        width = int(self.BODY_WIDTH_CHARS * (9 / max(font_size, 7)))
        font = "/F2" if bold else "/F1"
        line_h = font_size + 4
        for raw_line in text.splitlines() or [""]:
            wrapped = textwrap.wrap(raw_line, width=width) or [""]
            for line in wrapped:
                self._ensure_space(line_h + 2)
                cmds = self._pages[-1]
                cmds.append("0.10 0.14 0.20 rg")
                cmds.append(f"BT {font} {font_size} Tf {self.MARGIN} {self._y} Td ({_pdf_escape(line)}) Tj ET")
                self._y -= line_h
        self._y -= 3

    def add_kv(self, key: str, value: str) -> None:
        self.add_paragraph(f"{key}: {value}", font_size=9, bold=False)

    def add_bullet(self, text: str) -> None:
        self.add_paragraph(f"- {text}", font_size=8.5, bold=False)

    def build_bytes(self) -> bytes:
        total = len(self._pages)
        # Stamp page numbers onto every page.
        for idx, cmds in enumerate(self._pages, start=1):
            cmds.append("0.45 0.50 0.56 rg")
            cmds.append(f"BT /F1 8 Tf {self.MARGIN} 20 Td ({_pdf_escape(f'FusionTrace — Confidential Forensic Output · Page {idx} of {total}')}) Tj ET")

        objects: list[bytes] = []
        # 1: Catalog, 2: Pages, 3: F1 Helvetica, 4: F2 Helvetica-Bold
        objects.append(b"<< /Type /Catalog /Pages 2 0 R >>")
        page_obj_nums = [5 + i * 2 for i in range(total)]
        kids = " ".join(f"{n} 0 R" for n in page_obj_nums).encode("ascii")
        objects.append(b"<< /Type /Pages /Kids [" + kids + f"] /Count {total} >>".encode("ascii"))
        objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
        objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>")

        for i, cmds in enumerate(self._pages):
            stream_data = ("\n".join(cmds) + "\n").encode("latin-1", errors="replace")
            content_obj_num = 6 + i * 2
            page_dict = (
                f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {self.PAGE_W} {self.PAGE_H}] "
                f"/Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents {content_obj_num} 0 R >>"
            ).encode("ascii")
            stream_obj = (
                f"<< /Length {len(stream_data)} >>\nstream\n".encode("ascii")
                + stream_data
                + b"endstream"
            )
            objects.append(page_dict)
            objects.append(stream_obj)

        out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offsets: list[int] = [0]
        for idx, body in enumerate(objects, start=1):
            offsets.append(len(out))
            out.extend(f"{idx} 0 obj\n".encode("ascii"))
            out.extend(body)
            out.extend(b"\nendobj\n")

        xref_pos = len(out)
        out.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
        out.extend(b"0000000000 65535 f \n")
        for off in offsets[1:]:
            out.extend(f"{off:010d} 00000 n \n".encode("ascii"))
        out.extend(
            f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii")
        )
        return bytes(out)
