"""PDF reports: a two-page board report and a full engineering report."""
from __future__ import annotations

import datetime as dt
import io
from pathlib import Path
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (BaseDocTemplate, Flowable, Frame, KeepInFrame, KeepTogether, PageBreak, PageTemplate, Paragraph,
                                Preformatted, Spacer, Table, TableStyle)

from . import cbom, plan, risk

FONTS = Path(__file__).parent / "assets" / "fonts"
INK = colors.HexColor("#141311")
MUTED = colors.HexColor("#6F6A60")
LINE = colors.HexColor("#E8E0D3")
SOFT = colors.HexColor("#F3E9DC")
JADE = colors.HexColor("#2C6C44")
JADE_SOFT = colors.HexColor("#E4EFE5")
RED = colors.HexColor("#B23A26")
AMBER = colors.HexColor("#C77C02")
SEV_COL = {"critical": RED, "high": colors.HexColor("#C8643B"), "medium": AMBER, "low": colors.HexColor("#6B7B74"), "info": JADE}

_registered = False


def _fonts():
    global _registered
    if _registered:
        return
    for name, file in [("Manrope", "Manrope-Regular.ttf"), ("Manrope-SemiBold", "Manrope-SemiBold.ttf"),
                       ("Manrope-ExtraBold", "Manrope-ExtraBold.ttf"), ("PlexMono", "IBMPlexMono-Regular.ttf"),
                       ("PlexMono-SemiBold", "IBMPlexMono-SemiBold.ttf")]:
        pdfmetrics.registerFont(TTFont(name, str(FONTS / file)))
    pdfmetrics.registerFontFamily("Manrope", normal="Manrope", bold="Manrope-SemiBold", italic="Manrope", boldItalic="Manrope-SemiBold")
    _registered = True


def _styles():
    _fonts()
    base = ParagraphStyle("base", fontName="Manrope", fontSize=9.5, leading=14, textColor=INK, alignment=TA_LEFT)
    return {
        "base": base,
        "small": ParagraphStyle("small", parent=base, fontSize=8, leading=11, textColor=MUTED),
        "eyebrow": ParagraphStyle("eyebrow", parent=base, fontName="Manrope-SemiBold", fontSize=8, leading=10, textColor=JADE),
        "h1": ParagraphStyle("h1", parent=base, fontName="Manrope-ExtraBold", fontSize=22, leading=27),
        "h2": ParagraphStyle("h2", parent=base, fontName="Manrope-ExtraBold", fontSize=13, leading=17, spaceBefore=8, spaceAfter=4),
        "h3": ParagraphStyle("h3", parent=base, fontName="Manrope-SemiBold", fontSize=10.5, leading=14, spaceBefore=4),
        "mono": ParagraphStyle("mono", parent=base, fontName="PlexMono", fontSize=8, leading=10.5),
        "monosmall": ParagraphStyle("monosmall", parent=base, fontName="PlexMono", fontSize=7, leading=9, textColor=INK),
        "big": ParagraphStyle("big", parent=base, fontName="PlexMono-SemiBold", fontSize=40, leading=44),
        "cell": ParagraphStyle("cell", parent=base, fontSize=8.5, leading=11.5),
        "cellmono": ParagraphStyle("cellmono", parent=base, fontName="PlexMono", fontSize=7.5, leading=10),
    }


def _p(text, style):
    return Paragraph(escape(str(text)), style)


def _frame_page(title: str):
    def draw(canvas, doc):
        canvas.saveState()
        w, h = A4
        _facet(canvas, 18 * mm, h - 15.2 * mm, 11)
        canvas.setFont("Manrope-ExtraBold", 10)
        canvas.setFillColor(INK)
        canvas.drawString(18 * mm + 15, h - 13.6 * mm, "Jade")
        canvas.setFillColor(MUTED)
        canvas.setFont("Manrope", 8)
        canvas.drawRightString(w - 18 * mm, h - 13.2 * mm, title)
        canvas.setStrokeColor(LINE)
        canvas.line(18 * mm, 14 * mm, w - 18 * mm, 14 * mm)
        canvas.drawString(18 * mm, 9.5 * mm, "Jade gives readiness assessment and guidance only.")
        canvas.drawRightString(w - 18 * mm, 9.5 * mm, f"Fahrenheit Research  ·  Page {doc.page}")
        canvas.restoreState()
    return draw


def _doc(buf, title):
    doc = BaseDocTemplate(buf, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=20 * mm, bottomMargin=18 * mm,
                          title=f"Jade {title.lower()}", author="Jade", creator="Jade", subject="Post-quantum readiness assessment")
    frame = Frame(doc.leftMargin, doc.bottomMargin, doc.width, doc.height, id="f", leftPadding=0, rightPadding=0, topPadding=0, bottomPadding=0)
    doc.addPageTemplates([PageTemplate(id="p", frames=[frame], onPage=_frame_page(title))])
    return doc


def _table(rows, widths, header=True, zebra=True):
    t = Table(rows, colWidths=widths, repeatRows=1 if header else 0)
    style = [
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LINEBELOW", (0, 0), (-1, -1), 0.5, LINE),
        ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ("LEFTPADDING", (0, 0), (-1, -1), 4), ("RIGHTPADDING", (0, 0), (-1, -1), 4),
    ]
    if header:
        style += [("BACKGROUND", (0, 0), (-1, 0), SOFT), ("FONTNAME", (0, 0), (-1, 0), "Manrope-SemiBold")]
    t.setStyle(TableStyle(style))
    return t


def _sev(sev, st):
    col = SEV_COL.get(sev, MUTED).hexval()[2:]
    return Paragraph(f'<font color="#{col}"><b>{sev.capitalize()}</b></font>', st["cell"])


def _site_readiness(r: dict, site: dict | None) -> dict:
    """A website scan is graded on its TLS checks; the report must show the same grade and score as the console."""
    if not site or not site.get("grade"):
        return r
    return {**r, "grade": str(site["grade"]), "score": int(site.get("score") or 0), "label": "WEBSITE SCORE"}


def _source_line(project: dict, repo: dict | None, site: dict | None) -> str:
    if site:
        return f"Website: https://{site.get('domain')} ({site.get('ip', '')})"
    if repo:
        bits = [repo.get("url") or repo.get("name") or ""]
        if repo.get("ref"):
            bits.append(f"ref {repo['ref']}")
        if repo.get("commit"):
            bits.append(f"commit {str(repo['commit'])[:12]}")
        return "Repository: " + ", ".join(b for b in bits if b)
    return f"Source: {project['source_path']}" + (f" ({project.get('git_branch')} @ {project.get('git_commit')})" if project.get("git_commit") else "")


def _timeline_block(st, compact: bool = False) -> list:
    from . import timelines
    out = [Paragraph("Reference timelines", st["h2"]),
           _p(timelines.TIMELINES["note"], st["small"]), Spacer(1, 3)]
    if compact:
        for src in timelines.TIMELINES["sources"]:
            dates = "; ".join(f'{m["date"]}: {m["label"].lower() if m["label"][:4] not in ("CNSA", "NSM-", "TLS ") else m["label"]}'
                              for m in src["milestones"])
            out.append(Paragraph(f'<b>{escape(src["name"].split(",")[0].split(" (")[0])}.</b> {escape(dates)}.', st["small"]))
        return out
    for src in timelines.TIMELINES["sources"]:
        out.append(Paragraph(f'<b>{escape(src["name"])}</b> <font color="#5B6661" size="8">· {escape(src["status"])}</font>', st["h3"]))
        for m in src["milestones"]:
            out.append(Paragraph(f'<font name="PlexMono" size="8">{escape(m["date"])}</font>&nbsp;&nbsp;{escape(m["label"])}', st["base"]))
    return out


# Facet mark: seven planes of a hexagonal cut stone in a 48 unit box (same geometry as the web logo).
FACET = [
    ([(24, 2), (43.05, 13), (32.23, 19.25), (24, 14.5)], "#6FAE86"),
    ([(43.05, 13), (43.05, 35), (32.23, 28.75), (32.23, 19.25)], "#3E8A5E"),
    ([(43.05, 35), (24, 46), (24, 33.5), (32.23, 28.75)], "#2C6C44"),
    ([(24, 46), (4.95, 35), (15.77, 28.75), (24, 33.5)], "#1F5233"),
    ([(4.95, 35), (4.95, 13), (15.77, 19.25), (15.77, 28.75)], "#2C6C44"),
    ([(4.95, 13), (24, 2), (24, 14.5), (15.77, 19.25)], "#3E8A5E"),
    ([(24, 14.5), (32.23, 19.25), (32.23, 28.75), (24, 33.5), (15.77, 28.75), (15.77, 19.25)], "#CFE3D3"),
]


def _facet(c, x, y, size):
    """Draw the Facet mark with its bottom-left corner at (x, y)."""
    k = size / 48.0
    for pts, col in FACET:
        p = c.beginPath()
        for i, (px, py) in enumerate(pts):
            (p.moveTo if i == 0 else p.lineTo)(x + px * k, y + (48 - py) * k)
        p.close()
        c.setFillColor(colors.HexColor(col))
        c.drawPath(p, stroke=0, fill=1)


GRADE_TONE = {"A": ("#2C6C44", "#E3F0E4", "Strong"), "B": ("#2C6C44", "#E8F0E4", "Good"), "C": ("#9A6A12", "#FBF0C9", "Mixed"),
              "D": ("#C2501A", "#FCE6D6", "Exposed"), "E": ("#B4552F", "#F8E1D5", "Weak"), "F": ("#A8452A", "#F6DDD3", "Failing")}
VERDICT = {"A": "Well prepared for the post-quantum shift, with little left to change.",
           "B": "In good shape, with work left to plan.",
           "C": "Partly ready. The quick wins are worth doing now.",
           "D": "Exposed in places. Start with the quick wins.",
           "E": "Largely exposed. Plan the migration as a programme.",
           "F": "Broadly exposed. Treat this as a programme, not a ticket."}


def _card_facts(project: dict, site: dict | None, repo: dict | None, scan: dict) -> tuple[str, str, list[tuple[str, str]]]:
    if site:
        return "WEBSITE", str(site.get("domain") or project["name"]), [("Host", f"https://{site.get('domain')}"), ("Address", str(site.get("ip", ""))),
                                                                       ("Checks", f"{len(site.get('checks') or [])} TLS and certificate checks")]
    if repo:
        return (f"{str(repo.get('provider') or 'Git').upper()} REPOSITORY", str(repo.get("name") or project["name"]),
                [("Ref", str(repo.get("ref") or "default branch")), ("Commit", str(repo.get("commit") or "Not reported")[:12]),
                 ("Files read", str(repo.get("files") or scan.get("files_scanned", 0)))])
    name = str(project["name"])
    kind = "SAMPLE CODEBASE" if "(sample)" in name.lower() or project.get("source_type") == "sample" else "UPLOADED ARCHIVE"
    return kind, name.replace(" (sample)", ""), [("Files read", str(scan.get("files_scanned", 0)))]


class GradeCard(Flowable):
    """The readiness card, drawn to match the console card and the shared PNG."""

    def __init__(self, r: dict, kind: str, name: str, meta: list[tuple[str, str]], width: float, height: float = 74 * mm):
        super().__init__()
        self.r, self.kind, self.name, self.meta, self.width, self.height = r, kind, name, meta, width, height

    def wrap(self, aw, ah):
        return self.width, self.height

    def draw(self):
        c = self.canv
        W, H = self.width, self.height
        g = self.r["grade"]
        ink_hex, tint_hex, label = GRADE_TONE.get(g, GRADE_TONE["F"])
        ink, tint = colors.HexColor(ink_hex), colors.HexColor(tint_hex)
        c.saveState()
        path = c.beginPath(); path.roundRect(0, 0, W, H, 5 * mm)
        c.setFillColor(colors.HexColor("#FBF8F3")); c.setStrokeColor(LINE); c.setLineWidth(0.6)
        c.drawPath(path, stroke=1, fill=1)
        c.clipPath(path, stroke=0, fill=0)
        try:
            c.linearGradient(W * 0.45, 0, W, 0, (colors.HexColor("#FBF8F3"), tint), extend=False)
        except Exception:
            c.setFillColor(tint); c.rect(W * 0.62, 0, W * 0.38, H, stroke=0, fill=1)
        # halftone: dots grow towards the right
        c.setFillColor(ink)
        step = 3.2 * mm
        y = step / 2
        row = 0
        while y < H:
            x = W * 0.52 + (step / 2 if row % 2 else 0)
            while x < W:
                k = (x - W * 0.52) / (W * 0.48)
                c.setFillAlpha(0.06 + 0.08 * k)
                c.circle(x, y, 0.25 + 0.55 * k, stroke=0, fill=1)
                x += step
            y += step; row += 1
        # seigaiha band along the bottom right
        c.setFillAlpha(1); c.setStrokeColor(ink); c.setStrokeAlpha(0.14); c.setLineWidth(0.5)
        r0 = 6.5 * mm
        for rr in range(3):
            xx = W * 0.55 + (r0 if rr % 2 else 0)
            while xx < W + r0:
                for f in (1.0, 0.77, 0.54, 0.31):
                    c.arc(xx - r0 * f, -r0 * f + rr * r0 * 0.5, xx + r0 * f, r0 * f + rr * r0 * 0.5, 0, 180)
                xx += 2 * r0
        c.setStrokeAlpha(1)
        c.restoreState()

        # left column
        pad = 8 * mm
        c.setFillColor(colors.HexColor("#8C877C")); c.setFont("PlexMono-SemiBold", 7.5)
        c.drawString(pad, H - 11 * mm, "READINESS GRADE")
        c.setFillColor(ink); c.drawString(pad + 30 * mm, H - 11 * mm, self.kind[:36])
        c.setFillColor(INK); c.setFont("Manrope-ExtraBold", 22)
        name = self.name
        maxw = W * 0.58
        while pdfmetrics.stringWidth(name, "Manrope-ExtraBold", 22) > maxw and len(name) > 4:
            name = name[:-2]
        if name != self.name:
            name = name.rstrip() + "…"
        c.drawString(pad, H - 21 * mm, name)
        c.setFillColor(colors.HexColor("#4A4740")); c.setFont("Manrope-SemiBold", 11)
        words, line, lines = VERDICT.get(g, VERDICT["F"]).split(), "", []
        for w in words:
            t = f"{line} {w}".strip()
            if pdfmetrics.stringWidth(t, "Manrope-SemiBold", 11) > maxw and line:
                lines.append(line); line = w
            else:
                line = t
        lines.append(line)
        for i, l in enumerate(lines[:2]):
            c.drawString(pad, H - 29 * mm - i * 5 * mm, l)
        yy = H - 44 * mm
        for k, v in self.meta[:3]:
            c.setFont("PlexMono-SemiBold", 6.5); c.setFillColor(colors.HexColor("#8C877C")); c.drawString(pad, yy, k.upper())
            c.setFont("Manrope-SemiBold", 8.5); c.setFillColor(INK); c.drawString(pad + 22 * mm, yy, v[:60])
            yy -= 4.6 * mm
        # scale A to F
        seg = 11 * mm
        sx, sy = pad, 9 * mm
        for i, gr in enumerate("ABCDEF"):
            col = colors.HexColor(GRADE_TONE[gr][0])
            on = gr == g
            c.setFillColor(col); c.setFillAlpha(1 if on else 0.3)
            c.roundRect(sx + i * seg + 0.6, sy, seg - 1.2, 1.8 * mm if on else 1.3 * mm, 0.6 * mm, stroke=0, fill=1)
            c.setFillAlpha(1); c.setFont("Manrope-ExtraBold" if on else "Manrope-SemiBold", 7.5)
            c.setFillColor(col if on else colors.HexColor("#8C877C"))
            c.drawCentredString(sx + i * seg + seg / 2, sy - 4 * mm, gr)
            if on:
                cx = sx + i * seg + seg / 2
                p = c.beginPath(); p.moveTo(cx - 1.4 * mm, sy + 3.4 * mm); p.lineTo(cx + 1.4 * mm, sy + 3.4 * mm); p.lineTo(cx, sy + 2.0 * mm); p.close()
                c.setFillColor(col); c.drawPath(p, stroke=0, fill=1)

        # seal
        s = 40 * mm
        cx, cy = W - pad - 24 * mm, H - 27 * mm
        c.saveState()
        c.translate(cx, cy); c.rotate(3); c.translate(-s / 2, -s / 2)
        k = s / 120.0
        def poly(pts):
            p = c.beginPath()
            for i, (px, py) in enumerate(pts):
                (p.moveTo if i == 0 else p.lineTo)(px * k, (120 - py) * k)
            p.close(); return p
        outer = poly([(14, 4), (106, 4), (116, 14), (116, 106), (106, 116), (14, 116), (4, 106), (4, 14)])
        inner = poly([(18, 12), (102, 12), (108, 18), (108, 102), (102, 108), (18, 108), (12, 102), (12, 18)])
        c.setFillColor(colors.HexColor("#FFFDF9")); c.setStrokeColor(ink); c.setLineWidth(5 * k); c.setLineJoin(1)
        c.drawPath(outer, stroke=1, fill=1)
        c.saveState(); c.clipPath(inner, stroke=0, fill=0); c.setFillColor(ink); c.setFillAlpha(0.16)
        for yy2 in range(3, 120, 6):
            for xx2 in range(3, 120, 6):
                c.circle(xx2 * k, (120 - yy2) * k, 1.05 * k, stroke=0, fill=1)
        c.restoreState()
        c.setLineWidth(1.4 * k); c.drawPath(inner, stroke=1, fill=0)
        c.setFillColor(ink); c.setFont("Manrope-ExtraBold", 62 * k)
        c.drawCentredString(60 * k, (120 - 78) * k, g)
        c.setFont("PlexMono-SemiBold", 8.5 * k); c.drawCentredString(60 * k, (120 - 99) * k, "J A D E")
        c.restoreState()
        # score
        sc = str(self.r["score"])
        c.setFont("PlexMono-SemiBold", 26); c.setFillColor(INK)
        w1 = pdfmetrics.stringWidth(sc, "PlexMono-SemiBold", 26); w2 = pdfmetrics.stringWidth("/100", "PlexMono", 11)
        x0 = cx - (w1 + w2) / 2
        c.drawString(x0, 15 * mm, sc)
        c.setFont("PlexMono", 11); c.setFillColor(colors.HexColor("#8C877C")); c.drawString(x0 + w1, 15 * mm, "/100")
        c.setFont("Manrope-SemiBold", 8); c.setFillColor(ink); c.drawCentredString(cx, 9.5 * mm, label)
        c.setFont("PlexMono-SemiBold", 6); c.setFillColor(colors.HexColor("#8C877C"))
        c.drawCentredString(cx, 24.2 * mm, self.r.get("label", "READINESS SCORE"))


def _score_card(r, st, width, project=None, site=None, repo=None, scan=None):
    kind, name, meta = _card_facts(project or {"name": ""}, site, repo, scan or {})
    card = GradeCard(r, kind, name, meta, width)
    nums = [
        ("Open findings", r["open"]), ("Quantum-vulnerable", r["quantum_vulnerable"]),
        ("Critical", r["by_severity"]["critical"]), ("High", r["by_severity"]["high"]),
    ]
    num_cells = [[Paragraph(f'<font name="PlexMono-SemiBold" size="15">{v}</font><br/><font size="8" color="#5B6661">{escape(k)}</font>', st["base"])
                  for k, v in nums]]
    nt = Table(num_cells, colWidths=[width / 4] * 4)
    nt.setStyle(TableStyle([("LEFTPADDING", (0, 0), (-1, -1), 2), ("TOPPADDING", (0, 0), (-1, -1), 6),
                            ("VALIGN", (0, 0), (-1, -1), "BOTTOM")]))
    return [card, Spacer(1, 4), nt]


def board_report(project: dict, site: dict | None = None, repo: dict | None = None) -> bytes:
    st = _styles()
    rk = risk.compute(project["id"])
    pl = plan.get(project["id"]) or {"phases": [], "generated_by": "not generated"}
    inv = cbom.inventory(project["id"])
    scan = risk.latest_scan(project["id"]) or {}
    r = _site_readiness(rk["readiness"], site)
    buf = io.BytesIO()
    doc = _doc(buf, "Board report")
    W = doc.width
    today = dt.date.today().strftime("%-d %B %Y")
    at_risk = [s for s in rk["systems"] if s["mosca_at_risk"]]
    hndl_items = [x for x in rk["ranked"] if x["quantum_vulnerable"] and x["usage"] in ("key_exchange", "encryption")]
    classical = r["by_severity"]["critical"] + r["by_severity"]["high"]

    p1 = [
        Paragraph("POST-QUANTUM READINESS · BOARD SUMMARY", st["eyebrow"]), Spacer(1, 3),
        _p(project["name"], st["h1"]),
        _p(f"Assessment dated {today}. " + (f"{_source_line(project, repo, site)}. Grade from the TLS and certificate checks, as shown in the console."
           if site else f"Scan of {scan.get('files_scanned', 0)} files across {len(rk['systems'])} systems."
           + (f" {_source_line(project, repo, site)}." if repo else "")), st["small"]),
        Spacer(1, 10), *_score_card(r, st, W, project, site, repo, scan), Spacer(1, 10),
        Paragraph("What this means", st["h2"]),
        _p(f"Jade found {inv['totals']['assets']} distinct uses of cryptography. {r['quantum_vulnerable']} open findings rely on "
           f"algorithms that a future quantum computer could break, and {len(hndl_items)} of those protect data in transit or "
           f"at rest. Data protected that way can be recorded today and decrypted later, so the exposure starts now rather "
           f"than on the day a quantum computer arrives.", st["base"]),
        Spacer(1, 4),
        _p(f"{classical} findings are rated critical or high. Many are weak even against today's computers (old hashes, "
           f"legacy ciphers, short keys, outdated TLS versions) and are quick to fix. "
           + (f"{len(at_risk)} systems fail Mosca's test: the time their data must stay secret plus the time to migrate is longer "
              f"than the {int(rk['years_to_crqc'])} years assumed before a cryptographically relevant quantum computer exists."
              if at_risk else "No system currently fails Mosca's test under the assumptions set in Jade."), st["base"]),
        Paragraph("Top risks", st["h2"]),
    ]
    rows = [[_p("#", st["cell"]), _p("Risk", st["cell"]), _p("System", st["cell"]), _p("Severity", st["cell"])]]
    seen_titles = set()
    for x in rk["ranked"]:
        key = (x["title"], x["system"])
        if key in seen_titles:
            continue
        seen_titles.add(key)
        rows.append([_p(len(rows), st["cell"]), _p(x["title"], st["cell"]), _p(x["system"], st["cellmono"]), _sev(x["severity"], st)])
        if len(rows) > 6:
            break
    p1.append(_table(rows, [8 * mm, W * 0.55, W * 0.25, None]))

    p2 = [
        Paragraph("Why act now", st["h2"]),
        _p("Standards are settled: NIST published ML-KEM, ML-DSA and SLH-DSA in 2024, and major browsers and cloud providers "
           "already use hybrid post-quantum key exchange by default. Governments have set transition deadlines in the early 2030s. "
           "Large migrations take years, and the cheapest time to plan them is before suppliers and regulators force the pace.", st["base"]),
    ] + _timeline_block(st, compact=True) + [
        Paragraph("Migration plan", st["h2"]),
    ]
    for ph in pl["phases"]:
        steps = [s for s in ph["steps"]][:3]
        n = sum(s["finding_count"] for s in ph["steps"])
        block = [Paragraph(f'<b>{escape(ph["name"])}</b> <font color="#5B6661" size="8">· {escape(ph["window"])} · {n} findings</font>', st["h3"]),
                 _p(ph["summary"], st["base"])]
        for s in steps:
            block.append(Paragraph(f'<font color="#1F8A6A">■</font>&nbsp; {escape(s["title"])} '
                                   f'<font color="#5B6661" size="8">({s["finding_count"]}, effort {s["effort"]})</font>', st["base"]))
        p2.extend(block + [Spacer(1, 4)])
    p2 += [
        Paragraph("Decisions requested", st["h2"]),
        Paragraph("<font color='#1F8A6A'>■</font>&nbsp; Fund the quick wins and hybrid key exchange phases for the coming year.", st["base"]),
        Paragraph("<font color='#1F8A6A'>■</font>&nbsp; Confirm how long each system's data must stay confidential; this drives the ranking.", st["base"]),
        Paragraph("<font color='#1F8A6A'>■</font>&nbsp; Name an owner for the cryptographic inventory and require it in supplier contracts.", st["base"]),
        Spacer(1, 8),
        _p(f"Plan text generated by {pl.get('generated_by', 'Jade')}. Jade gives readiness assessment and guidance only.", st["small"]),
    ]
    doc.build([KeepInFrame(W, doc.height, p1, mode="shrink"), PageBreak(), KeepInFrame(W, doc.height, p2, mode="shrink")])
    return buf.getvalue()


def engineering_report(project: dict, site: dict | None = None, repo: dict | None = None) -> bytes:
    st = _styles()
    rk = risk.compute(project["id"])
    items = risk.findings(project["id"], include_rejected=True)
    scan = risk.latest_scan(project["id"]) or {}
    buf = io.BytesIO()
    doc = _doc(buf, "Engineering report")
    W = doc.width
    story = [
        Paragraph("POST-QUANTUM READINESS · ENGINEERING REPORT", st["eyebrow"]), Spacer(1, 3),
        _p(project["name"], st["h1"]),
        _p(_source_line(project, repo, site)
           + f". Scan {scan.get('id', '')}, model {scan.get('model_name', 'n/a')}. "
           f"{len(items)} findings including {sum(1 for f in items if f['status'] == 'needs_review')} needing review.", st["small"]),
        Spacer(1, 8), *_score_card(_site_readiness(rk["readiness"], site), st, W, project, site, repo, scan), Paragraph("Systems", st["h2"]),
    ]
    rows = [[_p(h, st["cell"]) for h in ("System", "Open", "HNDL", "Lifetime", "Exposure", "Effort", "Overall", "Mosca")]]
    for s in rk["systems"]:
        rows.append([_p(s["name"], st["cellmono"]), _p(s["open_findings"], st["cell"]), _p(s["hndl"], st["cell"]),
                     _p(f"{s['lifetime_years']:g}y", st["cell"]), _p(s["exposure"], st["cell"]), _p(s["effort"], st["cell"]),
                     _p(s["overall"], st["cell"]), _p("at risk" if s["mosca_at_risk"] else "ok", st["cell"])])
    story.append(_table(rows, [W * 0.3] + [None] * 7))
    story.append(Paragraph("All findings", st["h2"]))
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    items.sort(key=lambda f: (order[f["data"]["severity"]], f["data"]["file"], f["data"]["line_start"]))
    rows = [[_p(h, st["cell"]) for h in ("ID", "Location", "Algorithm", "Usage", "QV", "Severity", "Status")]]
    for f in items:
        d = f["data"]
        rows.append([_p(d["id"], st["cellmono"]), _p(f"{d['file']}:{d['line_start']}", st["cellmono"]),
                     _p(d["algorithm"] + (f" ({d['key_size']})" if d["key_size"] else ""), st["cell"]),
                     _p(d["usage"].replace("_", " "), st["cell"]), _p("yes" if d["quantum_vulnerable"] else "no", st["cell"]),
                     _sev(d["severity"], st), _p(f["status"].replace("_", " "), st["cell"])])
    story.append(_table(rows, [W * 0.15, W * 0.33, W * 0.17, W * 0.11, W * 0.05, W * 0.09, None]))
    story.append(PageBreak())
    story.append(Paragraph("Finding details", st["h2"]))
    for f in items:
        d = f["data"]
        block = [
            Paragraph(f'<font name="PlexMono" size="8" color="#5B6661">{escape(d["id"])}</font>&nbsp;&nbsp;{escape(f["title"] or d["algorithm"])}', st["h3"]),
            Paragraph(f'<font name="PlexMono" size="8">{escape(d["file"])}:{d["line_start"]}</font> · {escape(d["algorithm"])}'
                      f'{" · " + str(d["key_size"]) + " bits" if d["key_size"] else ""} · {escape(d["library"] or "n/a")} · '
                      f'HNDL {d["hndl_risk"]} · confidence {d["confidence"]:.2f} · {escape(f["status"].replace("_", " "))}', st["small"]),
            _p(d["rationale"], st["base"]),
            Paragraph(f"<b>Suggested fix.</b> {escape(d['suggested_fix'])}", st["base"]),
        ]
        if f.get("status_reason"):
            block.append(Paragraph(f"<b>Status note.</b> {escape(f['status_reason'])}", st["small"]))
        if d.get("patch"):
            lines = d["patch"].splitlines()
            txt = "\n".join(l[:110] for l in lines[:24]) + ("\n..." if len(lines) > 24 else "")
            block.append(Preformatted(txt, st["monosmall"]))
        block.append(Spacer(1, 6))
        story.append(KeepTogether(block))
    doc.build(story)
    return buf.getvalue()
