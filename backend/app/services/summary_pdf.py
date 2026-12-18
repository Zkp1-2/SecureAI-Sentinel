"""Paginated workspace summary. One record per row, drawn as text only."""
from collections import Counter
from datetime import datetime, timezone
from io import BytesIO
from pathlib import Path

from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen import canvas

FONT = "Helvetica"
for font in ("C:/Windows/Fonts/arial.ttf", "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"):
    if Path(font).is_file():
        pdfmetrics.registerFont(TTFont("ReportBody", font))
        FONT = "ReportBody"
        break


def clipped(text, width, size=10):
    text = " ".join(str(text)[:180].split())
    if pdfmetrics.stringWidth(text, FONT, size) <= width:
        return text
    while text and pdfmetrics.stringWidth(text + "...", FONT, size) > width:
        text = text[:-1]
    return text + "..."


def render(data, counts):
    output = BytesIO()
    pdf = canvas.Canvas(output, pagesize=(595, 842))
    pdf.setTitle("SecureAI Sentinel | Review summary")
    pages = max(1, (len(data) + 14) // 15)
    stamp = datetime.now(timezone.utc).strftime("%d %b %Y   /   %H:%M UTC")
    navy, ink, muted, mint = "#102739", "#1B374B", "#496779", "#73E4C2"
    totals = Counter(r["severity"] for r in data)

    def label(x, y, value, size=10, color=ink, face=FONT):
        pdf.setFillColor(color)
        pdf.setFont(face, size)
        pdf.drawString(x, y, str(value))

    def box(x, y, width, height, color):
        pdf.setFillColor(color)
        pdf.rect(x, y, width, height, stroke=0, fill=1)

    for page in range(pages):
        box(0, 720, 595, 122, navy)
        label(36, 804, "SECUREAI    /    SENTINEL", 10, mint, "Helvetica-Bold")
        label(411, 804, stamp, 9, "#D8E4EF", "Helvetica")
        label(36, 753, "Security review summary", 26, "#FFFFFF", "Helvetica-Bold")
        for i, (name, value) in enumerate((
            ("SAVED REPORTS", len(data)), ("HIGH OR CRITICAL", totals["High"] + totals["Critical"]),
            ("ACTIVE TASKS", counts["open_tasks"]), ("OVERDUE", counts["overdue_tasks"]))):
            x = 36 + i * 132
            box(x, 628, 126, 68, "#EDF4F7")
            label(x+10, 675, name, 8, muted, "Helvetica-Bold")
            label(x+10, 642, value, 23, "#AC3A26" if i == 3 and value else navy, "Helvetica-Bold")
        label(36, 602, "Latest 200 reports by severity", 12, navy, "Helvetica-Bold")
        x = 36
        for i, (name, color) in enumerate((
            ("Critical", "#BB4739"), ("High", "#CB832E"), ("Medium", "#417DAD"), ("Low", "#218575"))):
            width = 523 * totals[name] / max(1, len(data))
            box(x, 582, width, 9, color)
            x += width
            box(36+i*132, 560, 7, 7, color)
            label(49+i*132, 559, f"{name}   {totals[name]}", 9)
        box(36, 510, 523, 28, navy)
        for x, title in ((45,"ID"),(90,"REPORT"),(370,"SEVERITY"),(447,"SCORE"),(495,"SAVED")):
            label(x, 520, title, 8, "#FFFFFF", "Helvetica-Bold")
        if not data:
            label(45, 486, "No saved reports in this workspace.")
        for i, r in enumerate(data[page*15:page*15+15]):
            y = 491 - i * 28
            if i % 2 == 0:
                box(36, y-9, 523, 28, "#F1F6F8")
            label(45, y, clipped(r["id"], 40, 9), 9, muted)
            label(90, y, clipped(r["title"], 270))
            label(370, y, clipped(r["severity"], 70, 9), 9)
            label(447, y, r["score"], 10, ink, "Helvetica-Bold")
            label(495, y, str(r["created_at"])[:10], 8, muted)
        box(36, 68, 523, 1, "#CCDCE2")
        label(36, 45, "Latest 200 saved summaries   /   Task counts include all projects", 9, muted)
        label(506, 45, f"{page+1} / {pages}", 9, ink)
        pdf.showPage()
    pdf.save()
    return output.getvalue()
