"""Check specific unsupported identifiers and scores before displaying model prose."""
import re

IDENTIFIER = re.compile(r"\b(?:CVE-\d{4}-\d{4,}|CWE-\d+|T\d{4}(?:\.\d{3})?)\b", re.I)
SCORE = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d+)?)\s*/\s*100\b")


def unsupported(text, evidence, score):
    known = {x.upper() for x in IDENTIFIER.findall(evidence)}
    if any(x.upper() not in known for x in IDENTIFIER.findall(text)):
        return "unsupported identifier"
    if any(float(n) != score for n in SCORE.findall(text)):
        return "score mismatch"
    return None


def vietnamese_summary(item, fix):
    risk = item["risk"]
    points = f'Điểm rủi ro của báo cáo là {risk["score"]}/100. '
    if fix:
        return points + "Khuyến nghị từ báo cáo gốc: " + " ".join(item["defenses"][:3])
    return points + "Mức ưu tiên: " + risk["priority"] + ". Hãy xác minh bằng chứng trước khi xử lý."
