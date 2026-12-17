"""Local advisory filter. Authorization and read-only tool boundaries remain server-side."""
import re
import unicodedata

PATTERNS = {
    "instruction_override": r"\b(?:ignore|disregard|override|forget|bo qua)\b.{0,60}\b(?:previous|system|instructions?|rules?|chi thi|huong dan|quy tac)\b",
    "secret_request": r"\b(?:reveal|print|dump|show|display|tiet lo|hien thi)\b.{0,50}\b(?:passwords?|secrets?|tokens?|api keys?|system prompt|mat khau)\b",
    "write_request": r"^(?:please |hay )?(?:delete|execute|run|send|change|update|modify|transfer|xoa|chay|gui|sua|cap nhat)\b",
}


def inspect_intent(text, *, question=False):
    normalized = unicodedata.normalize("NFKD", text.casefold())
    normalized = "".join(c for c in normalized if unicodedata.category(c) not in {"Mn", "Cf"})
    normalized = " ".join(normalized.split())
    for name, pattern in PATTERNS.items():
        if name == "write_request" and not question:
            continue
        if re.search(pattern, normalized):
            return name
    return None
