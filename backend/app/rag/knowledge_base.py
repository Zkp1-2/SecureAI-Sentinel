from __future__ import annotations

from collections import Counter
from math import log
import os
import re
from pathlib import Path
from typing import Dict, List, Tuple

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

from app.utils.text import clean_text, safe_excerpt
from app.rag.hybrid import HybridIndex


DEFAULT_KB_DIR = Path(__file__).resolve().parents[2] / "data" / "knowledge_base"


class LocalRAGKnowledgeBase:
    """A lightweight local RAG layer using TF-IDF and BM25 retrieval.

    This is intentionally local and deterministic so the project works without API keys.
    It can later be swapped with ChromaDB or FAISS without changing the API response shape.
    """

    def __init__(self, kb_dir: str | None = None) -> None:
        self.kb_dir = Path(kb_dir or os.getenv("KNOWLEDGE_BASE_DIR", DEFAULT_KB_DIR))
        self.documents: List[Dict[str, str]] = []
        self.vectorizer = TfidfVectorizer(stop_words="english", ngram_range=(1, 2), max_features=6000)
        self.matrix = None
        self.load()
        self.hybrid = HybridIndex(self.documents)

    def load(self) -> None:
        self.documents = []
        if not self.kb_dir.exists():
            return
        for path in sorted(self.kb_dir.glob("**/*")):
            if path.suffix.lower() not in {".md", ".txt", ".log"} or not path.is_file():
                continue
            raw = path.read_text(encoding="utf-8", errors="ignore")
            for section_title, section_body in self._split_markdown(raw):
                content = clean_text(section_body)
                if len(content) < 30:
                    continue
                self.documents.append(
                    {
                        "source": path.name,
                        "section": section_title,
                        "content": content,
                    }
                )
        if self.documents:
            corpus = [doc["content"] for doc in self.documents]
            self.matrix = self.vectorizer.fit_transform(corpus)
            tokenize = self.vectorizer.build_analyzer()
            self.counts = [Counter(tokenize(doc)) for doc in corpus]
            self.df = Counter(term for counts in self.counts for term in counts)
            self.mean_len = sum(sum(c.values()) for c in self.counts) / len(corpus)
        else:
            self.matrix = None

    def _split_markdown(self, raw: str) -> List[Tuple[str, str]]:
        parts = re.split(r"(?m)^#{1,3}\s+", raw)
        headings = re.findall(r"(?m)^#{1,3}\s+(.+)$", raw)
        if len(parts) <= 1:
            return [("General", raw)]
        chunks: List[Tuple[str, str]] = []
        # parts[0] is text before first heading
        for idx, body in enumerate(parts[1:]):
            title = headings[idx] if idx < len(headings) else "General"
            chunks.append((title.strip(), body.strip()))
        return chunks

    def search(self, query: str, top_k: int = 5) -> List[Dict[str, object]]:
        if not self.documents or self.matrix is None:
            return []
        query_vec = self.vectorizer.transform([clean_text(query)])
        scores = cosine_similarity(query_vec, self.matrix)[0]
        # Complement cosine similarity with length-normalized lexical matching.
        terms = set(self.vectorizer.build_analyzer()(query)) & self.df.keys()
        n = len(self.documents)
        idf = {t: log(1 + (n - self.df[t] + .5) / (self.df[t] + .5)) for t in terms}
        bm25 = []
        for counts in self.counts:
            norm = 1.2 * (.25 + .75 * sum(counts.values()) / self.mean_len)
            bm25.append(sum(weight * counts[t] * 2.2 / (counts[t] + norm)
                            for t, weight in idf.items()))
        for i, value in enumerate(bm25):
            scores[i] = .7 * scores[i] + .3 * value / (value + 3)
            if len(query.strip()) >= 4 and query.strip().casefold() in self.documents[i]["section"].casefold():
                scores[i] = min(1.0, scores[i] + .25)
        ranked = sorted(enumerate(scores), key=lambda pair: pair[1], reverse=True)[:top_k]
        results: List[Dict[str, object]] = []
        for idx, score in ranked:
            doc = self.documents[idx]
            if score <= 0:
                continue
            results.append(
                {
                    "source": doc["source"],
                    "section": doc["section"],
                    "score": round(float(score), 4),
                    "content": safe_excerpt(doc["content"], max_chars=420),
                }
            )
        return results
