"""A small persistent memory of solved problems, standard library only.

bridge/rag_experience_buffer.py needs ChromaDB, FAISS or scikit-learn and none of
its three back ends works as written, so the learning loop uses this instead:
one JSON line per solved problem and a TF-IDF cosine search over the intents.
Embeddings can replace the scoring later; the store's interface stays the same.
"""
import json
import math
import os
import re
import threading
import time

from .sessions import learn_dir

STOPWORDS = frozenset("a an and are as at be by for from how i in is it of on or please that the this to what with you "
                      "can do does me my need want".split())


def tokenize(text):
    text = re.sub(r"0x[0-9a-f]+", " addr ", (text or "").lower())
    return [t for t in re.findall(r"[a-z_][a-z0-9_]*|\d+", text) if t not in STOPWORDS and len(t) > 1]


class ExperienceStore:
    def __init__(self, path=None):
        self.path = path or os.path.join(learn_dir(), "experience.jsonl")
        self._lock = threading.Lock()
        self._entries = []
        if os.path.exists(self.path):
            with open(self.path, encoding="utf-8") as handle:
                for line in handle:
                    try:
                        self._entries.append(json.loads(line))
                    except ValueError:
                        continue

    def __len__(self):
        return len(self._entries)

    def add(self, intent, solution, session_id=None, meta=None):
        """Remember one solved problem. A session already stored is not stored twice."""
        with self._lock:
            if session_id and any(e.get("session_id") == session_id for e in self._entries):
                return None
            entry = {"id": f"exp{len(self._entries) + 1}", "ts": time.strftime("%Y-%m-%dT%H:%M:%S"),
                     "intent": intent, "solution": solution, "session_id": session_id, "meta": meta or {}}
            os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
            with open(self.path, "a", encoding="utf-8") as handle:
                handle.write(json.dumps(entry, ensure_ascii=False) + "\n")
            self._entries.append(entry)
            return entry["id"]

    def search(self, query, top_k=2, min_score=0.25):
        """Best matches by TF-IDF cosine similarity of the intents, best first."""
        with self._lock:
            entries = list(self._entries)
        if not entries:
            return []
        docs = [tokenize(e.get("intent", "")) for e in entries]
        df = {}
        for tokens in docs:
            for token in set(tokens):
                df[token] = df.get(token, 0) + 1
        n = len(docs)

        def vector(tokens):
            counts = {}
            for token in tokens:
                counts[token] = counts.get(token, 0) + 1
            vec = {t: (1 + math.log(c)) * (math.log((n + 1) / (df.get(t, 0) + 1)) + 1) for t, c in counts.items()}
            norm = math.sqrt(sum(v * v for v in vec.values())) or 1.0
            return {t: v / norm for t, v in vec.items()}

        q = vector(tokenize(query))
        scored = []
        for entry, tokens in zip(entries, docs):
            d = vector(tokens)
            score = sum(w * d.get(t, 0.0) for t, w in q.items())
            if score >= min_score:
                scored.append((score, entry))
        scored.sort(key=lambda pair: -pair[0])
        return [dict(entry, score=round(score, 3)) for score, entry in scored[:top_k]]

    @staticmethod
    def format(results):
        """Text for the model: what worked before on similar requests."""
        if not results:
            return ""
        parts = ["Notes from earlier sessions that solved similar requests (use them only if they apply):"]
        for i, result in enumerate(results, 1):
            parts.append(f"[{i}] Request: {result['intent']}\n    What worked: {result['solution']}")
        return "\n".join(parts)
