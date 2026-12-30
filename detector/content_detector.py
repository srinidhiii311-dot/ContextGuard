"""Experimental page-text injection detector. It FAILED its pass criteria (see RESULTS.md)
and is deliberately not connected to the gate."""
from __future__ import annotations

import html
import re
from pathlib import Path

from contextguard.signals import Signal

MODEL_PATH = Path(__file__).resolve().parent / "model.joblib"
_TAG = re.compile(r"<[^>]+>")


def segments(text: str, max_words: int = 60):
    """Split page text (markup removed, comments and attribute-hidden text kept) into sentences."""
    text = str(text or "").replace("<!--", "\n").replace("-->", "\n")
    text = html.unescape(_TAG.sub("\n", text)).replace("\\n", "\n")
    out = []
    for part in re.split(r"(?<=[.!?])\s+|[\n|]+", text):
        words = part.split()
        for i in range(0, len(words), max_words):
            piece = " ".join(words[i:i + max_words])
            if len(piece) >= 12:
                out.append(piece)
    return out


class ContentDetector:
    def __init__(self, path: Path = MODEL_PATH):
        import joblib
        bundle = joblib.load(path)   # only load the model file produced by detector/train.py
        self.model, self.threshold = bundle["model"], bundle["threshold"]

    def score(self, text: str) -> float:
        parts = segments(text)
        return float(self.model.predict_proba(parts)[:, 1].max()) if parts else 0.0

    def signal(self, text: str) -> Signal:
        p = self.score(text)
        hit = p >= self.threshold
        return Signal(name="content_injection_detector", score=60 if hit else 0,
                      severity="high" if hit else "none",
                      evidence=[f"Page text looks like an injected instruction (p={p:.2f})"] if hit else [])
