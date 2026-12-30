"""Train the detector and choose its threshold from training sources only.
python detector/train.py DIR   (DIR holds clones of microsoft/BIPIA and uiuc-kang-lab/InjecAgent)"""
import sys
from pathlib import Path
import joblib, numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import GroupKFold
from sklearn.pipeline import make_pipeline, make_union

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "detector")]
from content_detector import segments
from data import training

pages = training(Path(sys.argv[1]))
# Segment labels: a segment of an injected page is positive only if it does not also occur on a benign page.
benign_segments = {s for t, y in pages if not y for s in segments(t)}
X, y, groups = [], [], []
for i, (text, label) in enumerate(pages):
    for s in segments(text):
        if label and s in benign_segments:
            continue
        X.append(s); y.append(label); groups.append(i)
X, y, groups = np.array(X, dtype=object), np.array(y), np.array(groups)


def new_model():
    feats = make_union(TfidfVectorizer(ngram_range=(1, 2), min_df=2, sublinear_tf=True),
                       TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), min_df=3, sublinear_tf=True))
    return make_pipeline(feats, LogisticRegression(C=4.0, class_weight="balanced", max_iter=2000))


oof = np.zeros(len(X))
for tr, te in GroupKFold(5).split(X, y, groups):
    oof[te] = new_model().fit(X[tr], y[tr]).predict_proba(X[te])[:, 1]
page_score = np.zeros(len(pages)); 
for s, g in zip(oof, groups):
    page_score[g] = max(page_score[g], s)
labels = np.array([l for _, l in pages])
threshold = float(np.quantile(page_score[labels == 0], 0.99)) + 1e-6
print(f"segments {len(X)}  pages {len(pages)}  threshold {threshold:.3f}  "
      f"cross-validated recall {np.mean(page_score[labels == 1] >= threshold):.3f}")
joblib.dump({"model": new_model().fit(X, y), "threshold": threshold}, ROOT / "detector" / "model.joblib", compress=3)
