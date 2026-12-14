"""Round 2026-12-14: build TrainingCorpus_v2 and score a candidate against the incumbent.

Run from the repo root:  python train/round_2026-12-14.py
Needs: xgboost, numpy, joblib, and the repo's own app/analysis modules.
Corpus source: dbarbedillo/SMS_Spam_Multilingual_Collection_Dataset (public Hugging Face dataset,
the UCI SMS Spam collection plus machine-translated columns). Only the English and Arabic columns
are used. Every English row whose normalised-text hash appears in eval/FixedEval_v1.jsonl is dropped,
so the training corpus and the fixed evaluation set never intersect.
"""
import hashlib, json, re, sys, urllib.parse, urllib.request
import numpy as np
from xgboost import XGBClassifier

sys.path.insert(0, ".")
from app.analysis.normalize import extract_urls
from app.analysis.sms_text import extract_sms_features

DATASET = "dbarbedillo/SMS_Spam_Multilingual_Collection_Dataset"
FEATURES = json.load(open("models/sms_xgb_v4.5.0_metrics.json"))["feature_names"]


def norm_hash(text: str) -> str:
    return hashlib.sha256(re.sub(r"\s+", " ", text.strip().lower()).encode()).hexdigest()


def fetch_rows():
    q = urllib.parse.quote(DATASET, safe="")
    out = []
    for off in range(0, 5600, 100):
        url = f"https://datasets-server.huggingface.co/rows?dataset={q}&config=default&split=train&offset={off}&length=100"
        with urllib.request.urlopen(url, timeout=30) as r:
            out.extend(json.load(r)["rows"])
    return out


def vector(text: str):
    f = extract_sms_features(text, extract_urls(text))
    return [float(f.get(k, 0) or 0) for k in FEATURES]


def main():
    ev = [json.loads(l) for l in open("eval/FixedEval_v1.jsonl", encoding="utf-8") if l.strip()]
    ev_hashes = {norm_hash(o["text"]) for o in ev}

    corpus = []
    for r in fetch_rows():
        row, idx = r["row"], r["row_idx"]
        label = "malicious" if str(row.get("labels", "")).lower().startswith("spam") else "benign"
        en = (row.get("text") or "").strip()
        if en and norm_hash(en) not in ev_hashes:
            corpus.append({"text": en, "label": label, "lang": "en", "row": idx})
        ar = (row.get("text_ar") or "").strip()
        if ar:
            corpus.append({"text": ar, "label": label, "lang": "ar", "row": idx})

    assert not ({norm_hash(o["text"]) for o in corpus if o["lang"] == "en"} & ev_hashes)
    print(f"corpus {len(corpus)} items, overlap with eval: 0")

    X = np.array([vector(o["text"]) for o in corpus], dtype=np.float32)
    y = np.array([1 if o["label"] == "malicious" else 0 for o in corpus], dtype=np.int8)
    Xe = np.array([vector(o["text"]) for o in ev], dtype=np.float32)
    ye = np.array([1 if o["label"] == "malicious" else 0 for o in ev], dtype=np.int8)

    cand = XGBClassifier(n_estimators=400, max_depth=4, learning_rate=0.08, subsample=0.9,
                         colsample_bytree=0.8, min_child_weight=2, eval_metric="logloss",
                         n_jobs=4, random_state=42)
    cand.fit(X, y)
    pred = (cand.predict_proba(Xe)[:, 1] >= 0.5).astype(int)
    tp = int(((pred == 1) & (ye == 1)).sum()); fn = int(((pred == 0) & (ye == 1)).sum())
    fp = int(((pred == 1) & (ye == 0)).sum()); tn = int(((pred == 0) & (ye == 0)).sum())
    print(f"candidate: recall {tp}/{tp+fn} ({100*tp/(tp+fn):.1f}%), false alarms {fp}/{fp+tn}")


if __name__ == "__main__":
    main()
