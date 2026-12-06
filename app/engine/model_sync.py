"""Model staging and activation from committed metrics files — no manual DB edits.

القاعدة: ملف metrics مرفوع مع الـ artifact هو المصدر الوحيد للحقيقة، والتوقيع
(activation) مسؤولية الكود مش مسؤولية اللي كتب الـ commit.

- كل ملف models/<name>_v<version>_metrics.json بيسجّل صف في model_registry (staging).
  التسجيل لوحده مابيشغّلش أي حاجة.
- التفعيل بيحصل لو الملف فيه "active": true، وبعد ما الكود يتأكد من الشروط دي:
  1. الملف بيسجّل مقارنة على مجموعة مجمّدة (deploy_evidence) مع النتائج والقاعدة.
  2. deploy_evidence.no_regression = true و unit_tests = "pass" (قاعدة النشر).
  3. artifact_sha256 موجود ومطابق للبايتات الفعلية للـ artifact.
  4. مفيش نسخة تانية بنفس النوع بتقول active، ومفيش تغيير بايتات تحت رقم نسخة قديم.
  لو أي شرط فشل: الموديل الشغال بيفضل زي ما هو، والسبب بيتسجل في اللوج.
- الرجوع: رجّع الـ commit اللي شال الفلاج + restart. النسخة القديمة بتفضل مسجّلة.
"""
import base64
import hashlib
import json
import logging
import re
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import ModelRegistry, ScanType

log = logging.getLogger("phishscope.model_sync")

MODELS_DIR = Path(__file__).resolve().parents[2] / "models"
_METRICS_RE = re.compile(r"^(?P<name>[a-z0-9_]+)_v(?P<version>[0-9][A-Za-z0-9.\-]*)_metrics\.json$")
_TASK_BY_PREFIX = {"url": ScanType.url, "sms": ScanType.sms}


def _task_for(name: str):
    return _TASK_BY_PREFIX.get(name.split("_")[0])


def _resolve(rel: str) -> bool:
    path = MODELS_DIR.parent / rel
    return path.exists() or Path(str(path) + ".b64.part1").exists()


def _artifact_uri(name: str, version: str, metrics: dict | None = None) -> str | None:
    """مسار الـ artifact: الملف الثنائي أو أجزاء base64 النصية.

    ملف metrics يقدر يحدد artifact_uri بنفسه؛ غير كده بنشتق المسار من الاسم والنسخة.
    """
    declared = (metrics or {}).get("artifact_uri")
    if isinstance(declared, str) and declared and _resolve(declared):
        return declared
    rel = f"models/{name}_v{version}.joblib"
    if _resolve(rel):
        return rel
    return None


def _artifact_bytes(rel: str) -> bytes | None:
    path = MODELS_DIR.parent / rel
    if path.exists():
        return path.read_bytes()
    parts = sorted(path.parent.glob(path.name + ".b64.part*"))
    if not parts:
        return None
    text = "".join(p.read_text(encoding="utf-8").strip() for p in parts)
    return base64.b64decode(text)


def _sha256(rel: str) -> str | None:
    raw = _artifact_bytes(rel)
    return hashlib.sha256(raw).hexdigest() if raw is not None else None


def _loadable(uri: str) -> bool:
    from app.engine.ml_client import _load
    try:
        _load(uri)
        return True
    except Exception as exc:
        log.warning("model artifact %s did not load: %s", uri, exc)
        return False


def _activation_refusal(metrics: dict, uri: str, stored: dict | None) -> str | None:
    """يرجّع سبب رفض التفعيل، أو None لو كل شروط قاعدة النشر مستوفاة."""
    ev = metrics.get("deploy_evidence")
    if not isinstance(ev, dict) or not ev:
        return "no deploy_evidence recorded (staged only)"
    if ev.get("no_regression") is not True:
        return "deploy rule not met: no_regression is not true"
    if ev.get("unit_tests") != "pass":
        return f"deploy rule not met: unit_tests={ev.get('unit_tests')!r}"
    if not ev.get("candidate") or not ev.get("incumbent"):
        return "deploy rule not met: no candidate/incumbent comparison recorded"
    recorded = metrics.get("artifact_sha256")
    if not isinstance(recorded, str) or len(recorded) != 64:
        return "no artifact_sha256 recorded"
    actual = _sha256(uri)
    if actual is None:
        return "artifact bytes unreadable"
    if actual != recorded.lower():
        return f"artifact hash mismatch (recorded {recorded[:12]}…, actual {actual[:12]}…)"
    if isinstance(stored, dict):
        previous = stored.get("artifact_sha256")
        if isinstance(previous, str) and previous and previous.lower() != recorded.lower():
            return "artifact bytes changed under an existing version number"
    if not _loadable(uri):
        return "artifact not loadable"
    return None


def sync_models(db: Session) -> dict:
    """يسجّل كل موديل عنده ملف metrics (staging) ويفعّل اللي عدّى شروط النشر."""
    registered, activated, warnings, staged = 0, [], [], []
    wanted: dict[ScanType, list[tuple[str, str, dict, str]]] = {}
    for path in sorted(MODELS_DIR.glob("*_metrics.json")):
        m = _METRICS_RE.match(path.name)
        if not m:
            continue
        name, version = m.group("name"), m.group("version")
        task = _task_for(name)
        if task is None:
            continue
        try:
            metrics = json.loads(path.read_text(encoding="utf-8"))
        except Exception as exc:
            warnings.append(f"{path.name}: unreadable ({exc})")
            continue
        uri = _artifact_uri(name, version, metrics)
        if uri is None:
            warnings.append(f"{path.name}: artifact missing, skipped")
            continue
        row = db.execute(select(ModelRegistry).where(ModelRegistry.name == name,
                                                     ModelRegistry.version == version)).scalars().first()
        stored = row.metrics if row is not None else None
        recorded = metrics.get("artifact_sha256")
        if row is not None and isinstance(stored, dict) and stored.get("artifact_sha256") \
                and isinstance(recorded, str) and stored["artifact_sha256"].lower() != recorded.lower():
            warnings.append(f"{path.name}: refused, artifact bytes changed under an existing version")
            continue
        if row is None:
            db.add(ModelRegistry(name=name, version=version, task=task, framework="xgboost",
                                 artifact_uri=uri, metrics=metrics, is_active=False))
            registered += 1
        else:
            row.artifact_uri = uri
            row.metrics = metrics
        if metrics.get("active") is True:
            wanted.setdefault(task, []).append((name, version, metrics, uri))
        else:
            staged.append(f"{name} v{version}")
    db.commit()
    for task, items in wanted.items():
        if len(items) > 1:
            warnings.append(f"{task.value}: {len(items)} metrics files claim active, activation skipped")
            continue
        name, version, mets, uri = items[0]
        refusal = _activation_refusal(mets, uri, None)
        if refusal:
            warnings.append(f"{name} v{version}: refused ({refusal}), kept the current active model")
            continue
        for row in db.execute(select(ModelRegistry).where(ModelRegistry.task == task,
                                                          ModelRegistry.is_active.is_(True))).scalars():
            if (row.name, row.version) != (name, version):
                row.is_active = False
        target = db.execute(select(ModelRegistry).where(ModelRegistry.name == name,
                                                        ModelRegistry.version == version)).scalars().first()
        if target is not None and not target.is_active:
            target.is_active = True
            activated.append(f"{name} v{version}")
        db.commit()
    log.info("model sync: registered=%s activated=%s staged=%s warnings=%s",
             registered, activated, len(staged), warnings)
    return {"registered": registered, "activated": activated, "staged": staged, "warnings": warnings}
