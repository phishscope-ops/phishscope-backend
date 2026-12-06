"""Model activation from committed metrics files — no manual DB edits.

القاعدة: ملف metrics مرفوع مع الـ artifact هو المصدر الوحيد للحقيقة.
- كل ملف models/<name>_v<version>_metrics.json بيسجّل صف في model_registry.
- التفعيل بيحصل لو الملف فيه "active": true، وواحد بس لكل نوع فحص.
- لو الـ artifact مش موجود أو مش بيتحمّل، الموديل الشغال بيفضل زي ما هو (مش بنوقع الخدمة).
- الرجوع: رجّع الـ commit اللي شال الفلاج + restart. النسخة القديمة بتفضل مسجّلة وموجودة.
"""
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


def _task_for(name: str) -> ScanType | None:
    return _TASK_BY_PREFIX.get(name.split("_")[0])


def _resolve(rel: str) -> bool:
    path = MODELS_DIR.parent / rel
    return path.exists() or Path(str(path) + ".b64.part1").exists()


def _artifact_uri(name: str, version: str, metrics: dict | None = None) -> str | None:
    """مسار الـ artifact للنسخة دي: الملف الثنائي أو أجزاء base64 النصية.

    ملف metrics يقدر يحدد artifact_uri بنفسه (مفيد للنسخ التجريبية أو لما اسم الملف
    مش مطابق لرقم النسخة) — وبنرجع للمسار المشتق من الاسم لو مفيش تحديد.
    """
    declared = (metrics or {}).get("artifact_uri")
    if isinstance(declared, str) and declared and _resolve(declared):
        return declared
    rel = f"models/{name}_v{version}.joblib"
    path = MODELS_DIR.parent / rel
    if path.exists() or Path(str(path) + ".b64.part1").exists():
        return rel
    return None


def _loadable(uri: str) -> bool:
    from app.engine.ml_client import _load
    try:
        _load(uri)
        return True
    except Exception as exc:
        log.warning("model artifact %s did not load: %s", uri, exc)
        return False


def sync_models(db: Session) -> dict:
    """يسجّل كل موديل عنده ملف metrics، ويفعّل اللي ملفه فيه active: true."""
    registered, activated, warnings = 0, [], []
    wanted: dict[ScanType, list[tuple[str, str]]] = {}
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
        if row is None:
            db.add(ModelRegistry(name=name, version=version, task=task, framework="xgboost",
                                 artifact_uri=uri, metrics=metrics, is_active=False))
            registered += 1
        else:
            row.artifact_uri = uri
            row.metrics = metrics
        if metrics.get("active") is True:
            wanted.setdefault(task, []).append((name, version, metrics))
    db.commit()
    for task, items in wanted.items():
        if len(items) > 1:
            warnings.append(f"{task.value}: more than one active:true metrics file, activation skipped")
            continue
        name, version, mets = items[0]
        uri = _artifact_uri(name, version, mets)
        if uri is None or not _loadable(uri):
            warnings.append(f"{name} {version}: artifact not loadable, kept the current active model")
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
    log.info("model sync: registered=%s activated=%s warnings=%s", registered, activated, warnings)
    return {"registered": registered, "activated": activated, "warnings": warnings}
