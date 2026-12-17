"""Owner-only admin surface: overview, plus a temporary full-data export.

Everything here answers 404 unless the matching environment variable is set, and 401 without the
right header value. Read-only: no endpoint writes to the database."""
import base64
import gzip
import hmac
import json
import os
import time
import zlib
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse, StreamingResponse
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from app.core.database import Base, get_db
from app.models import Analysis, AuditLog, User, UserSession

router = APIRouter(tags=["admin"])
_fails: dict[str, list[float]] = {}


def _check(request: Request) -> None:
    token = os.environ.get("ADMIN_TOKEN", "")
    if len(token) < 24:
        raise HTTPException(404, "Not Found")
    xff = request.headers.get("x-forwarded-for", "").split(",")[0].strip()
    ip = xff or (request.client.host if request.client else "?")
    now = time.time()
    recent = [t for t in _fails.get(ip, []) if now - t < 900]
    if len(recent) >= 10:
        raise HTTPException(429, "Too many attempts")
    given = request.headers.get("x-admin-token", "")
    if not hmac.compare_digest(given.encode(), token.encode()):
        recent.append(now)
        _fails[ip] = recent
        raise HTTPException(401, "Unauthorized")


def _mask(e):
    if not e:
        return None
    u, _, d = e.partition("@")
    return u[:2] + "***@" + d


def _iso(d):
    return d.isoformat() if d else None


@router.get("/api/admin/overview")
def overview(request: Request, db: Session = Depends(get_db)):
    _check(request)
    now = datetime.now(timezone.utc)
    users = db.execute(select(User).order_by(User.created_at.desc())).scalars().all()
    counts = dict(db.execute(select(Analysis.user_id, func.count()).group_by(Analysis.user_id)).all())
    since = now - timedelta(days=14)
    signups = db.execute(select(func.date(User.created_at), func.count()).where(User.created_at >= since)
                         .group_by(func.date(User.created_at)).order_by(func.date(User.created_at))).all()
    scans = db.execute(select(func.date(Analysis.created_at), func.count()).where(Analysis.created_at >= since)
                       .group_by(func.date(Analysis.created_at)).order_by(func.date(Analysis.created_at))).all()
    events = db.execute(select(AuditLog).where(AuditLog.action.in_(
        ["register", "login_success", "login_failed", "login_failed_unknown", "account_locked"]))
        .order_by(AuditLog.created_at.desc()).limit(100)).scalars().all()
    emails = {u.id: u.email for u in users}
    ips = db.execute(select(UserSession.ip, func.count(), func.max(UserSession.created_at))
                     .group_by(UserSession.ip).order_by(func.count().desc()).limit(15)).all()
    failed24 = db.execute(select(func.count()).select_from(AuditLog).where(
        AuditLog.action.in_(["login_failed", "login_failed_unknown"]),
        AuditLog.created_at >= now - timedelta(hours=24))).scalar()
    return {
        "generated_at": _iso(now),
        "totals": {"users": len(users), "analyses": sum(counts.values()),
                   "failed_logins_24h": failed24,
                   "never_logged_in": sum(1 for u in users if not u.last_login_at)},
        "signups_per_day": [[str(d), c] for d, c in signups],
        "scans_per_day": [[str(d), c] for d, c in scans],
        "users": [{"email": _mask(u.email), "role": u.role.value, "active": u.is_active,
                   "created_at": _iso(u.created_at), "last_login_at": _iso(u.last_login_at),
                   "scans": counts.get(u.id, 0)} for u in users],
        "events": [{"at": _iso(e.created_at), "action": e.action, "email": _mask(emails.get(e.user_id)) if e.user_id else (e.metadata_ or {}).get("email_masked"),
                    "ip": e.ip} for e in events],
        "top_ips": [{"ip": i, "sessions": c, "last": _iso(m)} for i, c, m in ips],
    }


PAGE = """<!doctype html><html lang="ar" dir="rtl"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>PhishScope Admin</title><style>body{font-family:system-ui;background:#0d1117;color:#e6edf3;margin:16px}input,button{padding:10px;font-size:16px}
table{border-collapse:collapse;width:100%;margin:8px 0 20px;font-size:13px}td,th{border:1px solid #30363d;padding:5px;text-align:start}
.k{display:inline-block;background:#161b22;border-radius:8px;padding:10px 14px;margin:4px}h3{color:#58a6ff}.w{color:#f85149}</style>
<h2>لوحة PhishScope (للمالك فقط)</h2><input id=t type=password placeholder="Admin token" autocomplete=off><button onclick=go()>دخول</button>
<div id=o></div><script>
function esc(s){return String(s==null?'':s).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]))}
function tb(h,r){return '<table><tr>'+h.map(x=>'<th>'+x+'</th>').join('')+'</tr>'+r.map(x=>'<tr>'+x.map(y=>'<td>'+esc(y)+'</td>').join('')+'</tr>').join('')+'</table>'}
async function go(){const r=await fetch('/api/admin/overview',{headers:{'X-Admin-Token':document.getElementById('t').value}});
if(!r.ok){document.getElementById('o').innerHTML='<p class=w>مرفوض ('+r.status+')</p>';return}
const d=await r.json(),t=d.totals;let h='';
h+='<p><span class=k>مستخدمين: '+t.users+'</span><span class=k>فحوصات: '+t.analyses+'</span><span class=k>محاولات دخول فاشلة 24س: '+t.failed_logins_24h+'</span><span class=k>مسجلين ومادخلوش: '+t.never_logged_in+'</span></p>';
h+='<h3>تسجيلات جديدة (14 يوم)</h3>'+tb(['اليوم','العدد'],d.signups_per_day);
h+='<h3>فحوصات (14 يوم)</h3>'+tb(['اليوم','العدد'],d.scans_per_day);
h+='<h3>المستخدمين</h3>'+tb(['الايميل','دور','تسجيل','آخر دخول','فحوصات'],d.users.map(u=>[u.email,u.role,u.created_at,u.last_login_at,u.scans]));
h+='<h3>آخر الأحداث</h3>'+tb(['وقت','حدث','ايميل','IP'],d.events.map(e=>[e.at,e.action,e.email,e.ip]));
h+='<h3>IP</h3>'+tb(['IP','جلسات','آخر'],d.top_ips.map(i=>[i.ip,i.sessions,i.last]));
document.getElementById('o').innerHTML=h}</script></html>"""


@router.get("/admin", response_class=HTMLResponse, include_in_schema=False)
def admin_page(request: Request):
    if len(os.environ.get("ADMIN_TOKEN", "")) < 24:
        raise HTTPException(404, "Not Found")
    return HTMLResponse(PAGE, headers={"Cache-Control": "no-store"})


# --- temporary full-data export -------------------------------------------------
# Used once to move the database off Render before the free instance expires.
# Disabled (404) unless EXPORT_KEY is set; 401 without the matching header.

def _export_key() -> str:
    return os.environ.get("EXPORT_KEY", "")


def _jsonable(v):
    import datetime as _dt
    import decimal
    import uuid as _uuid
    if isinstance(v, (_dt.datetime, _dt.date, _dt.time)):
        return v.isoformat()
    if isinstance(v, decimal.Decimal):
        return str(v)
    if isinstance(v, (bytes, bytearray, memoryview)):
        return base64.b64encode(bytes(v)).decode()
    if isinstance(v, _uuid.UUID):
        return str(v)
    return v


def _export_tables():
    """FK-safe order: SQLAlchemy sorts tables by dependency."""
    return list(Base.metadata.sorted_tables)


def _gzip_stream(gen):
    comp = zlib.compressobj(6, zlib.DEFLATED, 31)   # 31 = gzip wrapper
    for chunk in gen:
        out = comp.compress(chunk)
        if out:
            yield out
    tail = comp.flush()
    if tail:
        yield tail


@router.get("/api/admin/export")
def export_all(request: Request, db: Session = Depends(get_db)):
    key = _export_key()
    if len(key) < 24:
        raise HTTPException(404, "Not Found")
    given = request.headers.get("x-export-key", "")
    if not hmac.compare_digest(given.encode(), key.encode()):
        raise HTTPException(401, "Unauthorized")

    tables = _export_tables()
    if db.bind.dialect.name == "postgresql":
        try:
            db.execute(text("SET LOCAL row_security = off"))
        except Exception:
            pass
    counts = {}
    for t in tables:
        counts[t.name] = db.execute(select(func.count()).select_from(t)).scalar_one()

    def lines():
        head = {"manifest": {"generated_at": datetime.now(timezone.utc).isoformat(),
                             "tables": [[t.name, counts[t.name]] for t in tables]}}
        yield (json.dumps(head) + "\n").encode()
        streamed = {}
        for t in tables:
            n = 0
            result = db.execute(select(t).execution_options(stream_results=True, yield_per=500))
            for row in result:
                n += 1
                rec = {k: _jsonable(v) for k, v in row._mapping.items()}
                yield (json.dumps({"t": t.name, "r": rec}, ensure_ascii=False) + "\n").encode()
            streamed[t.name] = n
        tail = {"trailer": {"streamed": streamed,
                            "complete": all(streamed[t.name] == counts[t.name] for t in tables)}}
        yield (json.dumps(tail) + "\n").encode()

    return StreamingResponse(_gzip_stream(lines()), media_type="application/gzip",
                             headers={"Content-Disposition": 'attachment; filename="phishscope-export.ndjson.gz"',
                                      "Cache-Control": "no-store"})
