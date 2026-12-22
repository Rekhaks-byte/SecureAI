import os

from fastapi import APIRouter, Depends, File, UploadFile
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.api.deps import check_access
from app.core.config import settings
from app.core.errors import AppError
from app.database import crud
from app.database.session import get_db
from app.ml.model_store import store
from app.schemas.schemas import AssistantRequest, MessageRequest, QrRequest, UrlRequest
from app.security.uploads import save_apk_temp
from app.security.validators import InvalidInput
from app.services import assistant_service, demo_service
from app.services.apk_service import analyse_apk
from app.services.message_service import scan_message
from app.services.qr_service import scan_qr
from app.services.url_service import scan_url

router = APIRouter(prefix="/api")
guard = [Depends(check_access)]


def _run(fn, *a):
    try:
        return fn(*a)
    except InvalidInput as e:
        raise AppError("invalid_input", str(e), 422)


@router.get("/health")
def health(db: Session = Depends(get_db)):
    db.execute(text("SELECT 1"))
    return {"status": "ok", "model_loaded": store.available, "database": "ok",
            "mode": "ml+rules" if store.available else "rules-only"}


from pydantic import BaseModel as _BM
from app.models.scan import Feedback as _FB
from urllib.parse import urlparse as _up


class FeedbackReq(_BM):
    scan_type: str = ""
    risk_score: int = 0
    risk_level: str = ""
    answer: str = ""
    actual: str = ""
    domain: str = ""


@router.post("/feedback", dependencies=guard)
def feedback_ep(req: FeedbackReq, db: Session = Depends(get_db)):
    if req.answer not in ("correct", "wrong") or req.actual not in ("", "scam", "safe"):
        return {"ok": False, "error": "bad value"}
    d = req.domain.strip().lower()[:200]
    if "//" in d:
        d = _up(d).hostname or ""
    d = d.split("/")[0][:100]
    db.add(_FB(scan_type=req.scan_type[:16], risk_score=req.risk_score, risk_level=req.risk_level[:16],
               user_answer=req.answer, actual=req.actual or None, domain=d or None))
    db.commit()
    return {"ok": True}


@router.get("/feedback/summary")
def feedback_summary(db: Session = Depends(get_db)):
    rows = db.query(_FB).all()
    wrong = [x for x in rows if x.user_answer == "wrong"]
    return {"total": len(rows), "wrong": len(wrong), "correct": len(rows) - len(wrong),
            "wrong_domains": sorted({x.domain for x in wrong if x.domain})[:50]}


@router.post("/scan-url", dependencies=guard)
def scan_url_ep(req: UrlRequest, db: Session = Depends(get_db)):
    return crud.save_scan(db, _run(scan_url, req.url))


@router.post("/scan-qr", dependencies=guard)
def scan_qr_ep(req: QrRequest, db: Session = Depends(get_db)):
    return crud.save_scan(db, _run(scan_qr, req.payload))


@router.post("/scan-message", dependencies=guard)
def scan_message_ep(req: MessageRequest, db: Session = Depends(get_db)):
    return crud.save_scan(db, _run(scan_message, req.text))


@router.post("/analyze-apk", dependencies=guard)
async def analyze_apk_ep(file: UploadFile = File(...), db: Session = Depends(get_db)):
    path = await save_apk_temp(file)
    try:
        return crud.save_scan(db, analyse_apk(path, file.filename))
    finally:
        if os.path.exists(path):
            os.remove(path)


@router.get("/history", dependencies=guard)
def history(scan_type: str | None = None, limit: int = 50, offset: int = 0, db: Session = Depends(get_db)):
    return crud.list_scans(db, scan_type, min(limit, 200), offset)


@router.get("/history/{sid}", dependencies=guard)
def history_item(sid: int, db: Session = Depends(get_db)):
    r = crud.get_scan(db, sid)
    if not r:
        raise AppError("not_found", "Scan not found.", 404)
    return r


@router.delete("/history", dependencies=guard)
def clear_history(db: Session = Depends(get_db)):
    return {"deleted": crud.clear(db)}


@router.get("/stats", dependencies=guard)
def stats(db: Session = Depends(get_db)):
    return crud.stats(db)


@router.get("/model-info", dependencies=guard)
def model_info():
    return {"model_loaded": store.available, "meta": {k: v for k, v in store.meta.items() if k != "legit_medians"},
            "risk_engine": {"safe_max": settings.safe_max, "suspicious_max": settings.suspicious_max,
                            "high_max": settings.high_max, "ml_weight": settings.ml_weight,
                            "rule_weight": settings.rule_weight,
                            "min_signals_high": settings.min_signals_high,
                            "min_signals_critical": settings.min_signals_critical},
            "apk_engine": {"type": "STATIC_RISK_ANALYSIS", "ml_malware_classifier": False}}


@router.post("/assistant", dependencies=guard)
def assistant(req: AssistantRequest, db: Session = Depends(get_db)):
    scan = crud.get_scan(db, req.scan_id) if req.scan_id else None
    return assistant_service.answer(req.question, scan)


@router.get("/demo/samples", dependencies=guard)
def demo_samples():
    return {"label": "SYNTHETIC TEST DATA", "samples": demo_service.SAMPLES,
            "apks": ["benign_notes", "caution_social", "malicious_pattern"]}


@router.post("/demo/apk/{key}", dependencies=guard)
def demo_apk(key: str, db: Session = Depends(get_db)):
    try:
        path = demo_service.demo_apk_path(key)
    except KeyError:
        raise AppError("not_found", "Unknown demo APK.", 404)
    try:
        r = analyse_apk(path)
        r["target"] = f"{r['target']} (demo: {key})"
        return crud.save_scan(db, r, is_demo=True)
    finally:
        os.remove(path)
