from sqlalchemy import func

from app.models.scan import Scan


def save_scan(db, r: dict, is_demo=False) -> dict:
    row = Scan(scan_type=r["scan_type"], target=str(r["target"])[:512], prediction=r["prediction"],
               risk_score=r["risk_score"], risk_level=r["risk_level"], confidence=r.get("confidence"),
               is_demo=is_demo, explanation=r.get("explanation"), payload=r)
    db.add(row)
    db.commit()
    db.refresh(row)
    out = dict(r)
    out.update(id=row.id, created_at=row.created_at.isoformat(), is_demo=is_demo)
    row.payload = out
    db.commit()
    return out


def summary(row: Scan) -> dict:
    return {"id": row.id, "created_at": row.created_at.isoformat(), "scan_type": row.scan_type,
            "target": row.target, "prediction": row.prediction, "risk_score": row.risk_score,
            "risk_level": row.risk_level, "is_demo": row.is_demo}


def list_scans(db, scan_type=None, limit=50, offset=0):
    q = db.query(Scan)
    if scan_type:
        q = q.filter(Scan.scan_type == scan_type)
    return [summary(r) for r in q.order_by(Scan.id.desc()).offset(offset).limit(limit).all()]


def get_scan(db, sid: int):
    row = db.get(Scan, sid)
    return row.payload if row else None


def clear(db):
    n = db.query(Scan).delete()
    db.commit()
    return n


def stats(db):
    total = db.query(func.count(Scan.id)).scalar() or 0
    avg = db.query(func.avg(Scan.risk_score)).scalar()
    by_level = dict(db.query(Scan.risk_level, func.count(Scan.id)).group_by(Scan.risk_level).all())
    threats = sum(v for k, v in by_level.items() if k in ("HIGH RISK", "CRITICAL"))
    phishing = db.query(func.count(Scan.id)).filter(Scan.prediction == "PHISHING").scalar() or 0
    apk_risks = db.query(func.count(Scan.id)).filter(
        Scan.scan_type == "apk", Scan.risk_level.in_(["SUSPICIOUS", "HIGH RISK", "CRITICAL"])).scalar() or 0
    return {"total_scans": total, "threats": threats, "phishing_detections": phishing, "apk_risks": apk_risks,
            "by_level": by_level, "security_score": 100 if avg is None else round(100 - avg),
            "recent": list_scans(db, limit=5)}
