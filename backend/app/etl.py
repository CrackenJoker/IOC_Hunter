import io
import re
import ipaddress
import pandas as pd
from datetime import datetime, timezone
from sqlalchemy import text
from .database import engine

REQUIRED = {"indicator_type", "indicator_value", "source_name", "observed_at"}
ALLOWED_TYPES = {"domain", "ipv4", "ipv6", "email", "url", "hash"}
ALLOWED_SEVERITIES = {"info", "low", "medium", "high", "critical"}

def normalize_indicator(kind: str, value: str) -> str:
    value = str(value).strip()
    if kind in {"ipv4", "ipv6"}:
        return str(ipaddress.ip_address(value))
    if kind == "domain":
        value = value.rstrip(".").lower()
        if len(value) > 253 or not re.fullmatch(r"(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(\.([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?))*", value):
            raise ValueError("Domínio inválido")
        return value
    if kind == "email":
        value = value.lower()
        if "@" not in value or value.count("@") != 1:
            raise ValueError("Email inválido")
        return value
    if kind == "url":
        return value
    if kind == "hash":
        value = value.lower()
        if not re.fullmatch(r"[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64}", value):
            raise ValueError("Hash deve ser MD5, SHA1 ou SHA256 hexadecimal")
        return value
    raise ValueError("Tipo de indicador não suportado")

def ingest_csv_bytes(content: bytes, filename: str = "upload.csv") -> dict:
    df = pd.read_csv(io.BytesIO(content))
    missing = REQUIRED - set(df.columns)
    if missing:
        raise ValueError("Colunas obrigatórias em falta: " + ", ".join(sorted(missing)))
    accepted, rejected, errors = 0, 0, []
    started = datetime.now(timezone.utc)
    with engine.begin() as conn:
        run = conn.execute(text("""
            INSERT INTO fact_collection_run
            (source_id, started_at, status, records_received, records_loaded, records_rejected, is_synthetic, notes)
            VALUES (NULL, :started, 'running', 0, 0, 0, false, :notes) RETURNING collection_run_id
        """), {"started": started, "notes": f"Importação manual: {filename}"}).scalar_one()
        for idx, row in df.iterrows():
            try:
                kind = str(row["indicator_type"]).strip().lower()
                if kind not in ALLOWED_TYPES:
                    raise ValueError("Tipo de indicador não suportado")
                value = normalize_indicator(kind, row["indicator_value"])
                source_name = str(row["source_name"]).strip()
                if not source_name or source_name.lower() == "nan":
                    raise ValueError("Fonte vazia")
                observed = pd.to_datetime(row["observed_at"], utc=True, errors="raise").to_pydatetime()
                threat = str(row.get("threat_type", "unknown"))
                severity = str(row.get("severity", "info")).lower()
                if severity not in ALLOWED_SEVERITIES:
                    severity = "info"
                confidence = int(row.get("confidence", 0) or 0)
                confidence = max(0, min(100, confidence))
                reports = max(1, int(row.get("report_count", 1) or 1))
                source_id = conn.execute(text("""
                    INSERT INTO dim_source(source_name, source_category, is_active)
                    VALUES (:name, 'import', true)
                    ON CONFLICT (source_name) DO UPDATE SET source_name=EXCLUDED.source_name
                    RETURNING source_id
                """), {"name": source_name}).scalar_one()
                threat_id = conn.execute(text("""
                    INSERT INTO dim_threat_type(threat_name)
                    VALUES (:name) ON CONFLICT (threat_name) DO UPDATE SET threat_name=EXCLUDED.threat_name
                    RETURNING threat_type_id
                """), {"name": threat}).scalar_one()
                indicator_id = conn.execute(text("""
                    INSERT INTO dim_indicator(indicator_type, indicator_value, normalized_value, first_seen_at, last_seen_at)
                    VALUES (:kind, :value, :value, :observed, :observed)
                    ON CONFLICT (indicator_type, normalized_value)
                    DO UPDATE SET last_seen_at=GREATEST(dim_indicator.last_seen_at, EXCLUDED.last_seen_at)
                    RETURNING indicator_id
                """), {"kind": kind, "value": value, "observed": observed}).scalar_one()
                date_id = int(observed.strftime("%Y%m%d"))
                conn.execute(text("""
                    INSERT INTO dim_date(date_id, full_date, year, month, day, quarter, week_of_year)
                    VALUES (:id, :date, :year, :month, :day, :quarter, :week)
                    ON CONFLICT (date_id) DO NOTHING
                """), {"id": date_id, "date": observed.date(), "year": observed.year, "month": observed.month,
                       "day": observed.day, "quarter": (observed.month-1)//3+1, "week": int(observed.strftime("%V"))})
                conn.execute(text("""
                    INSERT INTO fact_threat_observation
                    (date_id, indicator_id, source_id, threat_type_id, observed_at, confidence,
                     severity, report_count, notes, is_synthetic, collection_run_id)
                    VALUES (:date_id, :indicator_id, :source_id, :threat_id, :observed, :confidence,
                            :severity, :reports, :notes, false, :run)
                """), {"date_id": date_id, "indicator_id": indicator_id, "source_id": source_id,
                       "threat_id": threat_id, "observed": observed, "confidence": confidence,
                       "severity": severity, "reports": reports, "notes": str(row.get("notes", ""))[:1000], "run": run})
                accepted += 1
            except Exception as exc:
                rejected += 1
                if len(errors) < 20:
                    errors.append({"row": int(idx)+2, "error": str(exc)})
        conn.execute(text("""
            UPDATE fact_collection_run SET finished_at=:finished, status=:status,
            records_received=:received, records_loaded=:loaded, records_rejected=:rejected
            WHERE collection_run_id=:run
        """), {"finished": datetime.now(timezone.utc), "status": "completed" if rejected == 0 else ("partial" if accepted else "failed"),
               "received": len(df), "loaded": accepted, "rejected": rejected, "run": run})
    return {"collection_run_id": run, "received": len(df), "loaded": accepted, "rejected": rejected, "errors": errors}
