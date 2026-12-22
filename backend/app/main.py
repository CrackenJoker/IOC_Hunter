from pathlib import Path
from fastapi import FastAPI, HTTPException, UploadFile, File, Query
from pydantic import BaseModel, Field
from .threat_intel import enrich_indicator
from fastapi.responses import FileResponse, StreamingResponse
from sqlalchemy import text
from .database import engine, fetch_all, fetch_one
from .etl import ingest_csv_bytes
from .site_intel_etl import ingest_site_excel_bytes
from .analytics import temporal_trend, tld_ranking, anomalies, threat_distribution, cluster_indicators, association_rules

ROOT = Path(__file__).resolve().parents[2]
FRONTEND = ROOT / "frontend"
app = FastAPI(title="IOC_Hunter API", version="1.1.0",
              description="Cyber Threat Intelligence, Data Warehouse e Data Mining")

@app.get("/", include_in_schema=False)
def home():
    return FileResponse(FRONTEND / "index.html", headers={"Cache-Control":"no-store, no-cache, must-revalidate, max-age=0"})

@app.get("/assets/{filename}", include_in_schema=False)
def assets(filename: str):
    if filename not in {"styles.css", "app.js"}:
        raise HTTPException(404, "Asset não encontrado")
    return FileResponse(FRONTEND / filename, headers={"Cache-Control":"no-store, no-cache, must-revalidate, max-age=0"})

@app.get("/api/health")
def health():
    with engine.connect() as conn:
        conn.execute(text("SELECT 1"))
    return {"status":"ok","service":"ioc-hunter-api","database":"connected"}

class EnrichmentRequest(BaseModel):
    indicator_type: str = Field(pattern="^(ipv4|ipv6|domain|url|hash)$")
    indicator_value: str = Field(min_length=1, max_length=2048)

@app.post("/api/enrich")
async def enrich(request: EnrichmentRequest):
    try:
        return await enrich_indicator(request.indicator_type, request.indicator_value)
    except ValueError as exc:
        raise HTTPException(422, str(exc))

@app.get("/api/overview")
def overview():
    return fetch_one("""
      SELECT COUNT(DISTINCT i.indicator_id)::int AS total_indicators,
        COUNT(f.observation_id)::int AS total_observations,
        COUNT(DISTINCT f.source_id)::int AS active_sources,
        COUNT(*) FILTER (WHERE f.severity IN ('high','critical'))::int AS high_priority,
        COUNT(*) FILTER (WHERE f.is_synthetic)::int AS synthetic_observations
      FROM fact_threat_observation f JOIN dim_indicator i USING(indicator_id)
    """) or {}

@app.get("/api/observations")
def observations(q: str = "", kind: str = "", severity: str = "", limit: int = Query(100, ge=1, le=500)):
    return fetch_all("""
      SELECT f.observation_id, i.indicator_type, i.indicator_value, s.source_name,
        tt.threat_name AS threat_type, f.observed_at, f.confidence, f.severity,
        f.report_count, f.notes, f.is_synthetic
      FROM fact_threat_observation f
      JOIN dim_indicator i USING(indicator_id)
      JOIN dim_source s USING(source_id)
      JOIN dim_threat_type tt USING(threat_type_id)
      WHERE (:q='' OR i.indicator_value ILIKE :like_q OR s.source_name ILIKE :like_q)
        AND (:kind='' OR i.indicator_type=:kind)
        AND (:severity='' OR f.severity=:severity)
      ORDER BY f.observed_at DESC LIMIT :limit
    """, {"q":q,"like_q":f"%{q}%","kind":kind,"severity":severity,"limit":limit})

@app.get("/api/sources")
def sources():
    return fetch_all("""
      SELECT s.source_id,s.source_name,s.source_category,s.description,s.is_active,
        COUNT(f.observation_id)::int AS observations,
        COALESCE(BOOL_OR(f.is_synthetic),false) AS has_synthetic_data
      FROM dim_source s LEFT JOIN fact_threat_observation f USING(source_id)
      GROUP BY s.source_id ORDER BY s.source_name
    """)

@app.get("/api/collections")
def collections():
    return fetch_all("""
      SELECT r.collection_run_id,s.source_name,r.started_at,r.finished_at,r.status,
       r.records_received,r.records_loaded,r.records_rejected,r.is_synthetic,r.notes
      FROM fact_collection_run r LEFT JOIN dim_source s USING(source_id)
      ORDER BY r.started_at DESC LIMIT 100
    """)

@app.get("/api/analytics")
def analytics():
    return {"trend":temporal_trend(),"distribution":threat_distribution(),
            "tlds":tld_ranking(),"anomalies":anomalies(),
            "clusters":cluster_indicators(),"associations":association_rules(),
            "notice":"Anomalias, agrupamentos e reputação são sinais para investigação, não confirmação de ameaça."}

@app.post("/api/ingest/csv")
async def ingest_csv(file: UploadFile = File(...)):
    if not file.filename.lower().endswith(".csv"):
        raise HTTPException(400, "Envie um ficheiro .csv")
    content = await file.read()
    if len(content) > 5_000_000:
        raise HTTPException(413, "Ficheiro excede o limite de 5 MB")
    try:
        return ingest_csv_bytes(content, file.filename)
    except Exception as exc:
        raise HTTPException(400, str(exc))

@app.post("/api/ingest/excel")
async def ingest_excel(file: UploadFile = File(...)):
    if not file.filename or not file.filename.lower().endswith(".xlsx"):
        raise HTTPException(400, "Envie um ficheiro .xlsx")
    content = await file.read()
    if len(content) > 5_000_000:
        raise HTTPException(413, "Ficheiro excede o limite de 5 MB")
    try:
        return ingest_site_excel_bytes(content, file.filename)
    except Exception as exc:
        raise HTTPException(400, str(exc))

@app.get("/api/site-observations")
def site_observations(classification: str = "", q: str = "", limit: int = Query(100, ge=1, le=500)):
    return fetch_all("""
      SELECT f.site_observation_id, f.observed_at, d.domain_name, c.classification,
        f.ip_address::text AS ip_address, t.tld, p.provider_name, co.country_name,
        f.domain_age_days, f.ssl_validity_days, f.login_form_detected,
        f.login_detected, f.virustotal_alert_count, f.virustotal_alert_band,
        src.telemetry_source, r.data_origin
      FROM fact_site_observation f
      JOIN dim_site_domain d USING(site_domain_id)
      JOIN dim_site_classification c USING(site_classification_id)
      JOIN dim_site_tld t USING(site_tld_id)
      JOIN dim_site_provider p USING(site_provider_id)
      JOIN dim_site_country co USING(site_country_id)
      JOIN dim_site_source src USING(site_source_id)
      JOIN fact_site_import_run r USING(import_run_id)
      WHERE (:classification='' OR c.classification=:classification)
        AND (:q='' OR d.domain_name ILIKE :like_q OR f.ip_address::text ILIKE :like_q)
      ORDER BY f.observed_at DESC LIMIT :limit
    """, {"classification":classification,"q":q,"like_q":f"%{q}%","limit":limit})

@app.get("/api/site-analytics")
def site_analytics(
    start_date: str | None = Query(None, description="Data inicial (AAAA-MM-DD)"),
    end_date: str | None = Query(None, description="Data final (AAAA-MM-DD)"),
    classification: str = "",
    domain: str = "",
    vt_band: str = "",
    login_form: bool | None = None,
):
    """Analytics interactivo sobre observações importadas; não representa tráfego ou ataques."""
    from datetime import date
    try:
        start = date.fromisoformat(start_date) if start_date else None
        end = date.fromisoformat(end_date) if end_date else None
    except ValueError:
        raise HTTPException(422, "Datas inválidas. Usa o formato AAAA-MM-DD.")
    if start and end and start > end:
        raise HTTPException(422, "A data inicial não pode ser posterior à data final.")

    params = {
        "start_date": start.isoformat() if start else None,
        "end_date": end.isoformat() if end else None,
        "classification": classification,
        "domain": domain,
        "vt_band": vt_band,
        "login_form": login_form,
    }
    filters = """
      (CAST(:start_date AS date) IS NULL OR f.observed_at >= CAST(:start_date AS date))
      AND (CAST(:end_date AS date) IS NULL OR f.observed_at < CAST(:end_date AS date) + INTERVAL '1 day')
      AND (:classification = '' OR c.classification = :classification)
      AND (:domain = '' OR d.domain_name = :domain)
      AND (:vt_band = '' OR f.virustotal_alert_band = :vt_band)
      AND (CAST(:login_form AS boolean) IS NULL OR f.login_form_detected = CAST(:login_form AS boolean))
    """
    joins = """
      JOIN dim_site_domain d USING(site_domain_id)
      JOIN dim_site_classification c USING(site_classification_id)
    """
    summary = fetch_one(f"""
      SELECT COUNT(*)::int AS total_observations,
        COUNT(DISTINCT f.site_domain_id)::int AS unique_domains,
        COUNT(DISTINCT f.site_domain_id) FILTER (WHERE c.classification='Fraudulento')::int AS fraudulent_domains,
        COUNT(*) FILTER (WHERE f.login_form_detected)::int AS login_forms,
        COALESCE(SUM(f.virustotal_alert_count),0)::int AS virustotal_alerts
      FROM fact_site_observation f
      {joins}
      WHERE {filters}
    """, params) or {}
    trend = fetch_all(f"""
      SELECT DATE_TRUNC('day', f.observed_at)::date AS date, COUNT(*)::int AS observations
      FROM fact_site_observation f
      {joins}
      WHERE {filters}
      GROUP BY DATE_TRUNC('day', f.observed_at)::date ORDER BY date
    """, params)
    top_domains = fetch_all(f"""
      SELECT d.domain_name, COUNT(*)::int AS observations,
        MAX(f.virustotal_alert_count)::int AS max_vt_alerts,
        MAX(c.classification) AS classification
      FROM fact_site_observation f
      {joins}
      WHERE {filters}
      GROUP BY d.domain_name ORDER BY observations DESC, d.domain_name LIMIT 10
    """, params)
    classifications = fetch_all(f"""
      SELECT c.classification, COUNT(DISTINCT f.site_domain_id)::int AS total
      FROM fact_site_observation f
      {joins}
      WHERE {filters}
      GROUP BY c.classification ORDER BY total DESC
    """, params)
    vt_bands = fetch_all(f"""
      SELECT f.virustotal_alert_band AS band, COUNT(*)::int AS total
      FROM fact_site_observation f
      {joins}
      WHERE {filters}
      GROUP BY f.virustotal_alert_band ORDER BY total DESC
    """, params)
    login = fetch_all(f"""
      SELECT CASE WHEN f.login_form_detected THEN 'Formulário de login detectado'
                  ELSE 'Sem formulário de login detectado' END AS category,
        f.login_form_detected AS value, COUNT(*)::int AS total
      FROM fact_site_observation f
      {joins}
      WHERE {filters}
      GROUP BY f.login_form_detected ORDER BY total DESC
    """, params)
    return {
        "filters": params, "summary": summary, "trend": trend,
        "top_domains": top_domains, "classifications": classifications,
        "vt_bands": vt_bands, "login": login,
        "notice": "Observações de recolha não equivalem a visitas reais nem comprovam ataques ou compromissos.",
    }


@app.get("/api/site-imports")
def site_imports():
    return fetch_all("""
      SELECT import_run_id,file_name,imported_at,records_received,records_loaded,
        records_skipped,data_origin
      FROM fact_site_import_run ORDER BY imported_at DESC LIMIT 50
    """)

@app.get("/api/export/observations")
def export_observations():
    import csv, io
    rows = fetch_all("""
      SELECT i.indicator_type,i.indicator_value,s.source_name,tt.threat_name,
        f.observed_at,f.confidence,f.severity,f.report_count,f.is_synthetic
      FROM fact_threat_observation f JOIN dim_indicator i USING(indicator_id)
      JOIN dim_source s USING(source_id) JOIN dim_threat_type tt USING(threat_type_id)
      ORDER BY f.observed_at DESC
    """)
    output = io.StringIO()
    fields = list(rows[0].keys()) if rows else ["indicator_type","indicator_value","source_name","threat_name","observed_at","confidence","severity","report_count","is_synthetic"]
    writer = csv.DictWriter(output, fieldnames=fields)
    writer.writeheader()
    for row in rows:
        safe = dict(row)
        for key, value in safe.items():
            if isinstance(value, str) and value[:1] in ("=", "+", "-", "@"):
                safe[key] = "'" + value
        writer.writerow(safe)
    output.seek(0)
    return StreamingResponse(iter([output.getvalue()]), media_type="text/csv",
      headers={"Content-Disposition":"attachment; filename=ioc-hunter-observations.csv"})
