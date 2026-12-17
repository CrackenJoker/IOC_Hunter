import numpy as np
from sqlalchemy import text
from .database import fetch_all

def temporal_trend():
    return fetch_all("""
      SELECT d.full_date AS date, COUNT(*)::int AS observations,
             COUNT(DISTINCT f.indicator_id)::int AS unique_indicators
      FROM fact_threat_observation f JOIN dim_date d ON d.date_id=f.date_id
      GROUP BY d.full_date ORDER BY d.full_date
    """)

def tld_ranking():
    return fetch_all("""
      SELECT t.tld, MAX(t.zone_size)::bigint AS zone_size,
             SUM(t.unique_reported_domains)::bigint AS reported_domains,
             ROUND(AVG(t.observed_abuse_rate),6)::float AS observed_abuse_rate,
             BOOL_AND(t.is_synthetic) AS synthetic
      FROM fact_tld_daily_metrics t GROUP BY t.tld
      ORDER BY observed_abuse_rate DESC NULLS LAST
    """)

def anomalies():
    rows = temporal_trend()
    if len(rows) < 4:
        return []
    values = np.array([r["observations"] for r in rows], dtype=float)
    mean, std = float(values.mean()), float(values.std())
    if std == 0:
        return []
    return [{"date":str(row["date"]),"observations":row["observations"],
             "z_score":round(float((row["observations"]-mean)/std),2),
             "interpretation":"Pico estatístico para investigação; não confirma incidente."}
            for row in rows if abs((row["observations"]-mean)/std) >= 1.5]

def threat_distribution():
    return fetch_all("""
      SELECT tt.threat_name AS threat_type, COUNT(*)::int AS total
      FROM fact_threat_observation f JOIN dim_threat_type tt USING(threat_type_id)
      GROUP BY tt.threat_name ORDER BY total DESC
    """)
