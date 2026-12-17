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

def cluster_indicators():
    rows = fetch_all("""
      SELECT i.indicator_id, i.indicator_type, i.indicator_value,
        AVG(f.confidence)::float AS avg_confidence,
        SUM(f.report_count)::float AS reports,
        COUNT(*)::int AS observations
      FROM dim_indicator i JOIN fact_threat_observation f USING(indicator_id)
      GROUP BY i.indicator_id ORDER BY i.indicator_id
    """)
    if not rows:
        return []
    features = np.array([[r["avg_confidence"], np.log1p(r["reports"]), r["observations"]]
                         for r in rows], dtype=float)
    means, scales = features.mean(axis=0), features.std(axis=0)
    scales[scales == 0] = 1.0
    matrix = (features - means) / scales
    k = min(3, len(rows))
    centers = matrix[np.linspace(0, len(rows)-1, k, dtype=int)].copy()
    labels = np.zeros(len(rows), dtype=int)
    for _ in range(40):
        distances = ((matrix[:, None, :] - centers[None, :, :]) ** 2).sum(axis=2)
        next_labels = distances.argmin(axis=1)
        if np.array_equal(next_labels, labels):
            break
        labels = next_labels
        for cluster_id in range(k):
            members = matrix[labels == cluster_id]
            if len(members):
                centers[cluster_id] = members.mean(axis=0)
    result = []
    for cluster_id in range(k):
        members = [rows[i] for i in range(len(rows)) if labels[i] == cluster_id]
        if not members:
            continue
        result.append({
            "cluster": cluster_id + 1,
            "indicators": len(members),
            "avg_confidence": round(float(np.mean([m["avg_confidence"] for m in members])), 1),
            "total_reports": int(sum(m["reports"] for m in members)),
            "types": sorted({m["indicator_type"] for m in members}),
            "examples": [m["indicator_value"] for m in members[:3]],
        })
    return result

def association_rules():
    rows = fetch_all("""
      SELECT i.indicator_type, tt.threat_name AS threat_type, COUNT(*)::int AS observations
      FROM fact_threat_observation f
      JOIN dim_indicator i USING(indicator_id)
      JOIN dim_threat_type tt USING(threat_type_id)
      GROUP BY i.indicator_type, tt.threat_name
    """)
    total = sum(r["observations"] for r in rows)
    if not total:
        return []
    type_totals, threat_totals = {}, {}
    for row in rows:
        type_totals[row["indicator_type"]] = type_totals.get(row["indicator_type"], 0) + row["observations"]
        threat_totals[row["threat_type"]] = threat_totals.get(row["threat_type"], 0) + row["observations"]
    result = []
    for row in rows:
        support = row["observations"] / total
        confidence = row["observations"] / type_totals[row["indicator_type"]]
        expected = threat_totals[row["threat_type"]] / total
        result.append({
            "indicator_type": row["indicator_type"], "threat_type": row["threat_type"],
            "observations": row["observations"], "support": round(support, 3),
            "confidence": round(confidence, 3),
            "lift": round(confidence / expected, 2) if expected else 0,
        })
    return sorted(result, key=lambda r: (r["lift"], r["observations"]), reverse=True)[:10]
