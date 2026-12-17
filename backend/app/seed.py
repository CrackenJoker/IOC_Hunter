import csv
from datetime import datetime
from pathlib import Path
from sqlalchemy import text
from .database import engine

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data"

def seed():
    with engine.begin() as conn:
        existing = conn.execute(text("SELECT COUNT(*) FROM fact_threat_observation WHERE is_synthetic=true")).scalar_one()
        if existing:
            return
        source_id = conn.execute(text("SELECT source_id FROM dim_source WHERE source_name='IOC Hunter Demo'")).scalar_one()
        run_id = conn.execute(text("""
          INSERT INTO fact_collection_run(source_id,status,records_received,records_loaded,is_synthetic,finished_at,notes)
          VALUES (:source,'completed',0,0,true,NOW(),'Carga inicial de demonstração; dados sintéticos')
          RETURNING collection_run_id
        """), {"source": source_id}).scalar_one()
        loaded = 0
        with (DATA / "sample_observations.csv").open(encoding="utf-8", newline="") as handle:
            for row in csv.DictReader(handle):
                observed = datetime.fromisoformat(row["observed_at"].replace("Z","+00:00"))
                date_id = int(observed.strftime("%Y%m%d"))
                conn.execute(text("""
                  INSERT INTO dim_date(date_id,full_date,year,month,day,quarter,week_of_year)
                  VALUES (:id,:date,:year,:month,:day,:quarter,:week) ON CONFLICT DO NOTHING
                """), {"id":date_id,"date":observed.date(),"year":observed.year,"month":observed.month,
                       "day":observed.day,"quarter":(observed.month-1)//3+1,"week":int(observed.strftime("%V"))})
                indicator_id = conn.execute(text("""
                  INSERT INTO dim_indicator(indicator_type,indicator_value,normalized_value,first_seen_at,last_seen_at)
                  VALUES (:kind,:value,:value,:observed,:observed)
                  ON CONFLICT(indicator_type,normalized_value) DO UPDATE SET last_seen_at=GREATEST(dim_indicator.last_seen_at,EXCLUDED.last_seen_at)
                  RETURNING indicator_id
                """), {"kind":row["indicator_type"],"value":row["indicator_value"],"observed":observed}).scalar_one()
                threat_id = conn.execute(text("""
                  INSERT INTO dim_threat_type(threat_name) VALUES (:name)
                  ON CONFLICT(threat_name) DO UPDATE SET threat_name=EXCLUDED.threat_name RETURNING threat_type_id
                """), {"name":row["threat_type"]}).scalar_one()
                conn.execute(text("""
                  INSERT INTO fact_threat_observation
                  (date_id,indicator_id,source_id,threat_type_id,observed_at,confidence,severity,report_count,notes,is_synthetic,collection_run_id)
                  VALUES (:date,:indicator,:source,:threat,:observed,:confidence,:severity,:reports,:notes,true,:run)
                """), {"date":date_id,"indicator":indicator_id,"source":source_id,"threat":threat_id,
                       "observed":observed,"confidence":int(row["confidence"]),"severity":row["severity"],
                       "reports":int(row["report_count"]),"notes":row.get("notes",""),"run":run_id})
                loaded += 1
        with (DATA / "sample_tld_metrics.csv").open(encoding="utf-8", newline="") as handle:
            for row in csv.DictReader(handle):
                day = datetime.fromisoformat(row["date"]).date()
                date_id = int(day.strftime("%Y%m%d"))
                conn.execute(text("""
                  INSERT INTO dim_date(date_id,full_date,year,month,day,quarter,week_of_year)
                  VALUES (:id,:date,:year,:month,:day,:quarter,:week) ON CONFLICT DO NOTHING
                """), {"id":date_id,"date":day,"year":day.year,"month":day.month,"day":day.day,
                       "quarter":(day.month-1)//3+1,"week":int(day.strftime("%V"))})
                conn.execute(text("""
                  INSERT INTO fact_tld_daily_metrics(date_id,source_id,tld,zone_size,unique_reported_domains,is_synthetic)
                  VALUES (:date,:source,:tld,:zone,:reported,true) ON CONFLICT(date_id,source_id,tld) DO NOTHING
                """), {"date":date_id,"source":source_id,"tld":row["tld"],"zone":int(row["zone_size"]),
                       "reported":int(row["unique_reported_domains"])})
        conn.execute(text("UPDATE fact_collection_run SET records_received=:n,records_loaded=:n WHERE collection_run_id=:id"),
                     {"n":loaded,"id":run_id})

if __name__ == "__main__":
    seed()
