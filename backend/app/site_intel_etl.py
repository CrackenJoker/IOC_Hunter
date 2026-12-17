import hashlib
import io
import ipaddress
from datetime import datetime, timezone

import pandas as pd
from sqlalchemy import text
from .database import engine

SHEETS = {
    "Fato_Coleta": {"ID_Coleta", "Data", "Data_Hora", "ID_Dominio", "ID_Registrador",
        "ID_Provedor", "ID_Pais", "ID_SSL", "ID_HTTP", "ID_Fonte", "Endereco_IP",
        "Idade_Dominio_Dias", "Faixa_Idade_Dominio", "Validade_SSL_Dias",
        "Formulario_Login_Detectado", "Login_Detectado", "Alertas_VirusTotal", "Faixa_Alertas_VT"},
    "Dim_Dominio": {"ID_Dominio", "Dominio", "Tem_WWW", "ID_TLD", "ID_Classificacao"},
    "Dim_Calendario": {"Data", "Ano", "Mes", "Nome_Mes", "Ano_Mes", "Dia", "Semana_ISO", "Dia_Semana", "Fim_de_Semana"},
    "Dim_TLD": {"ID_TLD", "TLD", "Tipo_TLD"},
    "Dim_Registrador": {"ID_Registrador", "Registrador"},
    "Dim_Provedor": {"ID_Provedor", "ASN", "Nome_Provedor"},
    "Dim_Pais": {"ID_Pais", "Codigo_Pais", "Pais_Nome"},
    "Dim_Emissor_SSL": {"ID_SSL", "Emissor_SSL", "Tem_SSL"},
    "Dim_HTTP": {"ID_HTTP", "Status_HTTP", "Classe_HTTP"},
    "Dim_Fonte": {"ID_Fonte", "Fonte_Telemetria"},
    "Dim_Classificacao": {"ID_Classificacao", "Classificacao"},
}
MAX_WORKBOOK_BYTES = 5_000_000

def _records(df):
    return df.where(pd.notna(df), None).to_dict("records")

def _required_sheet(book, name, required):
    if name not in book.sheet_names:
        raise ValueError(f"Folha obrigatória em falta: {name}")
    df = pd.read_excel(book, sheet_name=name)
    missing = required - set(df.columns)
    if missing:
        raise ValueError(f"{name}: colunas em falta: {', '.join(sorted(missing))}")
    return df

def ingest_site_excel_bytes(content: bytes, filename: str) -> dict:
    if len(content) > MAX_WORKBOOK_BYTES:
        raise ValueError("O ficheiro excede o limite de 5 MB")
    fingerprint = hashlib.sha256(content).hexdigest()
    try:
        book = pd.ExcelFile(io.BytesIO(content), engine="openpyxl")
        data = {name: _required_sheet(book, name, cols) for name, cols in SHEETS.items()}
    except ValueError:
        raise
    except Exception as exc:
        raise ValueError(f"Não foi possível ler o Excel: {exc}") from exc

    fact = data["Fato_Coleta"]
    if fact.empty:
        raise ValueError("Fato_Coleta não contém registos")
    if fact["ID_Coleta"].isna().any() or fact["ID_Coleta"].duplicated().any():
        raise ValueError("ID_Coleta contém valores vazios ou duplicados")

    # Validate every foreign key before opening the write transaction.
    relations = [
        ("Fato_Coleta", "ID_Dominio", "Dim_Dominio", "ID_Dominio"),
        ("Fato_Coleta", "ID_Registrador", "Dim_Registrador", "ID_Registrador"),
        ("Fato_Coleta", "ID_Provedor", "Dim_Provedor", "ID_Provedor"),
        ("Fato_Coleta", "ID_Pais", "Dim_Pais", "ID_Pais"),
        ("Fato_Coleta", "ID_SSL", "Dim_Emissor_SSL", "ID_SSL"),
        ("Fato_Coleta", "ID_HTTP", "Dim_HTTP", "ID_HTTP"),
        ("Fato_Coleta", "ID_Fonte", "Dim_Fonte", "ID_Fonte"),
        ("Dim_Dominio", "ID_TLD", "Dim_TLD", "ID_TLD"),
        ("Dim_Dominio", "ID_Classificacao", "Dim_Classificacao", "ID_Classificacao"),
    ]
    for left, fk, right, pk in relations:
        missing = set(data[left][fk].dropna().astype(int)) - set(data[right][pk].dropna().astype(int))
        if missing:
            raise ValueError(f"Relação inválida: {left}.{fk} contém chaves sem correspondência em {right}.{pk}: {sorted(missing)[:10]}")

    calendar_dates = set(pd.to_datetime(data["Dim_Calendario"]["Data"]).dt.date)
    fact_dates = set(pd.to_datetime(fact["Data"]).dt.date)
    if not fact_dates.issubset(calendar_dates):
        raise ValueError("Dim_Calendario não contém todas as datas presentes em Fato_Coleta")

    for name, df in data.items():
        if df.isna().any().any():
            raise ValueError(f"A folha {name} contém campos vazios; corrija o ficheiro antes de importar")
    for value in data["Dim_Dominio"]["Dominio"].astype(str):
        if not value.strip() or len(value) > 253:
            raise ValueError(f"Domínio inválido na dimensão: {value!r}")
    for value in fact["Endereco_IP"].astype(str):
        try:
            ipaddress.ip_address(value.strip())
        except ValueError as exc:
            raise ValueError(f"Endereço IP inválido: {value}") from exc

    calendar = {pd.Timestamp(r["Data"]).date(): r for r in _records(data["Dim_Calendario"])}
    with engine.begin() as conn:
        existing = conn.execute(text("""
            SELECT import_run_id, records_received, records_loaded, records_skipped
            FROM fact_site_import_run WHERE dataset_fingerprint=:fp
        """), {"fp": fingerprint}).mappings().first()
        if existing:
            return {"import_run_id": existing["import_run_id"], "received": existing["records_received"],
                    "loaded": existing["records_loaded"], "skipped": existing["records_skipped"],
                    "already_imported": True, "message": "Este ficheiro já foi importado; não foram criadas duplicações."}

        run_id = conn.execute(text("""
            INSERT INTO fact_site_import_run(dataset_fingerprint,file_name,records_received,data_origin)
            VALUES (:fp,:name,:received,'unverified_upload') RETURNING import_run_id
        """), {"fp": fingerprint, "name": filename[:255], "received": len(fact)}).scalar_one()

        def upsert_dimension(df, source_column, source_id, table, target_id, values):
            # The Excel primary-key name (for example ID_TLD) is different
            # from the warehouse column name (for example source_tld_id).
            for row in _records(df):
                params = {
                    source_id: int(row[source_column]),
                    **{
                        column: (bool(row[excel_column]) if column == "has_ssl" else row[excel_column])
                        for column, excel_column in values.items()
                    },
                }
                columns = [source_id, *values.keys()]
                binds = [":" + column for column in columns]
                updates = ", ".join(f"{column}=EXCLUDED.{column}" for column in values)
                conn.execute(
                    text(
                        f"INSERT INTO {table} ({', '.join(columns)}) "
                        f"VALUES ({', '.join(binds)}) "
                        f"ON CONFLICT ({source_id}) DO UPDATE SET {updates}"
                    ),
                    params,
                )
            return {
                int(row[source_id]): int(row[target_id])
                for row in conn.execute(
                    text(f"SELECT {source_id}, {target_id} FROM {table}")
                ).mappings()
            }

        tlds = upsert_dimension(
            data["Dim_TLD"], "ID_TLD", "source_tld_id", "dim_site_tld",
            "site_tld_id", {"tld": "TLD", "tld_type": "Tipo_TLD"}
        )
        classes = upsert_dimension(
            data["Dim_Classificacao"], "ID_Classificacao", "source_classification_id",
            "dim_site_classification", "site_classification_id",
            {"classification": "Classificacao"}
        )
        registrars = upsert_dimension(
            data["Dim_Registrador"], "ID_Registrador", "source_registrar_id",
            "dim_site_registrar", "site_registrar_id", {"registrar_name": "Registrador"}
        )
        providers = upsert_dimension(
            data["Dim_Provedor"], "ID_Provedor", "source_provider_id",
            "dim_site_provider", "site_provider_id",
            {"asn": "ASN", "provider_name": "Nome_Provedor"}
        )
        countries = upsert_dimension(
            data["Dim_Pais"], "ID_Pais", "source_country_id",
            "dim_site_country", "site_country_id",
            {"country_code": "Codigo_Pais", "country_name": "Pais_Nome"}
        )
        ssl = upsert_dimension(
            data["Dim_Emissor_SSL"], "ID_SSL", "source_ssl_id",
            "dim_site_ssl", "site_ssl_id",
            {"issuer_name": "Emissor_SSL", "has_ssl": "Tem_SSL"}
        )
        http = upsert_dimension(
            data["Dim_HTTP"], "ID_HTTP", "source_http_id",
            "dim_site_http", "site_http_id",
            {"http_status": "Status_HTTP", "http_class": "Classe_HTTP"}
        )
        sources = upsert_dimension(
            data["Dim_Fonte"], "ID_Fonte", "source_source_id",
            "dim_site_source", "site_source_id",
            {"telemetry_source": "Fonte_Telemetria"}
        )

        domains = {}
        for row in _records(data["Dim_Dominio"]):
            conn.execute(text("""
                INSERT INTO dim_site_domain(source_domain_id,domain_name,has_www,site_tld_id,site_classification_id)
                VALUES (:source_id,:domain,:www,:tld,:classification)
                ON CONFLICT(source_domain_id) DO UPDATE SET domain_name=EXCLUDED.domain_name,
                  has_www=EXCLUDED.has_www,site_tld_id=EXCLUDED.site_tld_id,
                  site_classification_id=EXCLUDED.site_classification_id
            """), {"source_id":int(row["ID_Dominio"]), "domain":str(row["Dominio"]).strip().lower(),
                   "www":bool(row["Tem_WWW"]), "tld":tlds[int(row["ID_TLD"])],
                   "classification":classes[int(row["ID_Classificacao"])]})
        domains = {int(r["source_domain_id"]):int(r["site_domain_id"]) for r in
                   conn.execute(text("SELECT source_domain_id,site_domain_id FROM dim_site_domain")).mappings()}

        for row in _records(fact):
            observed = pd.Timestamp(row["Data_Hora"]).to_pydatetime()
            date_id = int(observed.strftime("%Y%m%d"))
            cal = calendar[observed.date()]
            conn.execute(text("""
                INSERT INTO dim_date(date_id,full_date,year,month,day,quarter,week_of_year,
                  month_name,year_month,day_of_week,is_weekend)
                VALUES (:id,:date,:year,:month,:day,:quarter,:week,:month_name,:year_month,:day_name,:weekend)
                ON CONFLICT(date_id) DO UPDATE SET month_name=EXCLUDED.month_name,
                  year_month=EXCLUDED.year_month,day_of_week=EXCLUDED.day_of_week,
                  is_weekend=EXCLUDED.is_weekend
            """), {"id":date_id,"date":observed.date(),"year":observed.year,"month":observed.month,
                   "day":observed.day,"quarter":(observed.month-1)//3+1,"week":int(cal["Semana_ISO"]),
                   "month_name":str(cal["Nome_Mes"]),"year_month":int(cal["Ano_Mes"]),
                   "day_name":str(cal["Dia_Semana"]),"weekend":str(cal["Fim_de_Semana"]).strip().lower()=="sim"})
            conn.execute(text("""
                INSERT INTO fact_site_observation
                (import_run_id,source_record_id,date_id,observed_at,site_domain_id,site_registrar_id,
                 site_provider_id,site_country_id,site_ssl_id,site_http_id,site_source_id,ip_address,
                 domain_age_days,domain_age_band,ssl_validity_days,login_form_detected,login_detected,
                 virustotal_alert_count,virustotal_alert_band)
                VALUES (:run,:record,:date_id,:observed,:domain,:registrar,:provider,:country,:ssl,
                 :http,:source,:ip,:age,:age_band,:ssl_days,:login_form,:login,:vt,:vt_band)
            """), {"run":run_id,"record":int(row["ID_Coleta"]),"date_id":date_id,"observed":observed,
                   "domain":domains[int(row["ID_Dominio"])],"registrar":registrars[int(row["ID_Registrador"])],
                   "provider":providers[int(row["ID_Provedor"])],"country":countries[int(row["ID_Pais"])],
                   "ssl":ssl[int(row["ID_SSL"])],"http":http[int(row["ID_HTTP"])],
                   "source":sources[int(row["ID_Fonte"])],"ip":str(ipaddress.ip_address(str(row["Endereco_IP"]).strip())),
                   "age":int(row["Idade_Dominio_Dias"]),"age_band":str(row["Faixa_Idade_Dominio"]),
                   "ssl_days":int(row["Validade_SSL_Dias"]),"login_form":bool(row["Formulario_Login_Detectado"]),
                   "login":str(row["Login_Detectado"]),"vt":int(row["Alertas_VirusTotal"]),
                   "vt_band":str(row["Faixa_Alertas_VT"])})

        conn.execute(text("""
            UPDATE fact_site_import_run SET records_loaded=:loaded, records_skipped=0
            WHERE import_run_id=:run
        """), {"loaded":len(fact),"run":run_id})
    return {"import_run_id":run_id,"received":len(fact),"loaded":len(fact),"skipped":0,
            "already_imported":False,"data_origin":"unverified_upload",
            "message":"Importação concluída. A origem dos dados não foi verificada externamente."}
