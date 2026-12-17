CREATE TABLE IF NOT EXISTS dim_date (
  date_id INTEGER PRIMARY KEY,
  full_date DATE NOT NULL UNIQUE,
  year SMALLINT NOT NULL,
  month SMALLINT NOT NULL,
  day SMALLINT NOT NULL,
  quarter SMALLINT NOT NULL,
  week_of_year SMALLINT NOT NULL
);

CREATE TABLE IF NOT EXISTS dim_indicator (
  indicator_id BIGSERIAL PRIMARY KEY,
  indicator_type VARCHAR(20) NOT NULL CHECK (indicator_type IN ('domain','ipv4','ipv6','email','url','hash')),
  indicator_value TEXT NOT NULL,
  normalized_value TEXT NOT NULL,
  first_seen_at TIMESTAMPTZ,
  last_seen_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE(indicator_type, normalized_value)
);

CREATE TABLE IF NOT EXISTS dim_source (
  source_id BIGSERIAL PRIMARY KEY,
  source_name VARCHAR(120) NOT NULL UNIQUE,
  source_category VARCHAR(60) NOT NULL DEFAULT 'feed',
  source_url TEXT,
  description TEXT,
  is_active BOOLEAN NOT NULL DEFAULT TRUE
);

CREATE TABLE IF NOT EXISTS dim_threat_type (
  threat_type_id BIGSERIAL PRIMARY KEY,
  threat_name VARCHAR(100) NOT NULL UNIQUE,
  description TEXT
);

CREATE TABLE IF NOT EXISTS fact_collection_run (
  collection_run_id BIGSERIAL PRIMARY KEY,
  source_id BIGINT REFERENCES dim_source(source_id),
  started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  finished_at TIMESTAMPTZ,
  status VARCHAR(20) NOT NULL DEFAULT 'running',
  records_received INTEGER NOT NULL DEFAULT 0,
  records_loaded INTEGER NOT NULL DEFAULT 0,
  records_rejected INTEGER NOT NULL DEFAULT 0,
  is_synthetic BOOLEAN NOT NULL DEFAULT FALSE,
  notes TEXT
);

CREATE TABLE IF NOT EXISTS fact_threat_observation (
  observation_id BIGSERIAL PRIMARY KEY,
  date_id INTEGER NOT NULL REFERENCES dim_date(date_id),
  indicator_id BIGINT NOT NULL REFERENCES dim_indicator(indicator_id),
  source_id BIGINT NOT NULL REFERENCES dim_source(source_id),
  threat_type_id BIGINT NOT NULL REFERENCES dim_threat_type(threat_type_id),
  observed_at TIMESTAMPTZ NOT NULL,
  confidence SMALLINT NOT NULL DEFAULT 0 CHECK (confidence BETWEEN 0 AND 100),
  severity VARCHAR(12) NOT NULL DEFAULT 'info' CHECK (severity IN ('info','low','medium','high','critical')),
  report_count INTEGER NOT NULL DEFAULT 1 CHECK (report_count >= 1),
  notes TEXT,
  is_synthetic BOOLEAN NOT NULL DEFAULT FALSE,
  collection_run_id BIGINT REFERENCES fact_collection_run(collection_run_id)
);

CREATE TABLE IF NOT EXISTS fact_tld_daily_metrics (
  tld_metric_id BIGSERIAL PRIMARY KEY,
  date_id INTEGER NOT NULL REFERENCES dim_date(date_id),
  source_id BIGINT NOT NULL REFERENCES dim_source(source_id),
  tld VARCHAR(32) NOT NULL,
  zone_size BIGINT NOT NULL CHECK (zone_size >= 0),
  unique_reported_domains BIGINT NOT NULL CHECK (unique_reported_domains >= 0),
  observed_abuse_rate NUMERIC(12,6) GENERATED ALWAYS AS
    (CASE WHEN zone_size > 0 THEN unique_reported_domains::NUMERIC / zone_size * 100 ELSE NULL END) STORED,
  is_synthetic BOOLEAN NOT NULL DEFAULT FALSE,
  UNIQUE(date_id, source_id, tld)
);

CREATE INDEX IF NOT EXISTS idx_observation_observed_at ON fact_threat_observation(observed_at DESC);
CREATE INDEX IF NOT EXISTS idx_observation_indicator ON fact_threat_observation(indicator_id);
CREATE INDEX IF NOT EXISTS idx_observation_source ON fact_threat_observation(source_id);
CREATE INDEX IF NOT EXISTS idx_indicator_type_value ON dim_indicator(indicator_type, normalized_value);
CREATE INDEX IF NOT EXISTS idx_tld_date ON fact_tld_daily_metrics(date_id, tld);

INSERT INTO dim_source(source_name, source_category, description) VALUES
 ('ICANN Domain Metrics','registry','Métricas agregadas de zonas e domínios por TLD.'),
 ('AbuseIPDB','reputation','Reportes comunitários sobre endereços IP.'),
 ('VirusTotal','multi-engine','Contexto multi-engine para indicadores; sujeito a termos e quotas.'),
 ('DMARC telemetry','email-auth','Sinais agregados de autenticação de email.'),
 ('IOC Hunter Demo','synthetic','Fonte exclusivamente sintética para demonstração.')
ON CONFLICT (source_name) DO NOTHING;

INSERT INTO dim_threat_type(threat_name, description) VALUES
 ('phishing','Sinais relacionados com páginas ou campanhas de phishing.'),
 ('malware','Indicadores associados a distribuição ou actividade de malware.'),
 ('command-and-control','Infraestrutura potencial de comando e controlo.'),
 ('spam','Sinais de abuso associados a spam.'),
 ('suspicious','Observação suspeita sem classificação conclusiva.'),
 ('unknown','Categoria ainda não determinada.')
ON CONFLICT (threat_name) DO NOTHING;
