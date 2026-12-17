-- IOC_Hunter: dimensional model for the Sites_Fraudulentos_PowerBI workbook.
-- Run once against the IOC_Hunter database after warehouse_schema.sql.

ALTER TABLE dim_date ADD COLUMN IF NOT EXISTS month_name VARCHAR(20);
ALTER TABLE dim_date ADD COLUMN IF NOT EXISTS year_month INTEGER;
ALTER TABLE dim_date ADD COLUMN IF NOT EXISTS day_of_week VARCHAR(20);
ALTER TABLE dim_date ADD COLUMN IF NOT EXISTS is_weekend BOOLEAN;

CREATE TABLE IF NOT EXISTS fact_site_import_run (
  import_run_id BIGSERIAL PRIMARY KEY,
  dataset_fingerprint CHAR(64) NOT NULL UNIQUE,
  file_name TEXT NOT NULL,
  imported_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  records_received INTEGER NOT NULL DEFAULT 0,
  records_loaded INTEGER NOT NULL DEFAULT 0,
  records_skipped INTEGER NOT NULL DEFAULT 0,
  data_origin VARCHAR(40) NOT NULL DEFAULT 'unverified_upload'
);

CREATE TABLE IF NOT EXISTS dim_site_tld (
  site_tld_id BIGSERIAL PRIMARY KEY,
  source_tld_id INTEGER NOT NULL,
  tld VARCHAR(32) NOT NULL,
  tld_type VARCHAR(80) NOT NULL,
  UNIQUE(source_tld_id), UNIQUE(tld)
);
CREATE TABLE IF NOT EXISTS dim_site_classification (
  site_classification_id BIGSERIAL PRIMARY KEY,
  source_classification_id INTEGER NOT NULL UNIQUE,
  classification VARCHAR(100) NOT NULL
);
CREATE TABLE IF NOT EXISTS dim_site_domain (
  site_domain_id BIGSERIAL PRIMARY KEY,
  source_domain_id INTEGER NOT NULL UNIQUE,
  domain_name VARCHAR(253) NOT NULL UNIQUE,
  has_www BOOLEAN NOT NULL,
  site_tld_id BIGINT NOT NULL REFERENCES dim_site_tld(site_tld_id),
  site_classification_id BIGINT NOT NULL REFERENCES dim_site_classification(site_classification_id)
);
CREATE TABLE IF NOT EXISTS dim_site_registrar (
  site_registrar_id BIGSERIAL PRIMARY KEY,
  source_registrar_id INTEGER NOT NULL UNIQUE,
  registrar_name VARCHAR(200) NOT NULL
);
CREATE TABLE IF NOT EXISTS dim_site_provider (
  site_provider_id BIGSERIAL PRIMARY KEY,
  source_provider_id INTEGER NOT NULL UNIQUE,
  asn VARCHAR(32) NOT NULL,
  provider_name VARCHAR(200) NOT NULL
);
CREATE TABLE IF NOT EXISTS dim_site_country (
  site_country_id BIGSERIAL PRIMARY KEY,
  source_country_id INTEGER NOT NULL UNIQUE,
  country_code CHAR(2) NOT NULL,
  country_name VARCHAR(120) NOT NULL
);
CREATE TABLE IF NOT EXISTS dim_site_ssl (
  site_ssl_id BIGSERIAL PRIMARY KEY,
  source_ssl_id INTEGER NOT NULL UNIQUE,
  issuer_name VARCHAR(200) NOT NULL,
  has_ssl BOOLEAN NOT NULL
);
CREATE TABLE IF NOT EXISTS dim_site_http (
  site_http_id BIGSERIAL PRIMARY KEY,
  source_http_id INTEGER NOT NULL UNIQUE,
  http_status SMALLINT NOT NULL,
  http_class VARCHAR(80) NOT NULL
);
CREATE TABLE IF NOT EXISTS dim_site_source (
  site_source_id BIGSERIAL PRIMARY KEY,
  source_source_id INTEGER NOT NULL UNIQUE,
  telemetry_source VARCHAR(160) NOT NULL
);

CREATE TABLE IF NOT EXISTS fact_site_observation (
  site_observation_id BIGSERIAL PRIMARY KEY,
  import_run_id BIGINT NOT NULL REFERENCES fact_site_import_run(import_run_id) ON DELETE CASCADE,
  source_record_id BIGINT NOT NULL,
  date_id INTEGER NOT NULL REFERENCES dim_date(date_id),
  observed_at TIMESTAMPTZ NOT NULL,
  site_domain_id BIGINT NOT NULL REFERENCES dim_site_domain(site_domain_id),
  site_registrar_id BIGINT NOT NULL REFERENCES dim_site_registrar(site_registrar_id),
  site_provider_id BIGINT NOT NULL REFERENCES dim_site_provider(site_provider_id),
  site_country_id BIGINT NOT NULL REFERENCES dim_site_country(site_country_id),
  site_ssl_id BIGINT NOT NULL REFERENCES dim_site_ssl(site_ssl_id),
  site_http_id BIGINT NOT NULL REFERENCES dim_site_http(site_http_id),
  site_source_id BIGINT NOT NULL REFERENCES dim_site_source(site_source_id),
  ip_address INET NOT NULL,
  domain_age_days INTEGER NOT NULL CHECK(domain_age_days >= 0),
  domain_age_band VARCHAR(40) NOT NULL,
  ssl_validity_days INTEGER NOT NULL,
  login_form_detected BOOLEAN NOT NULL,
  login_detected VARCHAR(10) NOT NULL,
  virustotal_alert_count INTEGER NOT NULL CHECK(virustotal_alert_count >= 0),
  virustotal_alert_band VARCHAR(40) NOT NULL,
  UNIQUE(import_run_id, source_record_id)
);
CREATE INDEX IF NOT EXISTS idx_site_observation_date ON fact_site_observation(observed_at DESC);
CREATE INDEX IF NOT EXISTS idx_site_observation_ip ON fact_site_observation(ip_address);
CREATE INDEX IF NOT EXISTS idx_site_observation_domain ON fact_site_observation(site_domain_id);
CREATE INDEX IF NOT EXISTS idx_site_domain_classification ON dim_site_domain(site_classification_id);
