# IOC_Hunter

**Plataforma de Cyber Threat Intelligence com Data Warehouse e Mineração de Dados**

O IOC_Hunter integra observações de fontes CTI, normaliza indicadores e preserva a proveniência para análise histórica e apoio à decisão. O sistema distingue explicitamente observações, reputação de fornecedores, anomalias e confirmação de ameaça.

## Arquitectura

- **Backend:** Python 3.12, FastAPI, SQLAlchemy e Pandas.
- **Armazenamento:** PostgreSQL 16.
- **Data Warehouse:** modelo dimensional em estrela (Data, Indicador, Fonte, Tipo de Ameaça) e factos de observações, métricas diárias de TLD e recolhas.
- **Frontend:** HTML, CSS e JavaScript responsivo.
- **Execução:** Docker Compose.

## Arranque rápido

Requisitos: Docker e Docker Compose.

```bash
cp .env.example .env
docker compose up --build
```

Aplicação: http://localhost:8000  
Documentação API: http://localhost:8000/docs  
Health check: http://localhost:8000/api/health

O primeiro arranque carrega dados de demonstração **sintéticos**, identificados como tal. Não representam IOCs reais nem inteligência operacional.

## Funcionalidades

- Dashboard com KPIs, actividade temporal, distribuição por tipo e métricas de TLD.
- Pesquisa e filtros de indicadores com proveniência.
- Registo de fontes e histórico de recolhas.
- Importação CSV com validação e deduplicação de indicadores sem apagar observações históricas.
- Análise temporal, detecção estatística de anomalias e agrupamento exploratório.
- Exportação CSV.
- API REST documentada automaticamente.

## Modelo dimensional

- `dim_date`, `dim_indicator`, `dim_source`, `dim_threat_type`
- `fact_threat_observation`: uma observação de uma fonte sobre um indicador num instante.
- `fact_tld_daily_metrics`: métrica diária por TLD e fonte.
- `fact_collection_run`: execução e qualidade operacional da recolha.

A taxa observada de abuso é calculada como **domínios únicos reportados / tamanho da zona × 100**. Só deve ser comparada entre populações, fontes e períodos compatíveis. Não é uma probabilidade individual de malícia nem prova que um TLD seja malicioso.

## Importação CSV

O endpoint `POST /api/ingest/csv` recebe um ficheiro CSV multipart/form-data. Colunas obrigatórias: `indicator_type, indicator_value, source_name, observed_at`. Opcionais: `threat_type, confidence, severity, report_count, notes`.

Exemplo:

```csv
indicator_type,indicator_value,source_name,observed_at,threat_type,confidence,severity,report_count
domain,example.test,Demo CTI,2026-12-01T10:00:00Z,phishing,70,medium,2
```

## Fontes e limitações

Os adaptadores externos são pontos de integração, não fazem chamadas automáticas nesta versão. Antes de ligar ICANN Domain Metrics, AbuseIPDB, VirusTotal ou telemetria DMARC, documentar cobertura, quotas, termos, licenças e retenção. Nunca colocar chaves API no Git; usar variáveis de ambiente. A API pública do VirusTotal tem restrições de utilização e não deve ser tratada como fonte comercial livre.

## Estrutura

```
backend/
  app/                 # API, ETL, analytics, seed
  sql/                 # modelo dimensional
frontend/              # interface web
data/                  # datasets sintéticos de demonstração
docker-compose.yml
```

## Segurança e produção

Este é um protótipo académico. Antes de exposição pública, adicionar autenticação/autorização, gestão de segredos, TLS, rate limiting, auditoria, políticas de retenção, backup, observabilidade e revisão de segurança. Não expor PostgreSQL à Internet.
