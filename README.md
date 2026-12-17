# IOC_Hunter

**Plataforma de Cyber Threat Intelligence com Data Warehouse e Mineração de Dados**

O IOC_Hunter integra observações de fontes CTI, normaliza indicadores e preserva a proveniência para análise histórica e apoio à decisão.

## Arquitectura

- Backend: Python 3.12, FastAPI, SQLAlchemy e Pandas.
- Armazenamento: PostgreSQL 16.
- Data Warehouse: modelo dimensional para indicadores/observações e para telemetria de domínios.
- Frontend: HTML, CSS e JavaScript responsivo.
- Execução: Docker Compose ou instalação local de Python e PostgreSQL.

## Arranque

Com Docker:
```bash
cp .env.example .env
docker compose up --build
```

Localmente, configure `DATABASE_URL`, instale `backend/requirements.txt`, execute os scripts SQL de `backend/sql/` e inicie:
```bash
uvicorn backend.app.main:app --reload --host 127.0.0.1 --port 8000
```

Aplicação: http://localhost:8000  
API: http://localhost:8000/docs  
Health: http://localhost:8000/api/health

## Importação de dados

- CSV: `POST /api/ingest/csv`; colunas obrigatórias `indicator_type, indicator_value, source_name, observed_at`.
- Excel: `POST /api/ingest/excel`; suporta o modelo do workbook `Sites_Fraudulentos_PowerBI.xlsx`. Requer as folhas dimensionais e a folha `Fato_Coleta` definidas em `backend/app/site_intel_etl.py`.
- A migração `backend/sql/site_intel_schema.sql` deve ser executada uma vez, depois de `warehouse_schema.sql`.
- A importação Excel valida folhas, colunas, chaves estrangeiras, IDs e endereços IP. O SHA-256 do ficheiro impede a importação duplicada do mesmo workbook.
- As folhas `Relacionamentos` e `Dicionario` são documentação e não são carregadas como tabelas.
- Os dados importados ficam no modelo analítico de observações de sites, sem serem convertidos artificialmente em scores de confiança ou severidade dos IOCs.
- A origem do workbook fica marcada como `unverified_upload`: o conteúdo e as classificações não são verificados externamente.

## API adicional

- `GET /api/site-observations`: consulta observações de sites, com filtros `q` e `classification`.
- `GET /api/site-imports`: histórico de importações Excel.
- `GET /api/docs`: documentação interactiva em `/docs`.

## Funcionalidades

- Dashboard de indicadores e observações.
- Pesquisa e filtros com proveniência.
- Importação CSV e Excel.
- Histórico de importações e recolhas.
- Análise temporal, anomalias estatísticas, K-Means e regras de associação.
- Exportação CSV.

## Limitações e segurança

Este é um protótipo académico. A classificação presente no Excel é preservada como dado de origem, não como veredicto independente do IOC_Hunter. Anomalias, contagens de VirusTotal e agrupamentos são sinais de investigação, não prova de actividade maliciosa. Integrações externas requerem configuração, validação de quotas e cumprimento dos termos dos fornecedores. Antes de exposição pública, adicionar autenticação, TLS, rate limiting, auditoria, gestão de segredos e políticas de retenção.
