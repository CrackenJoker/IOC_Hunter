# IOC_Hunter — dicionário de dados

## Grão das tabelas de factos

| Tabela | Grão | Métricas principais |
|---|---|---|
| fact_threat_observation | Uma observação de uma fonte sobre um indicador num instante | confidence, report_count, severity |
| fact_tld_daily_metrics | Um TLD, uma data e uma fonte | zone_size, unique_reported_domains, observed_abuse_rate |
| fact_collection_run | Uma execução de recolha/importação | records_received, records_loaded, records_rejected |

## Dimensões

- **dim_date:** calendário para análise por dia, semana, mês, trimestre e ano.
- **dim_indicator:** valor e tipo normalizados; um indicador pode ter várias observações.
- **dim_source:** origem da observação, categoria e estado.
- **dim_threat_type:** classificação descritiva associada à observação.

## Métricas e interpretação

A taxa observada por TLD é:

`unique_reported_domains / zone_size * 100`

O denominador é essencial. Não comparar fontes, períodos ou populações com coberturas diferentes sem qualificação. As categorias e métricas publicadas por fornecedores podem sobrepor-se. O indicador não é uma probabilidade de um domínio individual ser malicioso.

- **Confidence:** valor informado ou atribuído ao registo, não probabilidade calibrada.
- **Severity:** prioridade de triagem, não confirmação de incidente.
- **Report count:** número de reportes associado à observação; não equivale a número de indicadores únicos.
- **Anomaly:** desvio estatístico que merece investigação, não prova de ataque.
- **is_synthetic:** identifica dados artificiais usados no protótipo.

## Proveniência e histórico

Cada facto de observação aponta para uma dimensão de indicador, fonte, tipo de ameaça e data. Re-observações não são apagadas por actualizações de metadados do indicador. Importações são registadas em fact_collection_run e os erros por linha são devolvidos ao utilizador.

## Fontes consideradas

- ICANN Domain Metrics: métricas agregadas de registo/zona por TLD.
- AbuseIPDB: reportes de abuso de endereços IP, sujeitos a quotas e termos.
- VirusTotal: contexto multi-engine; respeitar as limitações da API e licenças.
- DMARC: telemetria agregada de autenticação e utilização de domínios em email.

As integrações reais não estão activas nesta versão. Os dados de demonstração são sintéticos.
