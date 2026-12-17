"""Interfaces e metadados dos conectores CTI.

Os conectores externos permanecem desactivados até serem configuradas credenciais,
quotas, licenças e condições de utilização. Não efectuar scraping não autorizado.
"""
from dataclasses import dataclass

@dataclass(frozen=True)
class SourceDefinition:
    name: str
    category: str
    data_scope: str
    requires_api_key: bool
    enabled: bool = False

SOURCES = (
    SourceDefinition("ICANN Domain Metrics", "registry", "Métricas agregadas de TLD e zonas", False),
    SourceDefinition("AbuseIPDB", "reputation", "Reportes comunitários de endereços IP", True),
    SourceDefinition("VirusTotal", "multi-engine", "Contexto multi-engine de indicadores", True),
    SourceDefinition("DMARC telemetry", "email-auth", "Relatórios agregados de autenticação de email", False),
)

def list_sources():
    return [source.__dict__ for source in SOURCES]
