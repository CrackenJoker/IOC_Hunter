import asyncio
import base64
import ipaddress
import re
from urllib.parse import urlsplit

import httpx

from .config import ABUSEIPDB_API_KEY, VIRUSTOTAL_API_KEY

VT_BASE = "https://www.virustotal.com/api/v3"
ABUSE_BASE = "https://api.abuseipdb.com/api/v2"
TIMEOUT = httpx.Timeout(15.0, connect=5.0)


def normalize_indicator(kind: str, raw_value: str) -> str:
    value = raw_value.strip()
    if not value or len(value) > 2048:
        raise ValueError("Introduz um indicador válido (máximo de 2048 caracteres).")

    if kind in {"ipv4", "ipv6"}:
        try:
            address = ipaddress.ip_address(value)
        except ValueError as exc:
            raise ValueError("Endereço IP inválido.") from exc
        expected = 4 if kind == "ipv4" else 6
        if address.version != expected:
            raise ValueError(f"O indicador não corresponde ao tipo {kind.upper()}.")
        return str(address)

    if kind == "domain":
        value = value.rstrip(".").lower()
        if len(value) > 253 or not re.fullmatch(
            r"(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(\.([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?))*",
            value,
        ):
            raise ValueError("Domínio inválido.")
        return value

    if kind == "url":
        parsed = urlsplit(value)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ValueError("URL inválida. Usa http:// ou https:// e um hostname.")
        if parsed.username or parsed.password:
            raise ValueError("URLs com credenciais não são aceites.")
        return value

    if kind == "hash":
        value = value.lower()
        if not re.fullmatch(r"(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})", value):
            raise ValueError("Hash inválido. São aceites MD5, SHA-1 ou SHA-256.")
        return value

    raise ValueError("Tipo de indicador não suportado.")


def _provider_error(response: httpx.Response) -> dict:
    if response.status_code == 404:
        return {"status": "not_found", "message": "A fonte não encontrou um registo para este indicador."}
    if response.status_code in (401, 403):
        return {"status": "auth_error", "message": "A API rejeitou a chave ou não permite esta consulta."}
    if response.status_code == 429:
        return {"status": "rate_limited", "message": "Limite de consultas atingido. Tenta novamente mais tarde."}
    return {"status": "unavailable", "message": f"A fonte respondeu com HTTP {response.status_code}."}


async def _query_virustotal(kind: str, value: str) -> dict:
    if not VIRUSTOTAL_API_KEY:
        return {"status": "not_configured", "message": "Chave VirusTotal não configurada."}

    url_id = None
    if kind in {"ipv4", "ipv6"}:
        resource = f"ip_addresses/{value}"
    elif kind == "domain":
        resource = f"domains/{value}"
    elif kind == "url":
        url_id = base64.urlsafe_b64encode(value.encode()).decode().rstrip("=")
        resource = f"urls/{url_id}"
    else:
        resource = f"files/{value}"

    try:
        async with httpx.AsyncClient(timeout=TIMEOUT) as client:
            response = await client.get(
                f"{VT_BASE}/{resource}",
                headers={"x-apikey": VIRUSTOTAL_API_KEY, "Accept": "application/json"},
            )
        if response.status_code >= 400:
            return _provider_error(response)

        payload = response.json().get("data", {}).get("attributes", {})
        stats = payload.get("last_analysis_stats") or {}
        malicious = int(stats.get("malicious", 0) or 0)
        suspicious = int(stats.get("suspicious", 0) or 0)
        harmless = int(stats.get("harmless", 0) or 0)
        undetected = int(stats.get("undetected", 0) or 0)
        total = malicious + suspicious + harmless + undetected
        return {
            "status": "found",
            "source": "VirusTotal",
            "reputation": payload.get("reputation"),
            "analysis": {
                "malicious": malicious,
                "suspicious": suspicious,
                "harmless": harmless,
                "undetected": undetected,
                "total_engines": total,
            },
            "categories": list((payload.get("categories") or {}).values())[:8],
            "country": payload.get("country"),
            "as_owner": payload.get("as_owner"),
            "last_analysis_date": payload.get("last_analysis_date"),
            "meaningful_name": payload.get("meaningful_name"),
            "tags": (payload.get("tags") or [])[:10],
            "permalink": f"https://www.virustotal.com/gui/{'file' if kind == 'hash' else 'url' if kind == 'url' else 'domain' if kind == 'domain' else 'ip-address'}/{url_id if kind == 'url' else value}",
        }
    except httpx.TimeoutException:
        return {"status": "timeout", "message": "A consulta ao VirusTotal excedeu o tempo limite."}
    except httpx.HTTPError:
        return {"status": "unavailable", "message": "Não foi possível estabelecer ligação ao VirusTotal."}
    except (ValueError, TypeError):
        return {"status": "invalid_response", "message": "O VirusTotal devolveu uma resposta inesperada."}


async def _query_abuseipdb(kind: str, value: str) -> dict:
    if kind not in {"ipv4", "ipv6"}:
        return {"status": "not_applicable", "message": "O AbuseIPDB Check consulta endereços IP, não domínios, URLs ou hashes."}
    if not ABUSEIPDB_API_KEY:
        return {"status": "not_configured", "message": "Chave AbuseIPDB não configurada."}

    address = ipaddress.ip_address(value)
    if not address.is_global:
        return {"status": "not_applicable", "message": "O AbuseIPDB não é consultado para endereços privados, reservados ou não globais."}

    try:
        async with httpx.AsyncClient(timeout=TIMEOUT) as client:
            response = await client.get(
                f"{ABUSE_BASE}/check",
                params={"ipAddress": value, "maxAgeInDays": 90},
                headers={"Key": ABUSEIPDB_API_KEY, "Accept": "application/json"},
            )
        if response.status_code >= 400:
            return _provider_error(response)

        data = response.json().get("data", {})
        return {
            "status": "found",
            "source": "AbuseIPDB",
            "abuse_confidence_score": data.get("abuseConfidenceScore"),
            "total_reports": data.get("totalReports"),
            "distinct_users": data.get("numDistinctUsers"),
            "country_code": data.get("countryCode"),
            "isp": data.get("isp"),
            "domain": data.get("domain"),
            "usage_type": data.get("usageType"),
            "last_reported_at": data.get("lastReportedAt"),
            "is_whitelisted": data.get("isWhitelisted"),
            "query_period_days": 90,
        }
    except httpx.TimeoutException:
        return {"status": "timeout", "message": "A consulta ao AbuseIPDB excedeu o tempo limite."}
    except httpx.HTTPError:
        return {"status": "unavailable", "message": "Não foi possível estabelecer ligação ao AbuseIPDB."}
    except (ValueError, TypeError):
        return {"status": "invalid_response", "message": "O AbuseIPDB devolveu uma resposta inesperada."}


def _interpret(vt: dict, abuse: dict) -> dict:
    notes = []
    vt_stats = vt.get("analysis") if vt.get("status") == "found" else None
    abuse_score = abuse.get("abuse_confidence_score") if abuse.get("status") == "found" else None

    if vt_stats and vt_stats["malicious"] > 0:
        notes.append(f"O VirusTotal apresenta {vt_stats['malicious']} detecção(ões) classificadas como maliciosas.")
    if vt_stats and vt_stats["suspicious"] > 0:
        notes.append(f"O VirusTotal apresenta {vt_stats['suspicious']} detecção(ões) suspeitas.")
    if abuse_score is not None:
        notes.append(f"O AbuseIPDB apresenta um índice de confiança de abuso de {abuse_score}% baseado em reportes.")
    if not notes:
        notes.append("As fontes consultadas não forneceram sinais conclusivos. Ausência de resultados não significa segurança.")

    return {
        "classification": "needs_review",
        "title": "Sinais para investigação" if (vt_stats and (vt_stats["malicious"] or vt_stats["suspicious"])) or (abuse_score is not None and abuse_score > 0) else "Sem sinais conclusivos",
        "notes": notes,
        "warning": "Esta análise é apoio à triagem. Não confirma, por si só, que o indicador seja malicioso ou seguro.",
    }


async def enrich_indicator(kind: str, raw_value: str) -> dict:
    value = normalize_indicator(kind, raw_value)
    vt, abuse = await asyncio.gather(_query_virustotal(kind, value), _query_abuseipdb(kind, value))
    return {
        "indicator": {"type": kind, "value": value},
        "providers": {"virustotal": vt, "abuseipdb": abuse},
        "interpretation": _interpret(vt, abuse),
        "privacy_notice": "O indicador foi enviado às fontes externas seleccionadas. O VirusTotal informa que indicadores consultados podem ser incluídos no seu conjunto de dados acessível à comunidade.",
    }
