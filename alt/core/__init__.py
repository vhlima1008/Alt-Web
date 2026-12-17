"""Valida consultas e agrega resultados independentes dos provedores."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import UTC, datetime
from ipaddress import ip_address
import json
import os
import re
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode
from urllib.request import HTTPRedirectHandler, Request, build_opener

from . import ip_web, reports


class InputError(ValueError):
    """Consulta inválida ou fonte indisponível na configuração."""


class ProviderHTTPError(Exception):
    def __init__(self, status):
        reasons = {401: "Credencial recusada", 403: "Acesso negado",
                   404: "Registro não encontrado", 429: "Limite de consultas atingido"}
        super().__init__(f"HTTP {status} · {reasons.get(status, 'Falha na resposta do provedor')}")


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *_args, **_kwargs):
        # Do not follow redirects that could forward provider credentials.
        return None


def fetch(url, headers, *, payload=None, form=None):
    headers = dict(headers)
    body = None
    if payload is not None:
        headers["Content-Type"] = "application/json"
        body = json.dumps(payload).encode()
    elif form is not None:
        headers["Content-Type"] = "application/x-www-form-urlencoded"
        body = urlencode(form).encode()
    try:
        with build_opener(NoRedirect()).open(Request(url, data=body, headers=headers), timeout=9) as response:
            return json.load(response)
    except HTTPError as error:
        error.close()
        raise ProviderHTTPError(error.code) from None


def subtype(value):
    if "%" not in value:
        try:
            return f"ipv{ip_address(value).version}"
        except ValueError:
            pass
    if re.fullmatch(r"[a-fA-F0-9]+", value) and len(value) in (32, 40, 64):
        return {32: "md5", 40: "sha1", 64: "sha256"}[len(value)]
    if re.fullmatch(r"(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}", value):
        return "domain"
    raise InputError("Indicador inválido.")


def query_type(kind):
    return "ip" if kind.startswith("ipv") else "domain" if kind == "domain" else "hash"


def virus_total(value, key, kind):
    route = {"ip": "ip_addresses", "domain": "domains", "hash": "files"}[query_type(kind)]
    data = fetch(f"https://www.virustotal.com/api/v3/{route}/{value}", {"x-apikey": key})
    return reports.virus_total(data["data"]["attributes"])


def abuseipdb(value, key, _kind):
    params = urlencode({"maxAgeInDays": 90, "ipAddress": value})
    data = fetch(f"https://api.abuseipdb.com/api/v2/check?{params}", {"Key": key, "Accept": "application/json"})
    return reports.abuse(data["data"])


def greynoise(value, key, _kind):
    return reports.grey(fetch(f"https://api.greynoise.io/v3/community/{value}", {"key": key}))


def otx(value, key, kind):
    indicator = {"ipv4": "IPv4", "ipv6": "IPv6", "domain": "domain"}.get(kind, "file")
    data = fetch(f"https://otx.alienvault.com/api/v1/indicators/{indicator}/{value}/general",
                 {"X-OTX-API-KEY": key})
    return reports.otx(data["pulse_info"]["count"])


def threatfox(value, key, kind):
    if query_type(kind) == "hash":
        payload = {"query": "search_hash", "hash": value}
    else:
        payload = {"query": "search_ioc", "search_term": value, "exact_match": True}
    data = fetch("https://threatfox-api.abuse.ch/api/v1/", {"Auth-Key": key}, payload=payload)
    if data["query_status"] == "no_result":
        return reports.fox([])
    if data["query_status"] != "ok" or not isinstance(data["data"], list):
        raise ValueError("Resposta ThreatFox inválida.")
    return reports.fox(data["data"])


def urlhaus(value, key, kind):
    is_hash = query_type(kind) == "hash"
    endpoint = "payload" if is_hash else "host"
    field = f"{kind}_hash" if is_hash else "host"
    data = fetch(f"https://urlhaus-api.abuse.ch/v1/{endpoint}/", {"Auth-Key": key}, form={field: value})
    if data["query_status"] == "no_results":
        return reports.haus(0)
    if data["query_status"] != "ok":
        raise ValueError("Resposta URLhaus inválida.")
    total = data.get("url_count")
    return reports.haus(int(total) if isinstance(total, str) and total.isdecimal()
                        else total if total is not None else len(data["urls"]))


@dataclass(frozen=True)
class Engine:
    id: str
    name: str
    key: str
    accepts: tuple
    handler: object
    sample: dict


ALL = ("ipv4", "ipv6", "domain", "md5", "sha1", "sha256")
ENGINES = (
    Engine("virustotal", "VirusTotal", "VIRUSTOTAL_API_KEY", ALL, virus_total,
           reports.virus_total({"last_analysis_date": 1765800000, "last_analysis_stats":
                                dict(malicious=12, suspicious=3, harmless=61, undetected=16, timeout=2)})),
    Engine("abuseipdb", "AbuseIPDB", "ABUSEIPDB_API_KEY", ("ipv4", "ipv6"), abuseipdb,
           reports.abuse(dict(abuseConfidenceScore=92, totalReports=124, numDistinctUsers=36,
                              usageType="Provedor de internet", isp="Exemplo Telecom",
                              domain="example.org", lastReportedAt="2026-12-15T02:06:07Z"))),
    Engine("greynoise", "GreyNoise", "GREYNOISE_API_KEY", ("ipv4",), greynoise,
           reports.grey(dict(classification="malicious", noise=True, riot=False, last_seen="2026-12-15"))),
    Engine("otx", "AlienVault OTX", "OTX_API_KEY", ALL, otx, reports.otx(14)),
    Engine("threatfox", "ThreatFox", "ABUSECH_API_KEY", ALL, threatfox,
           reports.fox([dict(malware_printable="Exemplo", confidence_level=75),
                        dict(malware_printable="Exemplo", confidence_level=60)])),
    Engine("urlhaus", "URLhaus", "ABUSECH_API_KEY", tuple(k for k in ALL if k != "sha1"), urlhaus,
           reports.haus(3)),
)


def provider_environment(env=None):
    """Pass only provider credentials through the interface boundary."""
    env = os.environ if env is None else env
    keys = {engine.key for engine in ENGINES} | {"NVD_API_KEY", ip_web.SETTING}
    return {key: env[key] for key in keys if key in env}


def catalog(env=None):
    env = os.environ if env is None else env
    entries = {engine.id: {"id": engine.id, "name": engine.name, "accepts": list(engine.accepts),
                          "configured": bool(env.get(engine.key, "").strip())} for engine in ENGINES}
    if env.get(ip_web.SETTING) == "true":
        for key, source in ip_web.SOURCES.items():
            entry = entries.setdefault(key, {"id": key, "name": source.name, "configured": False,
                                             "accepts": ["ipv4", "ipv6"] if source.ipv6 else ["ipv4"]})
            if not source.api_only:
                entry["web"] = True
                entry["configured"] = True
    return list(entries.values())


def lookup(query, env=None):
    env = os.environ if env is None else env
    if not isinstance(query, dict):
        raise InputError("Consulta inválida.")
    value, kind, sources, demo = (query.get("value"), query.get("type"),
                                  query.get("sources"), query.get("demo", False))
    if not isinstance(value, str) or not 1 <= len(value) <= 253 or type(demo) is not bool:
        raise InputError("Consulta inválida.")
    actual = subtype(value)
    if query_type(actual) != kind:
        raise InputError("Indicador inválido para o tipo informado.")
    if demo and value != "203.0.113.42":
        raise InputError("Use 203.0.113.42 na demonstração.")
    engines = {engine.id: engine for engine in ENGINES}
    web_enabled = not demo and kind == "ip" and env.get(ip_web.SETTING) == "true" and ip_web.is_public_ip(value)
    web_ids = {key for key, source in ip_web.SOURCES.items() if web_enabled and (actual == "ipv4" or source.ipv6)}
    ids = list(dict.fromkeys([*engines, *(key for key in ip_web.SOURCES if key in web_ids)]))
    if sources == "all":
        selected = [key for key in ids if key in web_ids or
                    (actual in engines[key].accepts and (demo or env.get(engines[key].key, "").strip()))]
    elif isinstance(sources, list) and sources and all(isinstance(key, str) and key in ids for key in sources):
        selected = [key for key in ids if key in sources]
    else:
        raise InputError("Selecione fontes válidas ou todas as fontes.")
    if not selected:
        raise InputError("Nenhuma fonte configurada e compatível. Consulte alt sources.")
    api_engines = []
    for key in selected:
        engine = engines.get(key)
        if engine and actual in engine.accepts and (demo or env.get(engine.key, "").strip()):
            api_engines.append(engine)
        elif key not in web_ids:
            if actual not in engine.accepts:
                raise InputError(f"{engine.name} não aceita {actual}.")
            raise InputError(f"Configure {engine.key} para {engine.name}.")

    web_selected = [key for key in selected if key in web_ids]

    def run(engine):
        source = {"source": engine.id, "name": engine.name}
        try:
            result = engine.sample if demo else engine.handler(value, env[engine.key].strip(), actual)
            return dict(source, ok=True, report=result)
        except ProviderHTTPError as error:
            return dict(source, ok=False, error=str(error))
        except (TimeoutError, URLError) as error:
            timed_out = isinstance(error, TimeoutError) or isinstance(getattr(error, "reason", None), TimeoutError)
            return dict(source, ok=False, error="Tempo de consulta esgotado." if timed_out
                        else "Falha na consulta ao provedor.")
        except (OSError, ValueError, TypeError, AttributeError, KeyError):
            return dict(source, ok=False, error="Falha na consulta ao provedor.")

    web, api = {}, {}
    with ThreadPoolExecutor(max_workers=len(api_engines) + bool(web_selected)) as pool:
        browser = pool.submit(ip_web.lookup, value, web_selected) if web_selected else None
        api_calls = [pool.submit(run, engine) for engine in api_engines]
        for call in api_calls:
            item = call.result()
            api[item["source"]] = item
        if browser:
            try:
                web = browser.result()
            except Exception:
                web = {
                    key: ip_web.observation(ip_web.SOURCES[key].url.format(ip=quote(value, safe=":")),
                                            "unavailable", "Falha na coleta pelo navegador.")
                    for key in web_selected
                }

    results = []
    for key in selected:
        item = api.get(key)
        evidence = web.get(key)
        if evidence:
            name = ip_web.SOURCES[key].name
            if evidence["status"] == "captured" and (not item or not item["ok"]):
                api_error = item.get("error") if item else None
                item = {"source": key, "name": name, "ok": True, "report": reports.report(
                    ("grey", "Evidência da página pública"),
                    "Consulte os detalhes da página para interpretar o resultado.", {})}
                if api_error:
                    item["apiError"] = api_error
            if item is None:
                item = {"source": key, "name": name, "ok": False, "error": evidence["message"]}
            item["web"] = evidence
        results.append(item)
    return {"type": kind, "value": value, "demo": demo,
            "queriedAt": datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
            "results": results}
