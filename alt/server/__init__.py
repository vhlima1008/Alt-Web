"""Authenticated WSGI API with the public Alt HTTP contract."""

from hashlib import sha256
from hmac import compare_digest
from http import HTTPStatus
import json
import os
import re
import sys

from ..core import cves, wazuh, wazuh_correlation
from ..config import enabled, load_config
from ..core import InputError, catalog, lookup, provider_environment

MAX_BODY = 16 * 1024


def application(tokens, *, web=False):
    if not tokens or any(len(token) < 32 or re.search(r"\s", token) for token in tokens):
        raise ValueError("Configure ALT_API_TOKENS com pelo menos 32 caracteres por token.")
    digests = tuple(sha256(token.encode()).digest() for token in tokens)

    def app(environ, start_response):
        def respond(status, data, extra=()):
            payload = json.dumps(data, ensure_ascii=False).encode()
            headers = [("Content-Type", "application/json; charset=utf-8"),
                       ("Cache-Control", "no-store"), ("Content-Length", str(len(payload)))]
            start_response(f"{status} {HTTPStatus(status).phrase}", headers + list(extra))
            return [payload]

        route = (environ["REQUEST_METHOD"], environ["PATH_INFO"])
        if route == ("GET", "/health"):
            return respond(200, {"status": "ok"})
        match = re.fullmatch(r"Bearer (\S+)", environ.get("HTTP_AUTHORIZATION", ""), re.IGNORECASE)
        if match:
            supplied = sha256(match[1].encode()).digest()
        if not match or not any([compare_digest(supplied, digest) for digest in digests]):
            return respond(401, {"error": "Token inválido ou ausente."}, [("WWW-Authenticate", "Bearer")])
        if route == ("GET", "/v1/sources"):
            return respond(200, catalog(provider_environment()))
        agent_route = re.fullmatch(r"/v1/agents/([a-zA-Z0-9_-]{1,64})(?:/(inventory|scan))?", route[1])
        if route[0] == "GET" and (route[1] == "/v1/agents" or agent_route and agent_route[2] != "scan"):
            try:
                if agent_route and agent_route[2] == "inventory":
                    data = wazuh.snapshot(agent_route[1])
                else:
                    data = wazuh.Manager(os.environ).agents(agent_route[1] if agent_route else None)
                return respond(200, data)
            except InputError as error:
                return respond(400, {"message": str(error), "statusCode": 400})
            except wazuh.WazuhError as error:
                return respond(502, {"message": str(error), "statusCode": 502})
        scan_route = route[0] == "POST" and agent_route and agent_route[2] == "scan"
        if not scan_route and route not in (("POST", "/v1/lookup"), ("POST", "/v1/cves/search")):
            return respond(404, {"message": "Rota não encontrada.", "statusCode": 404})
        try:
            size = int(environ.get("CONTENT_LENGTH") or 0)
            if size < 0:
                raise ValueError
            if size > MAX_BODY:
                return respond(413, {"message": "Corpo da requisição muito grande.", "statusCode": 413})
            query = json.loads(environ["wsgi.input"].read(size))
        except (ValueError, UnicodeError):
            return respond(400, {"message": "JSON inválido.", "error": "Bad Request", "statusCode": 400})
        try:
            if scan_route:
                if not isinstance(query, dict) or query.keys() - {"limit"}:
                    raise InputError("Informe um objeto de avaliação Wazuh válido.")
                return respond(200, wazuh_correlation.scan(agent_route[1], limit=query.get("limit", 100)))
            if route[1] == "/v1/cves/search":
                return respond(200, cves.search(
                    cves.make_query(query), nvd_key=provider_environment().get("NVD_API_KEY"),
                    index_path=os.getenv("ALT_CVE_INDEX"),
                ))
            if web and isinstance(query, dict):
                from ..core import query_type, subtype

                value = query.get("value")
                if not isinstance(value, str) or not 1 <= len(value) <= 253:
                    raise InputError("Indicador inválido.")
                query = {"value": value, "type": query_type(subtype(value)), "sources": "all"}
            result = lookup(query, provider_environment())
            if web:
                from ..core import ip_summary, ip_web
                from urllib.parse import quote, urlsplit

                for item in result["results"]:
                    source = ip_web.SOURCES.get(item["source"])
                    if source:
                        item["url"] = (source.url.format(ip=quote(value, safe=":")) if result["type"] == "ip"
                                       else f"https://{urlsplit(source.url).hostname}/")
                    else:
                        item["url"] = {"otx": "https://otx.alienvault.com/",
                                       "urlhaus": "https://urlhaus.abuse.ch/"}.get(item["source"])
                if result["type"] == "ip":
                    result["highlights"] = ip_summary.highlights(result["results"], value)
        except (cves.SourceError, wazuh.WazuhError) as error:
            return respond(502, {"message": str(error), "statusCode": 502})
        except InputError as error:
            return respond(400, {"message": str(error), "error": "Bad Request", "statusCode": 400})
        return respond(200 if any(item["ok"] for item in result["results"]) else 502, result)

    return app


def main():
    try:
        load_config("SERVER")
        if not enabled("SERVER"):
            print("Servidor desativado em ALT_SERVER_ENABLED.")
            return 0
        host = os.getenv("ALT_HOST") or "127.0.0.1"
        port = int(os.getenv("ALT_PORT") or "4318")
        if not 1 <= port <= 65535:
            raise ValueError("ALT_PORT deve estar entre 1 e 65535.")
        tokens = [token.strip() for token in os.getenv("ALT_API_TOKENS", "").split(",")]
        app = application(tokens)
        try:
            from waitress import serve
        except ImportError:
            print("Instale o extra server para executar alt-server.", file=sys.stderr)
            return 1
        print(f"Alt HTTP em http://{host}:{port}", flush=True)
        serve(app, host=host, port=port, max_request_body_size=MAX_BODY, expose_tracebacks=False)
    except (ValueError, OSError) as error:
        print(f"Falha ao iniciar Alt HTTP. {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
