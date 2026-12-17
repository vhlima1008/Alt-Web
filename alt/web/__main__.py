"""Serve the Alt browser interface and its local API from one origin."""

import json
from mimetypes import guess_type
from pathlib import Path
from secrets import token_urlsafe

from waitress import serve

from ..config import load_config
from ..server import application

HOST = "127.0.0.1"
PORT = 4318
ORIGIN = f"http://{HOST}:{PORT}"


def create_app(dist):
    dist = dist.resolve()
    token = token_urlsafe(32)
    api = application([token], web=True)
    routes = {("GET", "/v1/sources"), ("POST", "/v1/lookup"), ("POST", "/v1/cves/search")}

    def app(environ, start_response):
        method, path = environ["REQUEST_METHOD"], environ["PATH_INFO"]
        if environ.get("HTTP_HOST") != f"{HOST}:{PORT}" or (
            method == "POST" and environ.get("HTTP_ORIGIN") != ORIGIN
        ):
            start_response("403 Forbidden", [("Content-Type", "application/json")])
            return [json.dumps({"error": "Origem local inválida."}).encode()]
        if (method, path) in routes:
            return api({**environ, "HTTP_AUTHORIZATION": f"Bearer {token}"}, start_response)
        file = (dist / ("index.html" if path == "/" else path.lstrip("/"))).resolve()
        if method != "GET" or not file.is_relative_to(dist) or not file.is_file():
            start_response("404 Not Found", [("Content-Type", "text/plain")])
            return [b"Not found"]
        start_response("200 OK", [("Content-Type", guess_type(file)[0] or "application/octet-stream"),
                                  ("X-Content-Type-Options", "nosniff")])
        return [file.read_bytes()]

    return app


def main():
    load_config("WEB")
    dist = Path(__file__).resolve().parents[2] / "web" / "dist"
    if not (dist / "index.html").is_file():
        raise SystemExit("Compile a interface com npm --prefix web run build.")
    print(f"Alt Web disponível em {ORIGIN}", flush=True)
    serve(create_app(dist), host=HOST, port=PORT)


if __name__ == "__main__":
    main()
