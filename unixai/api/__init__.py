"""Orkestrasyon API'si (/api/v1)

Yeni API eklemek için bu klasöre bir .py dosyası koyun; açılışta kendiliğinden yüklenir, yetki denetimi,
parametre doğrulama ve OpenAPI tanımı (/api/v1/openapi.json) hazır gelir:

    from . import route, text

    @route("GET", "/ornek/{ad}", "Ne işe yarar", query={"dil": text("Yanıt dili")}, example="/ornek/web01")
    def ornek(req):
        return {"ad": req.path["ad"], "dil": req.query.get("dil")}

scope="read"  okuma anahtarı yeter;  scope="operate"  tarama başlatma, sonuç bildirme gibi değişiklikler.
"""
from __future__ import annotations

import importlib
import pkgutil
import re
from urllib.parse import unquote

from ..errors import ApiError

PREFIX = "/api/v1"
SCOPES = ("read", "operate")
ROUTES: list = []


class Request:
    def __init__(self, path, query, body, client):
        self.path, self.query, self.body, self.client = path, query, body, client


# ---- sorgu parametresi türleri ----
def text(desc):
    return {"description": desc, "schema": {"type": "string"}}


def number(desc, default=None, low=1, high=10 ** 9):
    return {"description": desc, "schema": {"type": "integer", "minimum": low, "maximum": high, **({"default": default} if default is not None else {})}}


def flag(desc):
    return {"description": desc, "schema": {"type": "boolean"}}


def choice(desc, *values):
    return {"description": desc, "schema": {"type": "string", "enum": list(values)}}


PAGING = {"page": number("Sayfa", 1), "perPage": number("Sayfa boyutu", 100, 1, 500)}


def route(method, path, summary, query=None, body=None, scope="read", example=None, status=200, media="application/json"):
    if scope not in SCOPES or any(r["method"] == method and r["path"] == path for r in ROUTES):
        raise ValueError(f"Geçersiz veya yinelenen API: {method} {path}")

    def add(fn):
        rx = re.compile("^" + re.sub(r"\\{(\w+)\\}", r"(?P<\1>[^/]+)", re.escape(path)) + "$")
        ROUTES.append({"method": method, "path": path, "summary": summary, "query": query or {}, "body": body, "scope": scope, "example": example,
                       "status": status, "media": media, "rx": rx, "fn": fn, "group": fn.__module__.rsplit(".", 1)[1]})
        return fn
    return add


def _value(name, spec, raw):
    s = spec["schema"]
    if s["type"] == "integer":
        if not re.match(r"^\d{1,9}$", raw) or not s["minimum"] <= int(raw) <= s["maximum"]:
            raise ApiError(f"{name} {s['minimum']} ile {s['maximum']} arasında bir tam sayı olmalı")
        return int(raw)
    if s["type"] == "boolean":
        if raw.lower() not in ("true", "false"):
            raise ApiError(f"{name} true veya false olmalı")
        return raw.lower() == "true"
    if "enum" in s and raw not in s["enum"]:
        raise ApiError(f"{name} şunlardan biri olmalı: {', '.join(s['enum'])}")
    return raw


def find(method, path):
    """(route, yol parametreleri); yol var ama yöntem yanlışsa 405"""
    hits = [(r, m) for r in ROUTES for m in [r["rx"].match(path)] if m]
    for r, m in hits:
        if r["method"] == method:
            return r, {k: unquote(v) for k, v in m.groupdict().items()}
    raise ApiError("Bu yöntem desteklenmiyor", 405) if hits else ApiError("Bilinmeyen API", 404)


def call(r, params, query, body, client):
    unknown = set(query) - set(r["query"])
    if unknown:  # yanlış yazılan filtre sessizce yok sayılırsa plan istenenden geniş çıkar
        raise ApiError(f"Bilinmeyen parametre: {', '.join(sorted(unknown))}")
    q = {k: s["schema"]["default"] for k, s in r["query"].items() if "default" in s["schema"]}
    q.update({k: _value(k, r["query"][k], v) for k, v in query.items()})
    return r["status"], r["fn"](Request(params, q, body, client))


def page(rows: list, req) -> dict:
    n, size = req.query["page"], req.query["perPage"]
    return {"total": len(rows), "page": n, "perPage": size, "items": rows[(n - 1) * size: n * size]}


def openapi() -> dict:
    paths: dict = {}
    for r in ROUTES:
        op = {"summary": r["summary"], "tags": [r["group"]], "x-scope": r["scope"], "x-example": r["example"],
              "parameters": [{"name": n, "in": "path", "required": True, "schema": {"type": "string"}} for n in re.findall(r"\{(\w+)\}", r["path"])]
              + [{"name": n, "in": "query", **s} for n, s in r["query"].items()],
              "responses": {str(r["status"]): {"description": "Başarılı", "content": {r["media"]: {"schema": {"type": "object" if r["media"] == "application/json" else "string"}}}},
                            "default": {"description": "Hata", "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Error"}}}}}}
        if r["body"]:
            op["requestBody"] = {"required": True, "content": {"application/json": {"schema": r["body"]}}}
        paths.setdefault(r["path"], {})[r["method"].lower()] = op
    return {"openapi": "3.0.3", "info": {"title": "Trinity Unix patch API", "version": "1"}, "servers": [{"url": PREFIX}], "security": [{"apiKey": []}], "paths": paths,
            "components": {"securitySchemes": {"apiKey": {"type": "http", "scheme": "bearer"}},
                           "schemas": {"Error": {"type": "object", "properties": {"error": {"type": "string"}}}}}}


def load() -> None:
    for m in sorted(x.name for x in pkgutil.iter_modules(__path__)):
        importlib.import_module(f"{__name__}.{m}")
