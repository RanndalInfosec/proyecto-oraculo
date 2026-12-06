"""
oraculo.py — Deterministic access-control (IDOR/BOLA) and side-effect validation engine.

Validates authorization findings proposed by security agents or auditors without relying
on an LLM-as-a-Judge for the verdict:
- Pre-flight URL/DNS validation (no pre-parse unquoting, userinfo rejected, `ip.is_global`
  policy with link-local, CGNAT, and NAT64 blocks) plus fail-closed post-connect socket
  IP verification (in direct mode without --proxy).
- Anonymous baseline sampling to distinguish public resources from private data leaks.
- Context-aware canonicalization of volatile fields and timestamps.
- Structural JSON diffing with semantic key tokenization to avoid pagination/substring
  false positives.
- Soft-403 (REST, GraphQL, HTTP gRPC-status headers) and contextual Soft-404 detection.
- Safe state-mutation verification (POST/PUT/PATCH/DELETE) via pre/post owner snapshots
  and route/value correlation against the attacker's payload.
- Defense-in-depth boundary isolation of server-derived fields and JSON key paths against
  Indirect Prompt Injection before passing summaries back to LLM agents.
"""

import re
import time
import json
import random
import socket
import ipaddress
import argparse
import hashlib
import difflib
from datetime import datetime, timezone
from urllib.parse import urlparse

import requests

# ---------------------------------------------------------------------------
# SSRF Guardrails (URL Authority Check + Global IP Policy + Socket Check)
# ---------------------------------------------------------------------------
ESQUEMAS_PERMITIDOS = {"http", "https"}
RED_NAT64 = ipaddress.ip_network("64:ff9b::/96")
RED_CGNAT = ipaddress.ip_network("100.64.0.0/10")
CODIGOS_EXITO_HTTP = {200, 201, 202, 204}


def _ip_es_restringida(ip_str, permitir_privadas=False):
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return True, f"IP inválida: {ip_str}"

    if isinstance(ip, ipaddress.IPv6Address):
        if ip in RED_NAT64:
            return True, f"IP en rango NAT64 bloqueado: {ip_str}"
        if ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped

    # Rangos siempre bloqueados incluso en laboratorio local (--allow-private)
    if (
        ip.is_link_local
        or ip.is_multicast
        or ip.is_unspecified
        or (isinstance(ip, ipaddress.IPv4Address) and ip in RED_CGNAT)
        or (ip.is_reserved and not ip.is_loopback)
    ):
        return True, f"IP en rango crítico bloqueado (link-local/CGNAT/reservada): {ip_str}"

    if not permitir_privadas:
        if not ip.is_global:
            return True, f"IP no global bloqueada (usa --allow-private en lab local): {ip_str}"
        return False, "ok"

    # En modo laboratorio local solo permitimos globales, loopback o privadas RFC1918/ULA
    if not (ip.is_global or ip.is_loopback or ip.is_private):
        return True, f"IP fuera de rangos permitidos: {ip_str}"

    return False, "ok"


def _obtener_ip_socket_activo(resp):
    """
    Extrae la IP real del socket conectado en urllib3 v1.x y v2.x.
    Falla cerrado (fail-closed) si no puede inspeccionar el socket.
    Nota: esta comprobación ocurre tras establecer la conexión HTTP (detección
    post-conexión para acotar el riesgo y abortar el procesamiento de la respuesta;
    no sustituye fijación de IP previa a la conexión ni aplica con --proxy).
    """
    raw = getattr(resp, "raw", None)
    if raw is None:
        return None, "objeto resp.raw no disponible"

    candidatos_sock = [
        lambda r: r._connection.sock,
        lambda r: r._fp.fp.raw._sock,
        lambda r: r._fp.fp._sock,
    ]

    for extractor in candidatos_sock:
        try:
            sock = extractor(raw)
            if sock is not None and hasattr(sock, "getpeername"):
                peer = sock.getpeername()
                if isinstance(peer, tuple) and len(peer) >= 1:
                    return str(peer[0]), None
        except Exception:
            continue

    return None, "no se pudo extraer el socket activo de urllib3 (fail-closed)"


def es_destino_seguro(url, dominios_permitidos=None, permitir_privadas=False):
    if not isinstance(url, str) or any(ch in url for ch in ("\r", "\n", "\t", " ")):
        return False, "url con caracteres de control o espacios"

    # Parseo directo SIN unquote() previo para evitar parser differentials con urllib3
    try:
        partes = urlparse(url)
    except ValueError:
        return False, "url malformada"

    if partes.scheme not in ESQUEMAS_PERMITIDOS:
        return False, f"esquema no permitido: {partes.scheme}"

    # Rechazar credenciales embebidas / autoridad ambigua (ej. http://8.8.8.8%2f@127.0.0.1)
    if partes.username is not None or partes.password is not None or "@" in partes.netloc:
        return False, "userinfo/credenciales embebidas (@) no permitidas en la URL"

    host = partes.hostname
    if not host:
        return False, "sin host"

    if dominios_permitidos and not any(
        host == d or host.endswith("." + d) for d in dominios_permitidos
    ):
        return False, f"host fuera de scope: {host}"

    try:
        ips = {info[4][0] for info in socket.getaddrinfo(host, None)}
    except socket.gaierror:
        return False, "no se pudo resolver host por DNS"

    for ip_str in ips:
        bloqueada, motivo = _ip_es_restringida(ip_str, permitir_privadas)
        if bloqueada:
            return False, motivo

    return True, "ok"


# Detecta placeholders reales ({{var}}, ${var}, $VAR) sin bloquear JSON anidado (}}) ni montos ($50)
PATRON_VARIABLE_PLANTILLA = re.compile(
    r"\{\{\s*[a-zA-Z0-9_.-]+\s*\}\}|\$\{[a-zA-Z_][a-zA-Z0-9_]*\}|\$[A-Z_][A-Z0-9_]{1,}"
)


def tiene_variables_sin_reemplazar(*argumentos):
    for arg in argumentos:
        if arg is not None and PATRON_VARIABLE_PLANTILLA.search(str(arg)):
            return True
    return False


# ---------------------------------------------------------------------------
# Enmascarado de Epochs condicionado al contexto de la clave
# ---------------------------------------------------------------------------
CLAVES_VOLATILES_NORMALIZADAS = {
    "timestamp", "ts", "servertime", "date", "createdat", "updatedat",
    "lastlogin", "lastmodified", "requestid", "xrequestid", "traceid",
    "xtraceid", "correlationid", "xcorrelationid", "nonce", "csrf",
    "csrftoken", "xsrftoken", "xcsrftoken", "token", "iat", "exp",
    "nbf", "jti", "etag", "cfray", "expires", "expiresin", "responsetime"
}

REGEX_CLAVE_TEMPORAL = re.compile(
    r"(?:time|date|stamp|at$|exp|iat|nbf|modified|login|seen|created|updated|ttl)",
    re.I
)

PATRON_UUID = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I)
PATRON_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")

PATRONES_VOLATILES_TEXTO = [
    re.compile(r'"(?:timestamp|ts|server_time|serverTime|date|last_login|lastLogin|request_id|requestId|trace_id|traceId|nonce)"\s*:\s*"[^"]*"', re.I),
    re.compile(r'((?:timestamp|ts|server_time|serverTime|date|last_login|lastLogin|exp|iat|nbf)["\']?\s*[:=]\s*["\']?)(?:1[6-9]\d{8}|20\d{8})(?:\d{3})?\b', re.I),
    re.compile(r'(csrf[-_]?token|xsrf[-_]?token)["\']?\s*[:=]\s*["\'][^"\']*["\']', re.I),
]


def _normalizar_nombre_clave(clave):
    return re.sub(r"[^a-z0-9]", "", str(clave).lower())


def _tokenizar_clave(clave):
    """
    Divide una clave en camelCase, PascalCase, snake_case o kebab-case en tokens
    semánticos individuales en minúsculas.
    Ejemplo: 'totalResults' -> ['total', 'results']; 'shipping_status' -> ['shipping', 'status'].
    """
    if not clave:
        return []
    separado = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", str(clave))
    separado = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1 \2", separado)
    return [t for t in re.split(r"[^a-zA-Z0-9]+", separado.lower()) if t]


def _es_numero_epoch_plausible(valor):
    if isinstance(valor, bool) or not isinstance(valor, (int, float)):
        return False
    return (1577836800 <= valor <= 2051222400) or (1577836800000 <= valor <= 2051222400000)


def _limpiar_json_recursivo(obj, clave_padre=""):
    clave_norm = _normalizar_nombre_clave(clave_padre)
    es_contexto_temporal = bool(REGEX_CLAVE_TEMPORAL.search(clave_norm))

    if isinstance(obj, dict):
        limpio = {}
        for k, v in obj.items():
            if _normalizar_nombre_clave(k) in CLAVES_VOLATILES_NORMALIZADAS:
                limpio[k] = "__VOLATIL__"
            else:
                limpio[k] = _limpiar_json_recursivo(v, clave_padre=k)
        return limpio
    elif isinstance(obj, list):
        return [_limpiar_json_recursivo(item, clave_padre=clave_padre) for item in obj]
    elif es_contexto_temporal and _es_numero_epoch_plausible(obj):
        return "__EPOCH_VOLATIL__"
    elif isinstance(obj, str) and es_contexto_temporal:
        if obj.isdigit() and _es_numero_epoch_plausible(int(obj)):
            return "__EPOCH_VOLATIL__"
    return obj


def canonicalizar(texto, content_type=""):
    es_json = "application/json" in content_type.lower() or texto.strip().startswith(("{", "["))
    if es_json:
        try:
            datos = json.loads(texto)
            datos_limpios = _limpiar_json_recursivo(datos)
            return json.dumps(datos_limpios, sort_keys=True, ensure_ascii=False)
        except (ValueError, TypeError):
            pass

    out = texto
    out = PATRONES_VOLATILES_TEXTO[0].sub('"__CLAVE_VOLATIL__": "__VOLATIL__"', out)
    out = PATRONES_VOLATILES_TEXTO[1].sub(r"\1__EPOCH_VOLATIL__", out)
    out = PATRONES_VOLATILES_TEXTO[2].sub("__CSRF_VOLATIL__", out)
    return out


# ---------------------------------------------------------------------------
# Sanitización integral contra Indirect Prompt Injection (Defense-in-Depth)
# ---------------------------------------------------------------------------

def _sanitizar_campo_servidor(texto, max_len=250, envolver_tag=True):
    if texto is None:
        return None
    limpio = str(texto)[:max_len]
    limpio = re.sub(r"[\r\n\t\x00-\x1f\x7f]", " ", limpio)
    reemplazos = {
        "<": "&lt;", ">": "&gt;",
        "\uff1c": "&lt;", "\uff1e": "&gt;",
        "\u276e": "&lt;", "\u276f": "&gt;",
        "\u2039": "&lt;", "\u203a": "&gt;",
    }
    for orig, esc in reemplazos.items():
        limpio = limpio.replace(orig, esc)
    if envolver_tag:
        return f"<untrusted_http_data>{limpio}</untrusted_http_data>"
    return limpio


def resumir_muestra_para_llm(muestra):
    if not muestra:
        return None
    return {
        "status": int(muestra["status"]),
        "content_type": _sanitizar_campo_servidor(muestra["content_type"], max_len=100),
        "grpc_status": _sanitizar_campo_servidor(muestra.get("grpc_status"), max_len=20),
        "length": int(muestra["length"]),
        "hash_canonico": muestra["hash"],
        "location": _sanitizar_campo_servidor(muestra["location"], max_len=200),
        "preview_aislado": _sanitizar_campo_servidor(muestra["body_canon"], max_len=250),
    }


# ---------------------------------------------------------------------------
# Diffing Estructural de JSON por Campos
# ---------------------------------------------------------------------------
CLAVES_IGNORADAS_DIFF = CLAVES_VOLATILES_NORMALIZADAS | {
    "status", "code", "ok", "success", "version", "apiversion", "type", "typename"
}

UMBRAL_COMPATIBILIDAD_ESQUEMA = 0.30


def _aplanar_json(obj, prefijo="$", salida=None):
    if salida is None:
        salida = {}
    if isinstance(obj, dict):
        for k, v in obj.items():
            ruta = f"{prefijo}.{k}"
            _aplanar_json(v, ruta, salida)
    elif isinstance(obj, list):
        for idx, item in enumerate(obj[:50]):
            ruta = f"{prefijo}[{idx}]"
            _aplanar_json(item, ruta, salida)
    else:
        if obj not in (None, "", "__VOLATIL__", "__EPOCH_VOLATIL__") and not isinstance(obj, bool):
            salida[prefijo] = obj
    return salida


def _nombre_hoja_crudo(ruta):
    return ruta.split(".")[-1].split("[")[0]


def _nombre_hoja(ruta):
    return _normalizar_nombre_clave(_nombre_hoja_crudo(ruta))


def _nombres_hoja(plano):
    return {_nombre_hoja(ruta) for ruta in plano}


def _jaccard(conjunto_a, conjunto_b):
    union = conjunto_a | conjunto_b
    if not union:
        return 1.0
    return len(conjunto_a & conjunto_b) / len(union)


def _extraer_pista_id_url(url):
    """ID del recurso bajo prueba (último segmento numérico o UUID del path)."""
    try:
        segmentos = [s for s in urlparse(url).path.split("/") if s]
    except Exception:
        return None
    for seg in reversed(segmentos):
        if PATRON_UUID.fullmatch(seg) or seg.isdigit():
            return seg
    return None


VALORES_GENERICOS_BLOCKLIST = {
    "true", "false", "yes", "no", "null", "none", "n/a", "na",
    "dark", "light", "free", "premium", "basic", "pro", "trial", "enterprise",
    "member", "admin", "administrator", "user", "owner", "guest", "viewer",
    "editor", "moderator",
    "active", "inactive", "enabled", "disabled", "pending", "verified",
    "unverified", "approved", "rejected",
    "male", "female", "other", "unknown",
    "usd", "eur", "gbp", "pen", "mxn", "ars", "clp", "cop", "brl",
}

REGEX_LOCALE_GENERICO = re.compile(r"^[a-z]{2}(?:[_-][a-z]{2})?$")
MIN_LONGITUD_VALOR_ESPECIFICO = 8

# Tokens de paginación y conteo público excluidos de la heurística de sensibilidad numérica
TOKENS_PAGINACION_Y_CONTEO = {
    "results", "result", "pages", "page", "count", "counts", "items", "item",
    "hits", "size", "limit", "offset", "perpage", "length", "records", "rows"
}

# Tokens exactos que representan magnitud financiera o identificadores personales sensibles
TOKENS_NUMERICOS_SENSIBLES = {
    "balance", "amount", "saldo", "monto", "price", "precio", "salary", "sueldo",
    "phone", "telefono", "celular", "mobile", "dni", "ssn", "ruc", "taxid",
    "document", "documento", "card", "tarjeta", "account", "cuenta", "iban",
    "cbu", "cvv", "pin", "secret", "userid", "ownerid", "customerid", "credit", "debit"
}

# Compuestos normalizados permitidos para 'total' cuando es inequívocamente monetario
COMPUESTOS_TOTAL_SENSIBLES = {
    "totalamount", "totalbalance", "totaldue", "totalpaid", "totalprice", "totalsalary", "totaldebt"
}


def _es_clave_numerica_sensible(clave_hoja):
    """
    Evalúa la sensibilidad de una clave por tokens semánticos completos:
    - 'totalResults' -> tokens=['total', 'results'] -> paginación -> False.
    - 'shippingStatus' -> tokens=['shipping', 'status'] -> 'pin' no es token -> False.
    - 'balance' o 'totalAmount' -> True.
    """
    if not clave_hoja:
        return False
    tokens = set(_tokenizar_clave(clave_hoja))
    if not tokens:
        return False
    if tokens & TOKENS_PAGINACION_Y_CONTEO:
        return False
    clave_norm = _normalizar_nombre_clave(clave_hoja)
    if clave_norm in COMPUESTOS_TOTAL_SENSIBLES:
        return True
    return bool(tokens & TOKENS_NUMERICOS_SENSIBLES)


def _valor_es_especifico(valor, pista_id=None, clave_hoja=""):
    """
    Determina si un valor primitivo tiene especificidad suficiente para considerarse
    privado del propietario A cuando el Control (C) no comparte el esquema de A.
    """
    if isinstance(valor, bool):
        return False

    # El propio ID solicitado en la URL ya es conocido por el atacante; su eco no es fuga.
    if pista_id is not None and str(valor).strip() == str(pista_id).strip():
        return False

    es_clave_sensible = _es_clave_numerica_sensible(clave_hoja)
    tokens_clave = set(_tokenizar_clave(clave_hoja))

    if isinstance(valor, (int, float)):
        if es_clave_sensible:
            return True
        if isinstance(valor, int) and abs(valor) >= 100000 and not (tokens_clave & TOKENS_PAGINACION_Y_CONTEO):
            return True
        return False

    if not isinstance(valor, str):
        return False

    v = valor.strip()
    if len(v) < 3:
        return False
    if PATRON_UUID.search(v) or PATRON_EMAIL.search(v):
        return True

    v_lower = v.lower()
    if v_lower in VALORES_GENERICOS_BLOCKLIST or REGEX_LOCALE_GENERICO.fullmatch(v_lower):
        return False

    if es_clave_sensible and len(v) >= 4:
        return True

    if len(v) < MIN_LONGITUD_VALOR_ESPECIFICO:
        return False

    umbral_unicidad = min(10, max(5, len(v) // 3))
    return len(set(v_lower)) >= umbral_unicidad


def comparar_json_estructural(muestra_a, muestra_b, muestra_c, pista_id=None, muestra_anon=None):
    """
    Analiza campo por campo los JSON canonicalizados de Baseline (A), Prueba (B),
    Control (C) y opcionalmente la muestra Anónima (sin cookie) para excluir campos públicos.
    Todas las rutas devueltas en `campos_filtrados` se sanitizan y aíslan contra
    Indirect Prompt Injection a través de nombres de clave controlados por el servidor.
    """
    try:
        ja = json.loads(muestra_a["body_canon"])
        jb = json.loads(muestra_b["body_canon"])
    except (ValueError, TypeError):
        return {"es_json": False, "campos_filtrados": [], "ratio_fuga": 0.0,
                "compatibilidad_esquema": 0.0, "control_confiable": False}

    try:
        jc = json.loads(muestra_c["body_canon"])
    except (ValueError, TypeError):
        jc = {}

    plano_anon = {}
    if muestra_anon and muestra_anon.get("status") in CODIGOS_EXITO_HTTP:
        try:
            plano_anon = _aplanar_json(json.loads(muestra_anon["body_canon"]))
        except (ValueError, TypeError):
            plano_anon = {}

    plano_a = _aplanar_json(ja)
    plano_b = _aplanar_json(jb)
    plano_c = _aplanar_json(jc)

    compatibilidad = _jaccard(_nombres_hoja(plano_a), _nombres_hoja(plano_c))
    control_confiable = (
        muestra_c.get("status") in CODIGOS_EXITO_HTTP
        and bool(plano_c)
        and compatibilidad >= UMBRAL_COMPATIBILIDAD_ESQUEMA
    )

    campos_privados_a = {}
    for ruta, val_a in plano_a.items():
        hoja_cruda = _nombre_hoja_crudo(ruta)
        hoja_norm = _normalizar_nombre_clave(hoja_cruda)
        if hoja_norm in CLAVES_IGNORADAS_DIFF:
            continue
        if pista_id is not None and str(val_a).strip() == str(pista_id).strip():
            continue
        if plano_c.get(ruta) == val_a:
            continue
        if plano_anon.get(ruta) == val_a:
            continue
        if isinstance(val_a, str) and len(val_a.strip()) < 3:
            continue
        if not control_confiable and not _valor_es_especifico(val_a, pista_id=pista_id, clave_hoja=hoja_cruda):
            continue
        campos_privados_a[ruta] = val_a

    if not campos_privados_a:
        return {"es_json": True, "campos_filtrados": [], "ratio_fuga": 0.0,
                "compatibilidad_esquema": round(compatibilidad, 3), "control_confiable": control_confiable}

    filtrados_raw = [
        ruta for ruta, val_a in campos_privados_a.items()
        if plano_b.get(ruta) == val_a
    ]
    filtrados_aislados = [
        _sanitizar_campo_servidor(ruta, max_len=160, envolver_tag=True)
        for ruta in filtrados_raw[:15]
    ]
    ratio = len(filtrados_raw) / len(campos_privados_a)
    return {
        "es_json": True,
        "total_campos_privados_a": len(campos_privados_a),
        "campos_filtrados": filtrados_aislados,
        "ratio_fuga": round(ratio, 3),
        "compatibilidad_esquema": round(compatibilidad, 3),
        "control_confiable": control_confiable,
    }


MAX_LEN_SEQUENCEMATCHER = 4096


def evaluar_similitud(muestra_x, muestra_y, umbral_pequeno=0.97):
    if muestra_x["hash"] == muestra_y["hash"]:
        return True, False

    texto_x = muestra_x["body_canon"]
    texto_y = muestra_y["body_canon"]

    if len(texto_x) > MAX_LEN_SEQUENCEMATCHER or len(texto_y) > MAX_LEN_SEQUENCEMATCHER:
        max_len = max(len(texto_x), len(texto_y), 1)
        diff_relativa = abs(len(texto_x) - len(texto_y)) / max_len
        return False, (diff_relativa < 0.05)

    ratio = difflib.SequenceMatcher(None, texto_x, texto_y).ratio()
    return (ratio >= umbral_pequeno), False


# ---------------------------------------------------------------------------
# Detector de Soft-403 y Soft-404 (REST + GraphQL + cabeceras HTTP grpc-status)
# ---------------------------------------------------------------------------
CLAVES_CONTENEDOR_ERROR = {"error", "errors", "extensions", "fault"}
CLAVES_TEXTO_ERROR = {"message", "detail", "reason", "title", "code", "error", "description"}

VALORES_DENEGACION = re.compile(
    r"\b(?:forbidden|unauthorized|access[_\s-]?denied|permission[_\s-]?denied|not[_\s-]?authorized|unauthenticated|insufficient[_\s-]?permissions|login[_\s-]?required)\b",
    re.I
)

VALORES_INEXISTENCIA = re.compile(
    r"\b(?:not[_\s-]?found|no[_\s-]?encontrado|no[_\s-]?existe|does[_\s-]?not[_\s-]?exist|resource[_\s-]?not[_\s-]?found|404)\b",
    re.I
)

PATRONES_SOFT_DENY_TEXTO = [
    re.compile(r'"(?:error|message|status|code|detail)"\s*:\s*"(?:forbidden|unauthorized|access denied|not authorized|permission denied|unauthenticated)"', re.I),
    re.compile(r'"(?:authenticated|authorized)"\s*:\s*false\b', re.I),
]


def _json_contiene_denegacion(obj, en_contenedor_error=False):
    if isinstance(obj, dict):
        for k, v in obj.items():
            k_norm = _normalizar_nombre_clave(k)
            if k_norm in {"authenticated", "authorized", "isauthenticated", "isauthorized"} and v is False:
                return True

        tiene_flag_fallo = any(
            _normalizar_nombre_clave(k) in {"success", "ok"} and v is False
            for k, v in obj.items()
        )
        contexto_error_local = en_contenedor_error or tiene_flag_fallo

        for k, v in obj.items():
            k_norm = _normalizar_nombre_clave(k)
            if isinstance(v, str) and (contexto_error_local or k_norm in {"error", "errorcode"}):
                if k_norm in CLAVES_TEXTO_ERROR and VALORES_DENEGACION.search(v):
                    return True
            elif isinstance(v, (dict, list)):
                entra_a_error = en_contenedor_error or (k_norm in CLAVES_CONTENEDOR_ERROR)
                if _json_contiene_denegacion(v, entra_a_error):
                    return True

    elif isinstance(obj, list):
        return any(_json_contiene_denegacion(item, en_contenedor_error) for item in obj)
    return False


def contiene_soft_403(muestra_prueba, muestra_baseline):
    grpc_b = str(muestra_prueba.get("grpc_status", "")).strip()
    grpc_a = str(muestra_baseline.get("grpc_status", "")).strip()
    if grpc_b in {"7", "16"} and grpc_a not in {"7", "16"}:
        return True

    cuerpo_prueba = muestra_prueba["body_raw"]
    cuerpo_baseline = muestra_baseline["body_raw"]

    try:
        json_b = json.loads(cuerpo_prueba)
        json_a = json.loads(cuerpo_baseline)
        if _json_contiene_denegacion(json_b) and not _json_contiene_denegacion(json_a):
            return True
    except (ValueError, TypeError):
        pass

    for patron in PATRONES_SOFT_DENY_TEXTO:
        if patron.search(cuerpo_prueba) and not patron.search(cuerpo_baseline):
            return True
    return False


def _es_soft_404(muestra, referencia_existente=None):
    """
    Detecta respuestas que semánticamente indican que el recurso NO existe:
      - 404 / 410 nativos o cabecera HTTP grpc-status 5 (NOT_FOUND).
      - HTTP 204 o cuerpos vacíos ("", "null", "{}", "[]") solo si `referencia_existente`
        (ej. `pre_a`) devolvió un HTTP 200 con contenido real.
      - HTTP 200 con JSON que contiene `data: null` + mensaje de inexistencia, o
        claves de error explícitas de "not found".
    """
    if muestra is None:
        return False
    if muestra["status"] in (404, 410):
        return True
    if str(muestra.get("grpc_status", "")).strip() == "5":
        return True

    ref_tiene_cuerpo = (
        referencia_existente is not None
        and referencia_existente.get("status") == 200
        and referencia_existente.get("body_raw", "").strip() not in ("", "null", "{}", "[]")
    )

    if muestra["status"] == 204:
        return bool(ref_tiene_cuerpo)

    if muestra["status"] == 200:
        texto = muestra.get("body_raw", "").strip()
        if texto in ("", "null", "{}", "[]"):
            return bool(ref_tiene_cuerpo)
        try:
            datos = json.loads(texto)
            if isinstance(datos, dict):
                if datos.get("data") is None and VALORES_INEXISTENCIA.search(texto):
                    return True
                for k, v in datos.items():
                    if _normalizar_nombre_clave(k) in CLAVES_TEXTO_ERROR and isinstance(v, str):
                        if VALORES_INEXISTENCIA.search(v):
                            return True
        except (ValueError, TypeError):
            pass
    return False


# ---------------------------------------------------------------------------
# Petición con requests.Session explícita, Backoff y Proxy
# ---------------------------------------------------------------------------

def pedir(
    url, cookie=None, metodo="GET", body=None, content_type_req=None,
    intentos=2, timeout=6, permitir_privadas=False, proxy_url=None
):
    muestras = []
    with requests.Session() as sesion:
        sesion.trust_env = False
        proxies = {"http": proxy_url, "https": proxy_url} if proxy_url else None

        headers = {
            "User-Agent": "Mozilla/5.0 (compatible; OraculoValidator/1.0)",
            "Accept": "application/json, text/html;q=0.9, */*;q=0.8",
        }
        if cookie:
            headers["Cookie"] = cookie
        if content_type_req:
            headers["Content-Type"] = content_type_req

        for intento in range(intentos):
            if intento > 0:
                time.sleep((0.4 * (2 ** intento)) + random.uniform(0.05, 0.25))

            try:
                with sesion.request(
                    metodo, url,
                    headers=headers,
                    data=body,
                    timeout=timeout,
                    allow_redirects=False,
                    stream=True,
                    proxies=proxies
                ) as resp:
                    if not proxy_url:
                        ip_conectada, error_sock = _obtener_ip_socket_activo(resp)
                        if error_sock is not None:
                            return None, error_sock

                        bloqueada, motivo = _ip_es_restringida(ip_conectada, permitir_privadas)
                        if bloqueada:
                            return None, f"IP restringida detectada en socket activo: {motivo}"

                    if resp.status_code in (429, 503) and intento < intentos - 1:
                        continue

                    contenido_bytes = resp.raw.read(524288, decode_content=True)
                    texto_crudo = contenido_bytes.decode(resp.encoding or "utf-8", errors="replace")
                    content_type = resp.headers.get("Content-Type", "")
                    location_hdr = resp.headers.get("Location")
                    grpc_status = resp.headers.get("grpc-status")

            except requests.RequestException:
                muestras.append(None)
                continue

            cuerpo_canon = canonicalizar(texto_crudo, content_type)
            muestras.append({
                "status": resp.status_code,
                "content_type": content_type,
                "grpc_status": grpc_status,
                "location": location_hdr,
                "length": len(texto_crudo),
                "body_raw": texto_crudo,
                "body_canon": cuerpo_canon,
                "hash": hashlib.sha256(cuerpo_canon.encode("utf-8", "ignore")).hexdigest(),
            })

    validas = [m for m in muestras if m is not None]
    if not validas:
        return None, "sin respuesta tras reintentos"

    hashes = {m["hash"] for m in validas}
    if len(hashes) > 1 and len(validas) > 1:
        return None, "respuesta inestable entre muestras (ruido dinámico no canonicalizado o WAF)"

    return validas[0], "ok"


# ---------------------------------------------------------------------------
# Motor de Decisión (Lectura Idempotente + Verificación Pre/Post Estado)
# ---------------------------------------------------------------------------

MIN_LONGITUD_CANARIO = 6
METODOS_IDEMPOTENTES = {"GET", "HEAD", "OPTIONS"}


def _sanitizar_id_archivo(endpoint_id):
    limpio = re.sub(r"[^a-zA-Z0-9_-]", "_", str(endpoint_id or "ep_manual"))
    return limpio[:64] or "ep_manual"


def _aplanar_payload(body):
    if not body:
        return {}
    try:
        datos = json.loads(body) if isinstance(body, str) else body
    except (ValueError, TypeError):
        return {}
    if not isinstance(datos, (dict, list)):
        return {}
    return _aplanar_json(datos)


def _sufijos_ruta_normalizados(ruta):
    """
    Extrae una tupla con (hoja_norm, padre_hoja_norm) a partir de un JSONPath
    como '$.order.status' -> ('status', 'order.status').
    """
    segmentos = [
        _normalizar_nombre_clave(s.split("[")[0])
        for s in ruta.split(".")
        if s and s != "$"
    ]
    segmentos = [s for s in segmentos if s]
    if not segmentos:
        return "", ""
    hoja = segmentos[-1][:64]
    sufijo_2 = ".".join(segmentos[-2:])[:64] if len(segmentos) >= 2 else hoja
    return hoja, sufijo_2


def _correlacionar_cambio_con_payload(pre_a, post_a, body):
    """
    Correlaciona los cambios observados entre `pre_a` y `post_a` con el payload enviado
    por B para descartar ruido asíncrono en sub-objetos ajenos:
      1. Si tanto la ruta modificada en A como el payload tienen 2+ niveles (ej.
         `order.status` vs `shipment.status`), exige coincidencia en `padre.hoja`.
      2. Si el payload es plano (ej. `{"status": "cancelled"}`), exige que el nuevo
         valor en `post_a` coincida con el valor inyectado o que el campo esté en la
         raíz (o bajo un contenedor genérico `data`/`result`/`item`).
    """
    try:
        plano_pre = _aplanar_json(json.loads(pre_a["body_canon"]))
        plano_post = _aplanar_json(json.loads(post_a["body_canon"]))
    except (ValueError, TypeError):
        return "no_verificable", "no_verificable (respuesta no es JSON)"

    plano_payload = _aplanar_payload(body)
    if not plano_payload:
        return "no_verificable", "no_verificable (payload no es JSON o está vacío)"

    rutas_cambiadas = {
        r for r in (set(plano_pre) | set(plano_post))
        if plano_pre.get(r) != plano_post.get(r)
    }
    if not rutas_cambiadas:
        return "no_correlacionado", "no_correlacionado (sin diferencias detectables en hojas JSON)"

    CONTENEDORES_RAIZ_GENERICOS = {"data", "result", "results", "item", "resource", "payload"}

    for r_cambio in rutas_cambiadas:
        hoja_c, suf2_c = _sufijos_ruta_normalizados(r_cambio)
        val_nuevo = plano_post.get(r_cambio)
        padre_c = suf2_c.split(".")[0] if "." in suf2_c else ""

        for r_pay, val_pay in plano_payload.items():
            hoja_p, suf2_p = _sufijos_ruta_normalizados(r_pay)
            if hoja_c != hoja_p:
                continue

            if "." in suf2_p and suf2_c == suf2_p:
                return "correlacionado", f"correlacionado (ruta {suf2_c} coincide con el payload de B)"

            if val_nuevo is not None and str(val_nuevo).strip().lower() == str(val_pay).strip().lower():
                return "correlacionado", f"correlacionado (campo {hoja_c} adoptó el valor enviado por B)"

            if "." not in suf2_p and (not padre_c or padre_c in CONTENEDORES_RAIZ_GENERICOS):
                return "correlacionado", f"correlacionado (campo raíz {hoja_c} modificado tras payload de B)"

    return (
        "no_correlacionado",
        "no_correlacionado (el cambio ocurrió en un sub-objeto o valor que no coincide con el payload de B; probable ruido de fondo)"
    )


def oraculo(
    url_objetivo, cookie_a, cookie_b, url_control,
    metodo="GET", body=None, content_type_req=None,
    dominios_permitidos=None, permitir_privadas=False,
    canario=None, endpoint_id="ep_manual", proxy_url=None,
    url_verificacion=None, permitir_mutaciones=False
):
    metodo = metodo.upper()
    ep_safe = _sanitizar_id_archivo(endpoint_id)
    archivo_llm = f"evidencia_llm_{ep_safe}.json"
    archivo_humana = f"evidencia_humana_{ep_safe}.json"

    evidencia_humana = {"endpoint_id": endpoint_id, "metodo": metodo, "url_objetivo": url_objetivo, "url_control": url_control}
    evidencia_llm = {"endpoint_id": endpoint_id, "metodo": metodo, "url_objetivo": url_objetivo, "url_control": url_control}

    def _emitir(veredicto_str, razon_str, campos_filtrados=None):
        salida = {
            "endpoint_id": endpoint_id,
            "metodo": metodo,
            "veredicto": veredicto_str,
            "razon": razon_str,
            "campos_filtrados": campos_filtrados or [],
            "evidencia_llm_ref": archivo_llm,
            "evidencia_humana_ref": archivo_humana,
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        }
        return salida, evidencia_llm, evidencia_humana

    if tiene_variables_sin_reemplazar(url_objetivo, cookie_a, cookie_b, url_control, body, url_verificacion):
        return _emitir("no_concluyente", "variable sin reemplazar ($VAR o {{...}})")

    if canario is not None and len(canario.strip()) < MIN_LONGITUD_CANARIO:
        return _emitir("no_concluyente", f"canario demasiado corto (<{MIN_LONGITUD_CANARIO} caracteres)")

    es_mutacion = metodo not in METODOS_IDEMPOTENTES
    if es_mutacion and not permitir_mutaciones:
        return _emitir("no_concluyente", f"método mutante ({metodo}) bloqueado sin --allow-mutating (protección ROE)")

    urls_a_validar = [url_objetivo, url_control]
    if url_verificacion:
        urls_a_validar.append(url_verificacion)

    for u in urls_a_validar:
        ok, motivo = es_destino_seguro(u, dominios_permitidos, permitir_privadas)
        if not ok:
            return _emitir("no_concluyente", f"destino rechazado: {motivo}")

    if cookie_a.strip() == cookie_b.strip():
        return _emitir("no_concluyente", "misma sesión provista en ambos roles")

    # =========================================================================
    # MODO A: ORÁCULO DE EFECTOS SECUNDARIOS (PUT / PATCH / POST / DELETE)
    # =========================================================================
    if es_mutacion:
        url_check = url_verificacion or url_objetivo
        pre_a, motivo_pre = pedir(url_check, cookie_a, "GET", permitir_privadas=permitir_privadas, proxy_url=proxy_url)
        if pre_a is None or pre_a["status"] not in CODIGOS_EXITO_HTTP:
            return _emitir("no_concluyente", f"fallo al leer pre-estado con cuenta A: {motivo_pre}")

        sonda_control_b, _motivo_sonda_b = pedir(
            url_control, cookie_b, "GET", intentos=1,
            permitir_privadas=permitir_privadas, proxy_url=proxy_url
        )
        sonda_control_a, _motivo_sonda_a = pedir(
            url_control, cookie_a, "GET", intentos=1,
            permitir_privadas=permitir_privadas, proxy_url=proxy_url
        )

        if not (_es_soft_404(sonda_control_b, pre_a) and _es_soft_404(sonda_control_a, pre_a)):
            status_b = sonda_control_b["status"] if sonda_control_b is not None else f"sin respuesta ({_motivo_sonda_b})"
            status_a = sonda_control_a["status"] if sonda_control_a is not None else f"sin respuesta ({_motivo_sonda_a})"
            return _emitir(
                "no_concluyente",
                "url_control no confirma inexistencia (404/410/Soft-404) bajo AMBAS identidades "
                f"(cookie_b={status_b}, cookie_a={status_a}) — abortando modo mutante por precaución ROE"
            )

        b, motivo_b = pedir(
            url_objetivo, cookie_b, metodo, body=body, content_type_req=content_type_req,
            intentos=1, permitir_privadas=permitir_privadas, proxy_url=proxy_url
        )
        c, motivo_c = pedir(
            url_control, cookie_b, metodo, body=body, content_type_req=content_type_req,
            intentos=1, permitir_privadas=permitir_privadas, proxy_url=proxy_url
        )
        post_a, motivo_post = pedir(url_check, cookie_a, "GET", permitir_privadas=permitir_privadas, proxy_url=proxy_url)

        for nombre, resp, mot in (("prueba_mutante", b, motivo_b), ("control_mutante", c, motivo_c), ("post_estado", post_a, motivo_post)):
            if resp is None:
                return _emitir("no_concluyente", f"fallo en {nombre}: {mot}")

        evidencia_humana.update({"pre_estado_a": pre_a, "prueba": b, "control": c, "post_estado_a": post_a})
        evidencia_llm.update({
            "pre_estado_a": resumir_muestra_para_llm(pre_a),
            "prueba": resumir_muestra_para_llm(b),
            "control": resumir_muestra_para_llm(c),
            "post_estado_a": resumir_muestra_para_llm(post_a),
        })

        if metodo == "DELETE" and (_es_soft_404(post_a, pre_a) and not _es_soft_404(pre_a)):
            return _emitir("probado", f"efecto secundario confirmado: recurso de A pasó a inexistente (HTTP {post_a['status']}) tras DELETE de B")

        if pre_a["hash"] != post_a["hash"] and post_a["status"] in CODIGOS_EXITO_HTTP:
            estado_corr, desc_corr = _correlacionar_cambio_con_payload(pre_a, post_a, body)
            evidencia_llm["correlacion_payload"] = desc_corr
            if estado_corr == "no_correlacionado":
                return _emitir(
                    "no_concluyente",
                    f"el recurso de A cambió tras {metodo} de B pero en campos/valores ajenos al payload ({desc_corr})"
                )
            return _emitir(
                "probado",
                f"efecto secundario confirmado: el estado canónico del recurso de A cambió tras "
                f"{metodo} de B ({desc_corr})"
            )

        return _emitir("refutado", f"el estado del recurso de A permaneció intacto tras intento {metodo} de B (HTTP {b['status']})")

    # =========================================================================
    # MODO B: ORÁCULO DE LECTURA IDEMPOTENTE (GET / HEAD)
    # =========================================================================
    a, motivo_a = pedir(url_objetivo, cookie_a, metodo, permitir_privadas=permitir_privadas, proxy_url=proxy_url)
    b, motivo_b = pedir(url_objetivo, cookie_b, metodo, permitir_privadas=permitir_privadas, proxy_url=proxy_url)
    c, motivo_c = pedir(url_control, cookie_b, metodo, permitir_privadas=permitir_privadas, proxy_url=proxy_url)
    anon, _motivo_anon = pedir(url_objetivo, None, metodo, intentos=1, permitir_privadas=permitir_privadas, proxy_url=proxy_url)

    for nombre, resp, motivo in (("baseline", a, motivo_a), ("prueba", b, motivo_b), ("control", c, motivo_c)):
        if resp is None:
            return _emitir("no_concluyente", f"fallo en {nombre}: {motivo}")

    evidencia_humana.update({"baseline": a, "prueba": b, "control": c, "anonimo": anon})
    evidencia_llm.update({
        "baseline": resumir_muestra_para_llm(a),
        "prueba": resumir_muestra_para_llm(b),
        "control": resumir_muestra_para_llm(c),
        "anonimo": resumir_muestra_para_llm(anon),
    })

    if a["status"] not in CODIGOS_EXITO_HTTP:
        return _emitir("no_concluyente", f"baseline del propietario no devolvió 2xx (status {a['status']})")

    anon_es_publico = (
        anon is not None
        and anon["status"] in CODIGOS_EXITO_HTTP
        and not contiene_soft_403(anon, a)
    )

    if canario:
        if canario not in a["body_raw"]:
            return _emitir("no_concluyente", "el canario especificado no aparece en el baseline del propietario")
        if canario in c["body_raw"]:
            return _emitir("no_concluyente", "el canario aparece también en el control (dato público/global)")
        if anon_es_publico and canario in anon["body_raw"]:
            return _emitir("refutado", "el canario aparece también sin autenticación (recurso público)")
        if canario in b["body_raw"]:
            return _emitir(
                "probado",
                f"canario privado del propietario filtrado en la respuesta de prueba (HTTP {b['status']})",
                [_sanitizar_campo_servidor(canario, max_len=160, envolver_tag=True)]
            )
        return _emitir("refutado", f"el canario privado no apareció en la respuesta de prueba (HTTP {b['status']})")

    if anon_es_publico:
        iguales_anon_a, _ = evaluar_similitud(anon, a)
        if anon["status"] == a["status"] and iguales_anon_a:
            return _emitir(
                "refutado",
                "recurso públicamente accesible sin autenticación (la respuesta anónima coincide con el baseline del propietario)"
            )

    if b["status"] in (301, 302, 303, 307, 308):
        loc_segura = _sanitizar_campo_servidor(b["location"], max_len=120, envolver_tag=False)
        return _emitir("refutado", f"redirect de bloqueo hacia {loc_segura}")

    if b["status"] in CODIGOS_EXITO_HTTP and contiene_soft_403(b, a):
        return _emitir("refutado", "detectado patrón Soft-403 o denegación gRPC en respuesta 2xx")

    iguales_bc, ambiguo_bc = evaluar_similitud(b, c)
    if b["status"] == c["status"] and iguales_bc:
        return _emitir("no_concluyente", "prueba indistinguible del control (catch-all)")

    if b["status"] in CODIGOS_EXITO_HTTP:
        iguales_ba, ambiguo_ba = evaluar_similitud(b, a)
        if iguales_ba:
            return _emitir("probado", "respuesta canonicalizada coincide con baseline del propietario")

        pista_id = _extraer_pista_id_url(url_objetivo)
        diff_json = comparar_json_estructural(
            a, b, c, pista_id=pista_id, muestra_anon=anon if anon_es_publico else None
        )
        evidencia_llm["diff_estructural"] = diff_json
        if diff_json["es_json"] and diff_json["campos_filtrados"]:
            nivel_confianza = (
                "alta (control con esquema comparable a A)"
                if diff_json.get("control_confiable")
                else "media (control con esquema distinto; validado por especificidad tokenizada del campo/valor)"
            )
            return _emitir(
                "probado",
                f"fuga parcial detectada por diff estructural JSON "
                f"({len(diff_json['campos_filtrados'])} campos privados de A presentes en B; "
                f"confianza {nivel_confianza})",
                diff_json["campos_filtrados"]
            )

        if ambiguo_ba or ambiguo_bc:
            return _emitir(
                "no_concluyente",
                "cuerpo mayor a 4 KB sin coincidencia canónica exacta ni diff JSON concluyente; usa --canary o revisa manualmente"
            )

    return _emitir("refutado", f"sin coincidencia con baseline (HTTP {b['status']}) ni fuga de campos privados")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Proyecto Oráculo — Deterministic access-control validator")
    ap.add_argument("url_objetivo", nargs="?", help="URL del recurso del propietario A")
    ap.add_argument("cookie_propietario", nargs="?", help="Cookie de sesión del propietario A")
    ap.add_argument("cookie_atacante", nargs="?", help="Cookie de sesión del rol de prueba B")
    ap.add_argument("url_control", nargs="?", help="URL inexistente o de control")
    ap.add_argument("--method", default="GET", help="Método HTTP (por defecto GET)")
    ap.add_argument("--body", default=None, help="Cuerpo de la petición para métodos POST/PUT/PATCH")
    ap.add_argument("--content-type", default=None, help="Cabecera Content-Type para la petición")
    ap.add_argument("--verify-url", default=None, help="URL GET para verificar estado pre/post en mutaciones")
    ap.add_argument("--allow-mutating", action="store_true", help="Autorizar métodos no idempotentes (POST/PUT/PATCH/DELETE)")
    ap.add_argument("--allow-domain", action="append", default=None, help="Dominio permitido en scope")
    ap.add_argument("--allow-private", action="store_true", help="Permitir IPs privadas/loopback (para laboratorio local)")
    ap.add_argument("--proxy", default=None, help="Proxy HTTP(S) explícito (ej. http://127.0.0.1:8080 para Caido/Burp)")
    ap.add_argument("--canary", default=None, help="Marcador único privado del propietario A (mínimo 6 caracteres)")
    ap.add_argument("--endpoint-id", default="ep_manual", help="Identificador único del endpoint")
    ap.add_argument("--input-json", default=None, help="Ruta a archivo JSON que cumple con OracleInvocation schema")
    args = ap.parse_args()

    if args.input_json:
        with open(args.input_json, "r", encoding="utf-8") as f_in:
            inv = json.load(f_in)
        veredicto, ev_llm, ev_humana = oraculo(
            inv["url_objetivo"], inv["cookie_role_a"], inv["cookie_role_b"], inv["url_control"],
            metodo=inv.get("metodo", "GET"),
            body=inv.get("body"),
            content_type_req=inv.get("content_type"),
            dominios_permitidos=inv.get("dominios_permitidos"),
            permitir_privadas=inv.get("permitir_privadas", False),
            canario=inv.get("canario"),
            endpoint_id=inv.get("endpoint_id", "ep_json"),
            proxy_url=inv.get("proxy_url"),
            url_verificacion=inv.get("url_verificacion"),
            permitir_mutaciones=inv.get("permitir_mutaciones", False),
        )
    else:
        if not all([args.url_objetivo, args.cookie_propietario, args.cookie_atacante, args.url_control]):
            ap.error("Debes proporcionar los 4 argumentos posicionales o usar --input-json")
        veredicto, ev_llm, ev_humana = oraculo(
            args.url_objetivo, args.cookie_propietario, args.cookie_atacante, args.url_control,
            metodo=args.method, body=args.body, content_type_req=args.content_type,
            dominios_permitidos=args.allow_domain, permitir_privadas=args.allow_private,
            canario=args.canary, endpoint_id=args.endpoint_id, proxy_url=args.proxy,
            url_verificacion=args.verify_url, permitir_mutaciones=args.allow_mutating,
        )

    with open(veredicto["evidencia_llm_ref"], "w", encoding="utf-8") as f_llm:
        json.dump(ev_llm, f_llm, ensure_ascii=False, indent=2)

    with open(veredicto["evidencia_humana_ref"], "w", encoding="utf-8") as f_raw:
        json.dump(ev_humana, f_raw, ensure_ascii=False, indent=2, default=str)

    with open("oraculo_audit_ledger.jsonl", "a", encoding="utf-8") as f_ledger:
        f_ledger.write(json.dumps(veredicto, ensure_ascii=False) + "\n")

    print(json.dumps(veredicto, ensure_ascii=False, indent=2))
