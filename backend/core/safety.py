"""Safety harness: politica estricta de solo lectura hacia los equipos.

Este modulo es la unica puerta de entrada para ejecutar comandos o peticiones hacia
dispositivos. Aplica dos capas:

1. check_cli: allowlist por familia + denylist anclada al primer token.
2. check_http: solo GET/HEAD y rechazo de parametros de mutacion.

Ademas expone el sanitizador de secretos, que se aplica a toda configuracion extraida
antes de persistirla, mostrarla o enviarla al LLM.
"""

from __future__ import annotations

import re
from typing import Iterable, Mapping

MAX_COMMAND_LENGTH = 512
READ_ONLY_METHODS = frozenset({"GET", "HEAD"})


class SafetyError(Exception):
    """Una orden o peticion violo la politica de solo lectura."""


# Denylist anclada: el primer token debe coincidir exactamente o ir seguido de separador.
# Nunca se evalua por subcadena, para no bloquear lecturas legitimas como
# "show running-config", "display current-configuration" o "/ip/route/print".
DENY_FIRST_TOKENS = frozenset(
    {
        "conf", "configure", "system-view", "config", "set", "delete", "reload",
        "reboot", "shutdown", "no", "copy", "erase", "format", "commit",
        "rollback", "import", "upgrade", "install", "factory-reset", "reset",
        "restart", "clear", "undo", "save", "write", "terminal", "debug",
        "undebug", "add", "modify", "remove", "move", "group", "aaa", "quit",
        "exit", "ping", "traceroute", "ping6", "unmonitor",
    }
)

# Allowlist por familia: coincidencia exacta del primer token o prefijo seguido de espacio.
ALLOWED_PREFIXES: dict[str, tuple[str, ...]] = {
    "cisco": ("show", "dir"),
    "fortinet": ("get", "show"),
    "huawei": ("display",),
    "aruba": ("show",),
    "paloalto": ("show",),
    "mikrotik": (),
}

# Fortinet expone comandos diagnose de solo lectura muy especificos.
FORTINET_ALLOWED_SPECIAL = ("diagnose lldprx",)

# MikroTik: rutas de lectura. La raiz "/" por si sola no es un comando valido.
MIKROTIK_ALLOWED_ROOTS = ("/ip", "/interface", "/routing", "/queue", "/system/resource", "/caps")
MIKROTIK_ALLOWED_SUFFIXES = ("/print", "/print detail", "/print terse", "/print count-only")
MIKROTIK_EXPORT_ALLOWED = ("/export terse", "/export hide-sensitive")
MIKROTIK_BLOCKED_PREFIXES = ("/tool/", "/user/", "/certificate/", "/file/", "/user-script/")
MIKROTIK_SYSTEM_BLOCKED = ("/system/user", "/system/script", "/system/ssh", "/system/reboot")

# Parametros de query que podrian mutar estado aunque el verbo HTTP sea GET.
BLOCKED_QUERY_KEYS = frozenset({"file", "action", "command", "cmd", "set", "key", "password"})
SAFE_QUERY_VALUES = frozenset({"get", "show", "read", "list"})

_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")


def normalize_command(command: str) -> str:
    """Colapsa espacios, elimina el signo de interrogacion final y normaliza."""
    cmd = re.sub(r"\s+", " ", command).strip()
    if cmd.endswith("?"):
        cmd = cmd[:-1].strip()
    return cmd


def split_segments(command: str) -> list[str]:
    """Divide por ; y | para impedir smuggling de comandos."""
    return [part.strip() for part in re.split(r"[;|]", command) if part.strip()]


def _first_token(segment: str) -> str:
    return segment.split(" ", 1)[0].lower()


def _matches_prefix(segment: str, prefixes: Iterable[str]) -> bool:
    low = segment.lower()
    return any(low == prefix or low.startswith(prefix + " ") for prefix in prefixes)


def _check_mikrotik(segment: str) -> None:
    low = segment.lower()
    if low.startswith(MIKROTIK_BLOCKED_PREFIXES) or low.startswith(MIKROTIK_SYSTEM_BLOCKED):
        raise SafetyError(f"Comando MikroTik bloqueado (es escritura): {segment}")
    if low.startswith("/system/") and not low.startswith("/system/resource"):
        raise SafetyError(f"Comando MikroTik bloqueado (es escritura): {segment}")
    if low.startswith(MIKROTIK_EXPORT_ALLOWED):
        if "file=" in low:
            raise SafetyError(f"/export con file= escribe en disco: {segment}")
        return
    if low.startswith("/monitor"):
        return
    if not low.startswith(MIKROTIK_ALLOWED_ROOTS):
        raise SafetyError(f"Raiz MikroTik no permitida: {segment}")
    if not any(low.endswith(suffix) for suffix in MIKROTIK_ALLOWED_SUFFIXES):
        raise SafetyError(f"Subcomando MikroTik no permitido: {segment}")
    if "file=" in low or "password=" in low:
        raise SafetyError(f"Parametro de escritura en comando MikroTik: {segment}")


def check_cli(vendor: str, command: str) -> str:
    """Valida una orden de solo lectura. Devuelve la orden normalizada.

    Lanza SafetyError si la orden no cumple la politica.
    """
    raw = command or ""
    if len(raw) > MAX_COMMAND_LENGTH:
        raise SafetyError(f"Comando demasiado largo ({len(raw)} caracteres)")
    if _CONTROL_CHARS.search(raw):
        raise SafetyError("El comando contiene caracteres de control")
    cmd = normalize_command(raw)
    if not cmd:
        raise SafetyError("Comando vacio")
    segments = split_segments(cmd)
    if not segments:
        raise SafetyError("Comando vacio tras normalizar")
    for segment in segments:
        _check_segment(vendor, segment)
    return cmd


def _check_segment(vendor: str, segment: str) -> None:
    token = _first_token(segment)
    if token in DENY_FIRST_TOKENS:
        raise SafetyError(f"Comando de escritura o destructivo bloqueado: {segment}")
    if vendor == "mikrotik":
        _check_mikrotik(segment)
        return
    prefixes = ALLOWED_PREFIXES.get(vendor)
    if not prefixes:
        raise SafetyError(f"Vendor no soportado por la politica: {vendor}")
    if _matches_prefix(segment, prefixes):
        return
    if vendor == "fortinet" and _matches_prefix(segment, FORTINET_ALLOWED_SPECIAL):
        return
    raise SafetyError(f"Comando fuera de la allowlist de {vendor}: {segment}")


def check_http(method: str, url: str) -> str:
    """Valida una peticion HTTP saliente. Solo se admite GET/HEAD."""
    verb = (method or "").upper()
    if verb not in READ_ONLY_METHODS:
        raise SafetyError(f"Metodo HTTP bloqueado (solo lectura): {verb}")
    low = (url or "").lower()
    if not low.startswith(("http://", "https://")):
        raise SafetyError(f"URL invalida: {url}")
    query = low.partition("?")[2]
    if query:
        for chunk in query.split("&"):
            if not chunk:
                continue
            key, _, value = chunk.partition("=")
            if key in BLOCKED_QUERY_KEYS and value not in SAFE_QUERY_VALUES:
                raise SafetyError(f"Parametro de mutacion bloqueado en la URL: {chunk}")
    return url


# ---------------------------------------------------------------------------
# Sanitizador de secretos
# ---------------------------------------------------------------------------

_SECRET_RE = re.compile(
    r"(?i)\b(password|passwd|secret|psk|psksecret|pre-shared-key|key-string|"
    r"auth-key|authentication-key|passphrase|community|wpa2-pre-shared-key|"
    r"encrypted-key)\b"
    r"(?P<eq>\s*=\s*|\s+)"
    r"(?P<mod>(?:read|write)\s+)?"
    r"(?P<val>\"[^\"]*\"|ENC\s+\S+|\d\s+\S+|\S+)"
)

REDACTED = "***REDACTED***"


def _mask_match(match: re.Match) -> str:
    key = match.group(1)
    eq = match.group("eq")
    mod = match.group("mod") or ""
    return f"{key}{eq}{mod}{REDACTED}"


def sanitize_secrets(text: str) -> str:
    """Enmascara los valores de secretos conservando la clave visible."""
    if not text:
        return text
    return _SECRET_RE.sub(_mask_match, text)


def sanitize_mapping(data: Mapping) -> dict:
    """Enmascara valores de un mapping segun el nombre de la clave."""
    out: dict = {}
    for key, value in data.items():
        if isinstance(value, str):
            if re.search(
                r"(?i)(password|passwd|secret|psk|community|pre-shared-key|key-string|"
                r"auth-key|encrypted-key)",
                str(key),
            ):
                out[key] = REDACTED
            else:
                out[key] = sanitize_secrets(value)
        elif isinstance(value, Mapping):
            out[key] = sanitize_mapping(value)
        elif isinstance(value, list):
            out[key] = [sanitize_mapping(v) if isinstance(v, Mapping) else v for v in value]
        else:
            out[key] = value
    return out
