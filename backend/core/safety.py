"""Safety harness: politica estricta de solo lectura hacia los equipos.

Este modulo es la unica puerta de entrada para ejecutar comandos o peticiones hacia
dispositivos. Aplica dos capas:

1. check_cli: allowlist por familia + denylist anclada al primer token.
2. check_http: solo GET/HEAD, rechazo de parametros de mutacion y, si se
   entrega base_url, comprobacion de que el host de la URL sea el permitido.

Ademas expone el sanitizador de secretos, que se aplica a toda configuracion extraida
antes de persistirla, mostrarla o enviarla al LLM.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from urllib.parse import unquote_plus, urlsplit

MAX_COMMAND_LENGTH = 512
READ_ONLY_METHODS = frozenset({"GET", "HEAD"})


class SafetyError(Exception):
    """Una orden o peticion violo la politica de solo lectura."""


# Metodos de transporte soportados contra un equipo real. El metodo lo declara
# el inventario; cualquier otro valor se rechaza antes de abrir conexion, para
# no intentar nunca SSH contra un puerto de API.
SUPPORTED_METHODS: tuple[str, ...] = ("ssh", "restapi", "netconf")


class UnsupportedMethodError(SafetyError):
    """El inventario declara un metodo de transporte que la plataforma no admite."""

    def __init__(self, method: str, device_id: str = "") -> None:
        self.method = method
        self.device_id = device_id
        detalle = f" ({device_id})" if device_id else ""
        super().__init__(
            f"Metodo de transporte no soportado: {method!r}{detalle}. "
            f"Admitidos: {', '.join(SUPPORTED_METHODS)}."
        )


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
# Solo estas dos claves pueden llevar un valor "seguro" sin ser rechazadas.
SAFE_QUERY_KEYS = frozenset({"action", "cmd"})
SAFE_QUERY_VALUES = frozenset({"get", "show", "read", "list"})

# ---------------------------------------------------------------------------
# Familia linux: subconjunto de solo lectura de iproute2, lldpcli, ethtool,
# sysctl, uname y ss. La denylist de escritura es explicita: cualquier otro
# subcomando se rechaza.
# ---------------------------------------------------------------------------
LINUX_ALLOWED_ROOTS = frozenset({"uname", "ip", "lldpcli", "ss", "ethtool", "sysctl"})
# Opciones globales de "ip" que pueden preceder al subcomando.
LINUX_IP_GLOBAL_FLAGS = frozenset(
    {"-brief", "-br", "-4", "-6", "-o", "-c", "-s", "-n", "-t", "-d", "-V", "-version"}
)
# Subcomandos de "ip" de solo lectura y los unicos verbos admitidos tras ellos.
LINUX_IP_READ_VERBS: dict[str, frozenset[str]] = {
    "addr": frozenset({"show", "list"}),
    "address": frozenset({"show", "list"}),
    "link": frozenset({"show", "list"}),
    "route": frozenset({"show", "list"}),
    "neigh": frozenset({"show", "list"}),
    "neighbor": frozenset({"show", "list"}),
}
# Subcomandos de "ip" que gestionan estado: bloqueados siempre.
LINUX_IP_BLOCKED_VERBS = frozenset(
    {"fw", "dhcp-server", "service", "rule", "xfrm", "netns", "monitor"}
)
# Unicas opciones de ethtool que solo leen; el resto son cambios de estado.
ETHTOOL_READ_FLAGS = frozenset({"-i", "-S", "-T", "--version", "--help"})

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


def _check_linux_ip(segment: str, tokens: list[str]) -> None:
    """Valida un comando de iproute2: solo lectura de address, link y route."""
    words = [token for token in tokens[1:] if not token.startswith("-")]
    if not words:
        # Solo opciones globales: "ip -brief", "ip -V".
        for token in tokens[1:]:
            if token not in LINUX_IP_GLOBAL_FLAGS:
                raise SafetyError(f"Comando ip bloqueado: {segment}")
        return
    verb = words[0]
    if verb in LINUX_IP_BLOCKED_VERBS:
        raise SafetyError(f"Comando ip bloqueado (es escritura): {segment}")
    allowed = LINUX_IP_READ_VERBS.get(verb)
    if allowed is None:
        raise SafetyError(f"Subcomando ip no permitido: {segment}")
    rest = words[1:]
    if not rest:
        # "ip addr", "ip link" y "ip route" sin verbo listan el estado.
        return
    if rest[0] not in allowed:
        raise SafetyError(f"Comando ip bloqueado (es escritura): {segment}")


def _check_linux(segment: str) -> None:
    """Aplica la politica de solo lectura de la familia linux."""
    low = segment.lower()
    tokens = low.split()
    root = tokens[0]
    if root not in LINUX_ALLOWED_ROOTS:
        raise SafetyError(f"Comando fuera de la allowlist de linux: {segment}")
    if root in ("uname", "ss"):
        return
    if root == "lldpcli":
        if len(tokens) < 2 or tokens[1] != "show":
            raise SafetyError(f"Comando lldpcli bloqueado (es escritura): {segment}")
        return
    if root == "sysctl":
        if any(token == "-w" or token.startswith("-w=") for token in tokens[1:]):
            raise SafetyError(f"sysctl -w bloqueado (es escritura): {segment}")
        return
    if root == "ethtool":
        for token in tokens[1:]:
            if token.startswith("-") and token not in ETHTOOL_READ_FLAGS:
                raise SafetyError(
                    f"ethtool con subcomando de cambio bloqueado: {segment}"
                )
        return
    _check_linux_ip(segment, tokens)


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
    if vendor == "linux":
        _check_linux(segment)
        return
    prefixes = ALLOWED_PREFIXES.get(vendor)
    if not prefixes:
        raise SafetyError(f"Vendor no soportado por la politica: {vendor}")
    if _matches_prefix(segment, prefixes):
        return
    if vendor == "fortinet" and _matches_prefix(segment, FORTINET_ALLOWED_SPECIAL):
        return
    raise SafetyError(f"Comando fuera de la allowlist de {vendor}: {segment}")


def _endpoint(raw: str) -> tuple[str, str, int | None]:
    """Extrae (host, esquema, puerto efectivo) de una URL."""
    candidate = raw if "//" in raw else "//" + raw
    parts = urlsplit(candidate)
    host = (parts.hostname or "").lower()
    scheme = parts.scheme.lower()
    default_port = {"http": 80, "https": 443}.get(scheme)
    return host, scheme, parts.port or default_port


def _check_same_host(url: str, base_url: str) -> None:
    """Rechaza una URL cuyo host no sea el del base_url permitido (SSRF)."""
    url_host, url_scheme, url_port = _endpoint(url)
    base_host, base_scheme, base_port = _endpoint(base_url)
    if not url_host or url_host != base_host:
        raise SafetyError(f"Host de la URL fuera del base_url permitido: {url}")
    if url_scheme and base_scheme and url_scheme != base_scheme:
        raise SafetyError(f"Esquema de la URL distinto del base_url permitido: {url}")
    if url_port is not None and base_port is not None and url_port != base_port:
        raise SafetyError(f"Puerto de la URL distinto del base_url permitido: {url}")


def check_http(method: str, url: str, base_url: str | None = None) -> str:
    """Valida una peticion HTTP saliente. Solo se admite GET/HEAD.

    Si se entrega base_url, el host (y esquema y puerto) de la URL debe coincidir
    con el del base_url: un urljoin puede escapar del host permitido hacia un
    servidor ajeno.
    """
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
            key = key.strip().lower()
            if key in BLOCKED_QUERY_KEYS:
                safe_value = unquote_plus(value.strip().lower())
                if key not in SAFE_QUERY_KEYS or safe_value not in SAFE_QUERY_VALUES:
                    raise SafetyError(f"Parametro de mutacion bloqueado en la URL: {chunk}")
    if base_url:
        _check_same_host(url, base_url)
    return url


# ---------------------------------------------------------------------------
# Sanitizador de secretos
# ---------------------------------------------------------------------------

# Nombres de clave cuyo valor es un secreto. Se ordenan de la forma mas larga a
# la mas corta para que la alternativa mas especifica gane el emparejamiento
# ("pre-shared-key" antes que "key").
SECRET_KEY_NAMES: tuple[str, ...] = (
    "wpa2-pre-shared-key",
    "pre-shared-key",
    "secret-key",
    "authentication-key",
    "encrypted-key",
    "auth-key",
    "key-string",
    "api-key",
    "api_key",
    "apikey",
    "privkey",
    "radius key",
    "passphrase",
    "password",
    "passwd",
    "psksecret",
    "secret",
    "community",
    "certificate",
    "token",
    "keys",
    "key",
    "md5",
    "sha1",
    "sha256",
    "hash",
)

# Tokens que, solos, ya delatan una credencial en el nombre de un campo.
SECRET_KEY_TOKENS = frozenset(
    {
        "key",
        "keys",
        "token",
        "apikey",
        "privkey",
        "secret",
        "password",
        "passwd",
        "passphrase",
        "psk",
        "psksecret",
        "community",
        "certificate",
        "hash",
        "md5",
        "sha1",
        "sha256",
    }
)

# El valor enmascarado es todo lo que sigue a la clave en la linea: si hay varios
# tokens se ocultan todos, si hay uno se oculta ese. El nombre de la clave se
# conserva visible para que el resto del motor sepa que ahi hay una credencial.
_SECRET_RE = re.compile(
    r"(?i)\b(?P<key>" + "|".join(re.escape(name) for name in SECRET_KEY_NAMES) + r")\b"
    r"(?P<sep>[ \t]*=[ \t]*|[ \t]+)"
    r"(?P<val>[^\n]*)"
)

REDACTED = "***REDACTED***"


def _mask_match(match: re.Match) -> str:
    """Conserva el nombre de la clave y enmascara todo el valor que la sigue."""
    return f"{match.group('key')}{match.group('sep')}{REDACTED}"


def sanitize_secrets(text: str) -> str:
    """Enmascara los valores de secretos conservando la clave visible."""
    if not text:
        return text
    return _SECRET_RE.sub(_mask_match, text)


def _is_secret_key(name: str) -> bool:
    """Indica si el nombre de un campo denota una credencial."""
    low = str(name).lower()
    tokens = {token for token in re.split(r"[^a-z0-9]+", low) if token}
    if tokens & SECRET_KEY_TOKENS:
        return True
    compact = re.sub(r"[^a-z0-9]+", "", low)
    return compact in {
        "apikey",
        "privkey",
        "secretkey",
        "authtoken",
        "apitoken",
        "radiuskey",
        "communitykey",
    }


def sanitize_mapping(data: Mapping) -> dict:
    """Enmascara valores de un mapping segun el nombre de la clave."""
    out: dict = {}
    for key, value in data.items():
        if isinstance(value, str):
            out[key] = REDACTED if _is_secret_key(key) else sanitize_secrets(value)
        elif isinstance(value, Mapping):
            out[key] = sanitize_mapping(value)
        elif isinstance(value, list):
            out[key] = [
                sanitize_mapping(item)
                if isinstance(item, Mapping)
                else sanitize_secrets(item)
                if isinstance(item, str)
                else item
                for item in value
            ]
        else:
            out[key] = value
    return out
