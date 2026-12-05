"""Small URL helpers shared by the evaluator and the checks.

Only `urllib.parse` is used. Nothing here touches the network.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import PurePosixPath, PureWindowsPath
from urllib.parse import unquote, urlsplit

DEFAULT_PORTS = {"http": 80, "https": 443, "ws": 80, "wss": 443, "ftp": 21}
SPECIAL_SCHEMES = {"http", "https", "ws", "wss", "ftp", "file"}


@dataclass(frozen=True)
class Url:
    scheme: str
    host: str | None
    port: int | None
    path: str
    raw: str

    @property
    def effective_port(self) -> int | None:
        return self.port if self.port is not None else DEFAULT_PORTS.get(self.scheme)

    @property
    def origin(self) -> Origin | None:
        if self.scheme in ("http", "https", "ws", "wss", "ftp") and self.host:
            return Origin(self.scheme, self.host, self.effective_port)
        return None


@dataclass(frozen=True)
class Origin:
    scheme: str
    host: str
    port: int | None

    def serialize(self) -> str:
        default = DEFAULT_PORTS.get(self.scheme)
        port = "" if self.port is None or self.port == default else f":{self.port}"
        return f"{self.scheme}://{self.host}{port}"


def parse_url(raw: str) -> Url:
    """Parse an absolute URL. Raises ValueError when it has no scheme."""
    raw = raw.strip()
    parts = urlsplit(raw)
    scheme = parts.scheme.lower()
    if not scheme:
        raise ValueError(f"not an absolute URL: {raw!r}")
    host = parts.hostname.lower().rstrip(".") if parts.hostname else None
    try:
        port = parts.port
    except ValueError:
        port = None
    if port is not None and port == DEFAULT_PORTS.get(scheme):
        port = None  # URL parser drops a port equal to the scheme default
    path = parts.path
    if scheme in SPECIAL_SCHEMES and not path:
        path = "/"
    if scheme not in SPECIAL_SCHEMES and parts.netloc == "":
        # opaque path, e.g. data:text/plain,hi or blob:...
        path = raw.split(":", 1)[1]
    return Url(scheme, host or None, port, path, raw)


def parse_origin(raw: str) -> Origin:
    url = parse_url(raw)
    origin = url.origin
    if origin is None:
        raise ValueError(f"URL has no tuple origin: {raw!r}")
    return origin


def same_origin(a: Origin, b: Origin) -> bool:
    return a.scheme == b.scheme and a.host == b.host and a.port == b.port


def is_domain(host: str | None) -> bool:
    """True when host is a domain, not an IPv4 or IPv6 literal."""
    if not host:
        return False
    if host.startswith("[") or ":" in host:
        return False
    labels = host.split(".")
    return not all(label.isdigit() for label in labels if label)


def percent_decode(s: str) -> str:
    return unquote(s, errors="surrogateescape")


def is_absolute_any(path: str) -> bool:
    """Judge absoluteness under both Windows and POSIX rules."""
    return PureWindowsPath(path).is_absolute() or PurePosixPath(path).is_absolute() or bool(
        PureWindowsPath(path).drive
    )


def display_path(path: str) -> str:
    """A name safe to print in reports: never an absolute local path."""
    if is_absolute_any(path) or ".." in PureWindowsPath(path).parts or ".." in PurePosixPath(path).parts:
        name = PureWindowsPath(path).name or PurePosixPath(path).name
        return name or "input"
    return str(PurePosixPath(*PureWindowsPath(path).parts)) if "\\" in path else path
