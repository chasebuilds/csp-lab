"""Load saved traffic: HAR files and raw header dumps. Never fetches anything."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from .urls import display_path


@dataclass
class Exchange:
    url: str
    status: int = 200
    method: str = "GET"
    request_headers: list[tuple[str, str]] = field(default_factory=list)
    response_headers: list[tuple[str, str]] = field(default_factory=list)
    mime: str = ""
    resource_type: str = ""  # HAR _resourceType when present (document, script, ...)
    source: str = "input"  # display name of the file it came from
    index: int = 0

    def header(self, name: str, response: bool = True) -> str | None:
        name = name.lower()
        items = self.response_headers if response else self.request_headers
        vals = [v for k, v in items if k.lower() == name]
        return ", ".join(vals) if vals else None

    def headers_all(self, name: str, response: bool = True) -> list[str]:
        name = name.lower()
        items = self.response_headers if response else self.request_headers
        return [v for k, v in items if k.lower() == name]

    @property
    def content_type(self) -> str:
        ct = self.header("content-type") or self.mime or ""
        return ct.split(";", 1)[0].strip().lower()

    @property
    def is_document(self) -> bool:
        if self.resource_type:
            return self.resource_type.lower() in ("document", "iframe", "subdocument")
        return self.content_type in ("text/html", "application/xhtml+xml")

    @property
    def is_https(self) -> bool:
        return self.url.lower().startswith("https://")


def load_har(path: Path) -> list[Exchange]:
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    entries = data.get("log", {}).get("entries", [])
    out = []
    for i, e in enumerate(entries):
        req, resp = e.get("request", {}), e.get("response", {})
        out.append(
            Exchange(
                url=req.get("url", ""),
                status=int(resp.get("status", 0) or 0),
                method=req.get("method", "GET"),
                request_headers=[(h["name"], h["value"]) for h in req.get("headers", [])],
                response_headers=[(h["name"], h["value"]) for h in resp.get("headers", [])],
                mime=resp.get("content", {}).get("mimeType", ""),
                resource_type=e.get("_resourceType", ""),
                source=display_path(str(path)),
                index=i,
            )
        )
    return out


def parse_header_dump(text: str, default_url: str = "https://unknown.test/", source: str = "input") -> list[
    Exchange
]:
    """Parse one or more raw response header blocks.

    Format: blocks separated by blank lines. A block may start with `@url <URL>` and/or a
    status line (`HTTP/1.1 200 OK`), then `Name: value` lines. Lines starting with `>`
    are request headers (for example `> Origin: https://a.example.com`).
    """
    blocks: list[list[str]] = [[]]
    for line in text.splitlines():
        if not line.strip():
            if blocks[-1]:
                blocks.append([])
            continue
        blocks[-1].append(line.rstrip("\r"))
    out = []
    for i, block in enumerate(b for b in blocks if b):
        ex = Exchange(url=default_url, source=source, index=i)
        for line in block:
            if line.startswith("@url "):
                ex.url = line[5:].strip()
            elif line.upper().startswith("HTTP/"):
                parts = line.split()
                if len(parts) > 1 and parts[1].isdigit():
                    ex.status = int(parts[1])
            elif line.startswith(">"):
                k, sep, v = line[1:].strip().partition(":")
                if sep:
                    ex.request_headers.append((k.strip(), v.strip()))
            elif line[:1] in " \t" and ex.response_headers:
                k, v = ex.response_headers[-1]
                ex.response_headers[-1] = (k, v + " " + line.strip())  # obsolete line folding
            else:
                k, sep, v = line.partition(":")
                if sep:
                    ex.response_headers.append((k.strip(), v.strip()))
        if not ex.resource_type and not ex.header("content-type"):
            ex.resource_type = "document"  # a bare header dump is usually a page response
        out.append(ex)
    return out


def load_input(path: Path, default_url: str = "https://unknown.test/") -> list[Exchange]:
    text = path.read_text(encoding="utf-8-sig")
    if path.suffix.lower() == ".har" or text.lstrip().startswith("{"):
        return load_har(path)
    return parse_header_dump(text, default_url, display_path(str(path)))
