"""Request bodies that carry named fields: multipart/form-data, parsed the same way for redaction and matching."""

from __future__ import annotations

import re
from dataclasses import dataclass

_BOUNDARY_RE = re.compile(r'boundary=(?:"([^"]+)"|([^;,\s]+))', re.I)
_NAME_RE = re.compile(r'\bname="([^"]*)"', re.I)
_FILENAME_RE = re.compile(r'\bfilename="([^"]*)"', re.I)


@dataclass
class Part:
    name: str
    filename: str | None
    head: str  # the part's header lines, as sent
    value: str  # the part's content


def boundary_of(text: str, mime: str = "") -> str | None:
    m = _BOUNDARY_RE.search(mime or "")
    if m:
        return m.group(1) or m.group(2)
    first = text.lstrip("\r\n").split("\n", 1)[0].rstrip("\r")
    if first.startswith("--") and len(first) > 2 and "content-disposition" in text[:2000].lower():
        return first[2:]
    return None


def is_multipart(text: str | None, mime: str = "") -> bool:
    return bool(text) and ("multipart/form-data" in (mime or "").lower() or boundary_of(text, "") is not None)


def parse_multipart(text: str, mime: str = "") -> tuple[str, list[Part]] | None:
    """(boundary, parts), or None if this isn't a multipart body we can read. Falls back to the body's first
    line when the Content-Type's boundary doesn't occur in the body."""
    b = boundary_of(text, mime)
    if b and ("--" + b) not in text:
        b = boundary_of(text, "")
    if not b:
        return None
    delim = "--" + b
    chunks = text.split(delim)
    parts = []
    for chunk in chunks[1:]:
        if chunk.startswith("--"):  # the closing delimiter
            break
        chunk = chunk[2:] if chunk.startswith("\r\n") else chunk[1:] if chunk.startswith("\n") else chunk
        sep = "\r\n\r\n" if "\r\n\r\n" in chunk else "\n\n"
        head, _, value = chunk.partition(sep)
        if value.endswith("\r\n"):
            value = value[:-2]
        elif value.endswith("\n"):
            value = value[:-1]
        nm = _NAME_RE.search(head)
        fn = _FILENAME_RE.search(head)
        parts.append(Part(nm.group(1) if nm else "", fn.group(1) if fn else None, head, value))
    return (b, parts) if parts else None


def build_multipart(boundary: str, parts: list[Part], newline: str = "\r\n") -> str:
    out = []
    for p in parts:
        out.append(f"--{boundary}{newline}{p.head}{newline}{newline}{p.value}{newline}")
    out.append(f"--{boundary}--{newline}")
    return "".join(out)
