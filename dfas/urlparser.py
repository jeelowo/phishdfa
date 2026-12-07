"""Parsing helpers shared by the eight automata.

Only the URL string is inspected.  The parser does not fetch the page, resolve
DNS, or decode percent escapes (those are explicit project limitations).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlsplit

# A URI scheme is a letter followed by letters, digits, '+', '-' or '.'.
_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.\-]*:")


@dataclass(frozen=True)
class ParsedURL:
    """The pieces of a URL that the indicator automata need."""

    raw: str
    normalized: str
    scheme: str
    authority: str
    host: str
    path: str
    query: str

    @property
    def path_and_query(self) -> str:
        """The substring checked by the dangerous-keyword automaton."""
        return self.path + (f"?{self.query}" if self.query else "")

    @property
    def final_label(self) -> str:
        """Last dot-separated label of the host, or '' when there is none."""
        if not self.host or "." not in self.host:
            return ""
        return self.host.rsplit(".", 1)[-1]

    @property
    def subdomain(self) -> str:
        """Everything left of the last two labels, joined by dots.

        This is deliberately simple: the project does not ship a public-suffix
        list, so ``a.b.example.co.uk`` yields ``a.b.example``.  That is
        documented as a limitation rather than hidden.
        """
        labels = self.host.split(".") if self.host else []
        if len(labels) <= 2:
            return ""
        return ".".join(labels[:-2])

    @property
    def bare_host(self) -> str:
        """Host without a leading ``www.`` (used by the shortener check)."""
        return self.host[4:] if self.host.startswith("www.") else self.host


def parse_url(url: str) -> ParsedURL:
    """Split *url* without performing any network access.

    A missing scheme is normalized to ``http://`` so that a bare
    ``bit.ly/abc`` can still be checked.  The original string is kept in
    ``raw`` for display and for the long-URL automaton.
    """
    raw = (url or "").strip()
    if not raw:
        return ParsedURL("", "", "", "", "", "", "")

    if _SCHEME_RE.match(raw):
        normalized = raw
    elif raw.startswith("//"):
        normalized = "http:" + raw
    else:
        normalized = "http://" + raw

    try:
        parts = urlsplit(normalized)
        host = (parts.hostname or "").lower()
        authority = parts.netloc
        scheme = (parts.scheme or "").lower()
        path = parts.path or ""
        query = parts.query or ""
    except ValueError:
        # urlsplit is forgiving, but a malformed IPv6 bracket can still raise.
        host = authority = scheme = path = query = ""

    return ParsedURL(
        raw=raw,
        normalized=normalized,
        scheme=scheme,
        authority=authority,
        host=host,
        path=path,
        query=query,
    )
