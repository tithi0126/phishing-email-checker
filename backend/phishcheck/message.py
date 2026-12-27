"""Turn raw email bytes into the few facts the checks need. The input is hostile."""
import hashlib
import re
from dataclasses import dataclass, field
from email import message_from_bytes, policy
from email.header import decode_header, make_header
from email.utils import getaddresses
from html.parser import HTMLParser

MAX_BYTES = 5 * 1024 * 1024
MAX_PARTS = 100
MAX_LINKS = 200
# Several standard-library parsers and our patterns slow down badly on very long input,
# so every field is cut to a length no genuine message needs.
MAX_HEADERS = 500
MAX_HEADER_CHARS = 2000
MAX_TEXT_CHARS = 200_000  # body text searched for links, across all parts
MAX_LINK_CHARS = 2000
MAX_LINK_TEXT_CHARS = 500
MAX_NAME_CHARS = 255
TEXT_URL = re.compile(r"""\bhttps?://[^\s<>"')\]]+""", re.IGNORECASE)


class EmailError(ValueError):
    """The input cannot be analysed."""


@dataclass(frozen=True)
class Link:
    url: str
    text: str = ""  # what the reader sees, for HTML links


@dataclass(frozen=True)
class Attachment:
    filename: str
    content_type: str
    size: int
    sha256: str
    head: bytes  # first bytes only, to recognise the real file type


@dataclass
class ParsedEmail:
    raw: bytes
    headers: list = field(default_factory=list)  # (name, decoded value) in original order
    links: list = field(default_factory=list)
    attachments: list = field(default_factory=list)
    notes: list = field(default_factory=list)  # anything skipped because of a limit

    def all(self, name):
        return [value for key, value in self.headers if key.lower() == name.lower()]

    def first(self, name):
        return next(iter(self.all(name)), "")

    def addresses(self, name):
        """(display name, address) pairs from every header of this name."""
        try:
            pairs = getaddresses(self.all(name))
        except RecursionError:  # absurdly nested groups or comments
            return []
        return [(n, a.lower()) for n, a in pairs if "@" in a]

    def domain(self, name):
        found = self.addresses(name)
        return domain_of(found[0][1]) if found else ""


def domain_of(address):
    return address.rsplit("@", 1)[-1].strip(" .>").lower() if "@" in address else ""


def clean(text):
    """Make text safe to store and send: raw UTF-8 bytes are read as such, anything invalid is replaced."""
    try:
        data = text.encode("utf-8", "surrogateescape")
    except UnicodeEncodeError:  # lone surrogates, which some charsets can produce
        data = text.encode("utf-8", "replace")
    return data.decode("utf-8", "replace")


def decode(value):
    """Decode =?utf-8?...?= words and unfold lines. A broken header is kept as it is."""
    text = clean(re.sub(r"\r?\n[ \t]+", " ", str(value)[:MAX_HEADER_CHARS * 2]))
    try:
        text = str(make_header(decode_header(text)))
    except Exception:  # hostile encoded words raise several types
        pass
    return clean(text)[:MAX_HEADER_CHARS]


class _LinkCollector(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links, self.plain = [], []
        self._href, self._text = None, []

    def handle_starttag(self, tag, attrs):
        if tag in ("a", "area"):
            self._close()
            self._href = (dict(attrs).get("href") or "").strip()

    def handle_endtag(self, tag):
        if tag in ("a", "area"):
            self._close()

    def handle_data(self, data):
        (self._text if self._href is not None else self.plain).append(data)

    def _close(self):
        if self._href:
            self.links.append(Link(self._href, " ".join("".join(self._text).split())))
        self._href, self._text = None, []

    def close(self):
        super().close()
        self._close()


def parse(raw: bytes) -> ParsedEmail:
    if len(raw) > MAX_BYTES:
        raise EmailError(f"message is larger than {MAX_BYTES // 1024 // 1024} MB")
    # compat32 does not raise on malformed headers, which hostile mail often has
    try:
        msg = message_from_bytes(raw, policy=policy.compat32)
        return _read(raw, msg)
    except RecursionError as error:
        raise EmailError("the message is nested too deeply to read") from error


def _read(raw, msg) -> ParsedEmail:
    items = list(msg.raw_items())
    parsed = ParsedEmail(raw, headers=[(clean(k), decode(v)) for k, v in items[:MAX_HEADERS]])
    if len(items) > MAX_HEADERS:
        parsed.notes.append(f"only the first {MAX_HEADERS} headers were read")
    if not parsed.all("From"):
        raise EmailError("no From header: paste the full message source, including headers")

    links, budget = [], MAX_TEXT_CHARS
    for number, part in enumerate(msg.walk()):
        if number >= MAX_PARTS:
            parsed.notes.append(f"only the first {MAX_PARTS} MIME parts were read")
            break
        if part.is_multipart():
            continue
        payload = part.get_payload(decode=True) or b""
        filename = part.get_filename()
        if filename or part.get_content_disposition() == "attachment":
            parsed.attachments.append(Attachment(
                decode(filename or "(no name)")[-MAX_NAME_CHARS:], clean(part.get_content_type())[:MAX_NAME_CHARS], len(payload),
                hashlib.sha256(payload).hexdigest(), payload[:8]))
            continue
        try:
            text = payload.decode(part.get_content_charset() or "utf-8", "replace")
        except LookupError:
            text = payload.decode("utf-8", "replace")
        if len(text) > budget:
            parsed.notes.append(f"only the first {MAX_TEXT_CHARS} characters of text were searched for links")
        text = clean(text[:budget])
        budget -= len(text)
        if part.get_content_type() == "text/html":
            collector = _LinkCollector()
            collector.feed(text)
            collector.close()
            links += collector.links
            text = " ".join(collector.plain)  # addresses written outside <a> tags
        links += [Link(url.rstrip(".,;:!?")) for url in TEXT_URL.findall(text)]

    links = [Link(l.url[:MAX_LINK_CHARS], l.text[:MAX_LINK_TEXT_CHARS]) for l in links]
    parsed.links = list(dict.fromkeys(links))[:MAX_LINKS]
    if len(links) > MAX_LINKS:
        parsed.notes.append(f"only the first {MAX_LINKS} links were checked")
    return parsed
