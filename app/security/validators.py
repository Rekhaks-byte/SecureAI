import ipaddress
import re
from urllib.parse import urlsplit

from app.core.config import settings

_BAD_SCHEME = re.compile(r"^(javascript|data|ftp|file|intent|mailto|tel|sms|vbscript|blob):", re.I)
_HOST_OK = re.compile(r"^[a-z0-9]([a-z0-9\-\.]*[a-z0-9])?$", re.I)


class InvalidInput(ValueError):
    pass


def validate_url(raw: str) -> dict:
    """Return {'url': normalised, 'scheme_assumed': bool} or raise InvalidInput."""
    if raw is None:
        raise InvalidInput("URL is required.")
    url = raw.strip()
    if not url:
        raise InvalidInput("URL is empty.")
    if len(url) > settings.max_url_length:
        raise InvalidInput(f"URL is longer than {settings.max_url_length} characters.")
    if any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in url):
        raise InvalidInput("URL contains spaces or control characters.")
    assumed = False
    if "://" in url:
        scheme = url.split("://", 1)[0].lower()
        if scheme not in ("http", "https"):
            raise InvalidInput("Only http and https addresses are accepted.")
    else:
        if _BAD_SCHEME.match(url):
            raise InvalidInput("Only http and https addresses are accepted.")
        url, assumed = "https://" + url, True
    try:
        parts = urlsplit(url)
        host = parts.hostname
    except ValueError:
        raise InvalidInput("URL is malformed.")
    if not host:
        raise InvalidInput("URL has no hostname.")
    is_ip = True
    try:
        ipaddress.ip_address(host)
    except ValueError:
        is_ip = False
    if not is_ip and not _HOST_OK.match(host):
        raise InvalidInput("Hostname contains illegal characters.")
    return {"url": url, "scheme_assumed": assumed}
