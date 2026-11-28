"""Major platforms whose own hosts should not be flagged by the lexical URL model.

Scope is deliberately small and exact: a host qualifies only if it IS one of these
domains or a subdomain of one, over https, with no userinfo. User-content and
generic hosting domains (google docs/sites, github.io, blogspot, firebase, ...) are
NOT listed. Redirector links (l.instagram.com, l.facebook.com, t.co, ...) only
qualify when the target they carry is also on a listed platform.
The discount applies to the ML (URL lexical model) finding only; threat-intel and
every other rule still apply in full.
"""
import re
from urllib.parse import parse_qsl, unquote, urlparse

TRUSTED_PLATFORMS = (
    "instagram.com", "cdninstagram.com", "instagr.am",
    "youtube.com", "youtu.be", "ytimg.com",
    "facebook.com", "fb.watch", "fbcdn.net", "fb.com",
    "tiktok.com", "tiktokv.com",
    "x.com", "twitter.com", "t.co",
    "whatsapp.com", "wa.me", "whatsapp.net",
    "accounts.google.com",  # exact sign-in host only (YouTube login); google.com itself is NOT listed
)


# Google Drive / Docs viewing links. These hosts also serve user content, so only exact
# document-view paths qualify (no forms, no sites, no open?id= redirects, no query targets).
_GDRIVE_HOSTS = ("drive.google.com", "docs.google.com")
_GDRIVE_PATH = re.compile(
    r"^/(?:file|document|spreadsheets|presentation)/d/[A-Za-z0-9_-]{3,100}"
    r"(?:/(?:view|edit|preview|pub|copy|htmlview|export))?/?$"
    r"|^/drive/(?:u/\d+/)?folders/[A-Za-z0-9_-]{3,100}/?$")


def _gdrive_view(p) -> bool:
    return p.hostname.lower().rstrip(".") in _GDRIVE_HOSTS and bool(_GDRIVE_PATH.match(p.path))


def _platform_of(host: str) -> str | None:
    host = host.lower().rstrip(".")
    for d in TRUSTED_PLATFORMS:
        if host == d or host.endswith("." + d):
            return d
    return None


def _embedded_urls(parsed) -> list[str]:
    out = []
    for _, v in parse_qsl(parsed.query + "&" + parsed.fragment, keep_blank_values=True):
        v = unquote(v)
        if v.startswith(("http://", "https://", "//")) or "://" in v:
            out.append(v if "://" in v else "https:" + v)
    return out


def trusted_platform(url: str) -> str | None:
    """Return the matched platform domain, or None if the URL must be scored normally."""
    try:
        p = urlparse(url)
    except ValueError:
        return None
    if p.scheme != "https" or "@" in p.netloc or not p.hostname:
        return None
    if _gdrive_view(p):
        for target in _embedded_urls(p):
            return None  # any URL carried in the query/fragment: score normally
        return p.hostname.lower().rstrip(".")
    plat = _platform_of(p.hostname)
    if not plat:
        return None
    for target in _embedded_urls(p):
        try:
            th = urlparse(target).hostname or ""
        except ValueError:
            return None
        if not _platform_of(th):
            return None  # redirector/continue= carrying a foreign target: no discount
    return plat


# First-party hosts of well-known shipping/shopping/payment brands. Exact apex or one of a few
# well-known service labels only (no wildcard subdomains: user-content subdomains stay unlisted).
BRAND_APEX = (
    "amazon.com", "amazon.eg", "dhl.com", "fedex.com", "ups.com", "aramex.com",
    "apple.com", "netflix.com", "paypal.com", "microsoft.com", "ebay.com",
    "noon.com", "jumia.com.eg", "talabat.com", "uber.com", "booking.com",
    "vodafone.com.eg", "etsy.com", "aliexpress.com",
)
_BRAND_LABELS = ("", "www.", "m.", "web.", "secure.", "account.", "accounts.", "mytrips.")


def first_party_brand(url: str) -> str | None:
    """Brand apex if the URL is https, has no userinfo, sits on an exact brand host and carries
    no foreign URL in its query/fragment. Lookalikes (amazon.com.evil.tk, amazon-secure.tk) fail."""
    try:
        p = urlparse(url)
    except ValueError:
        return None
    if p.scheme != "https" or "@" in p.netloc or not p.hostname or p.port not in (None, 443):
        return None
    host = p.hostname.lower().rstrip(".")
    for d in BRAND_APEX:
        for lab in _BRAND_LABELS:
            if host == lab + d:
                for target in _embedded_urls(p):
                    try:
                        th = (urlparse(target).hostname or "").lower().rstrip(".")
                    except ValueError:
                        return None
                    if not any(th == l + b for b in BRAND_APEX for l in _BRAND_LABELS):
                        return None
                return d
    return None


def all_first_party(urls: list[str]) -> str | None:
    if not urls:
        return None
    brands = [first_party_brand(u) for u in urls]
    return brands[0] if all(brands) else None
