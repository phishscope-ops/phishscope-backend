"""Normalization + Defanging + SSRF guards (متطلبات 4, 10, 13)."""
import ipaddress
import re
from urllib.parse import urlparse, urlunparse

ALLOWED_SCHEMES = {"http", "https"}
MAX_INPUT_LEN = 20_000


def defang(value: str) -> str:
    """أي URL/IOC يتخزن أو يتعرض لازم يكون defanged وغير قابل للضغط."""
    value = re.sub(r"(?i)^https?://", lambda m: "hxxps://" if "s" in m.group(0).lower() else "hxxp://", value)
    return value.replace(".", "[.]")


def refang(value: str) -> str:
    value = value.replace("[.]", ".")
    return re.sub(r"(?i)^hxxp(s?)://", lambda m: f"http{m.group(1).lower()}://", value)


def normalize_url(url: str) -> str:
    url = refang(url.strip())
    parsed = urlparse(url if "://" in url else f"http://{url}")
    scheme = parsed.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise ValueError(f"Scheme '{scheme}' not allowed")
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host:
        raise ValueError("URL has no host")
    port = f":{parsed.port}" if parsed.port else ""
    path = parsed.path or "/"
    # نشيل الـ fragment ونرتب: scheme://host[:port]/path?query
    return urlunparse((scheme, host + port, path, "", parsed.query, ""))


def is_private_host(host: str) -> bool:
    """SSRF Protection (متطلب 10): رفض العناوين الداخلية والخاصة."""
    host = host.strip("[]").lower()
    if host in {"localhost"} or host.endswith((".local", ".internal")):
        return True
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast
    except ValueError:
        return False  # دومين عادي، الـ DNS resolution بيتحقق منه في domain_intel


def extract_urls(text: str) -> list[str]:
    pattern = re.compile(r"(?i)\b(?:https?://|hxxps?://|www\.)[^\s<>\"']+")
    explicit = list(pattern.finditer(text))
    # Domain labels support long and internationalized TLDs. Skip substrings
    # already captured inside an explicit URL, so evidence is not counted twice.
    bare_pattern = re.compile(r"(?i)\b(?:[a-z0-9-]+\.)+(?:xn--[a-z0-9-]{2,59}|[a-z]{2,63})(?![a-z0-9-])(?:[/?#][^\s<>\"']*)?")
    # اسم تاجر أو ماركة جوّه جملة عربية زي «لدى B.TECH» مش لينك.
    # الشكل لازم يبقى دومين معقول: مش حرف واحد قبل الامتداد إلا لو الامتداد نفسه من المختصرات.
    SHORT_TLDS = {"co", "ly", "to", "gl", "me", "io", "ai", "gg", "sh", "tv", "fm", "am"}
    # امتدادات ملفات: «poem.txt» أو «report.pdf» في جملة عادية مش دومين.
    # قائمة رفض مش قائمة سماح: قائمة السماح هتسقط هوستات حقيقية على TLDs غريبة،
    # وفوات لينك خبيث أسوأ من الإنذار الكاذب ده.
    FILE_EXTENSIONS = {
        "txt", "pdf", "jpg", "jpeg", "png", "gif", "doc", "docx", "xls", "xlsx",
        "ppt", "pptx", "csv", "json", "zip", "rar", "exe", "apk", "mp4", "mp3",
        "html", "php", "py", "js", "css", "md", "log", "ini", "cfg", "dat",
        "tmp", "bak",
    }
    def _plausible_host(u: str) -> bool:
        core = re.split(r"[/?#]", u, maxsplit=1)[0].strip().rstrip(".,);]،؛؟")
        labels = [l for l in core.split(".") if l]
        if len(labels) < 2:
            return False
        sld, tld = labels[-2], labels[-1].lower()
        if len(sld) == 1 and tld not in SHORT_TLDS:
            return False
        # اسم ملف عادي (label واحد + امتداد) مش هوست. الساب-دومين بيفضل يعدي.
        if len(labels) == 2 and tld in FILE_EXTENSIONS:
            return False
        return True
    matches = explicit + [m for m in bare_pattern.finditer(text)
                          if not any(m.start() < e.end() and m.end() > e.start() for e in explicit)
                          and _plausible_host(m.group(0))]
    out, seen = [], set()
    for m in sorted(matches, key=lambda m: m.start()):
        u = m.group(0).rstrip(".,);]،؛؟")
        try:
            key = normalize_url(u)
        except ValueError:
            key = refang(u)
        if key not in seen:
            seen.add(key)
            out.append(u)
    return out[:20]
