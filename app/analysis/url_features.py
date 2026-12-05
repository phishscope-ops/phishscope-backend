"""URL lexical features (~35 feature) - من غير فتح الصفحة أبداً (مبدأ SSRF)."""
import math
import re
from urllib.parse import urlparse

import tldextract

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "cutt.ly", "rb.gy", "shorturl.at"}
SUSPICIOUS_TLDS = {"zip", "mov", "top", "xyz", "click", "link", "live", "country", "kim", "work", "gq", "tk", "ml", "cf", "ga"}
# Cheap new gTLDs heavily abused for phishing lures (union with sms_text.ABUSED_LURE_TLDS family).
# Model input: only changes meaning together with a retrained URL model + backend deploy.
ABUSED_TLDS = {"cfd", "sbs", "icu", "cyou", "buzz", "bond", "rest", "monster", "vip", "pw", "lol", "quest",
               "shop", "online", "site", "support", "help", "cc", "info"}
# User-content hosting platforms: subdomains belong to arbitrary users, not the operator.
UGC_HOSTS = {"blogspot.com", "wordpress.com", "github.io", "web.app", "firebaseapp.com",
             "weebly.com", "wixsite.com", "tumblr.com", "medium.com", "godaddysites.com",
             "000webhostapp.com", "squarespace.com", "netlify.app", "vercel.app", "pages.dev",
             "herokuapp.com", "azurewebsites.net", "blogspot.com.eg"}
# Vetted first-party brand apexes (mirror of trusted.py BRAND_APEX); lookalikes fail exact match.
KNOWN_BRAND_APEX = {"amazon.com", "amazon.eg", "dhl.com", "fedex.com", "ups.com", "aramex.com",
                    "apple.com", "netflix.com", "paypal.com", "microsoft.com", "ebay.com",
                    "noon.com", "jumia.com.eg", "talabat.com", "uber.com", "booking.com",
                    "vodafone.com.eg", "etsy.com", "aliexpress.com"}
# ccTLDs disproportionately used for throwaway phishing hosts (feature only, the model weighs it).
RISKY_CC = {"my", "cc", "tk", "ml", "ga", "cf", "gq", "su", "ws"}
BRAND_KEYWORDS = ["paypal", "facebook", "instagram", "whatsapp", "telegram", "apple", "icloud", "microsoft",
                  "office365", "outlook", "google", "amazon", "netflix", "bank", "vodafone", "orange", "etisalat",
                  "we.eg", "nbe", "cbe", "banquemisr", "fawry", "instapay", "poste"]
SUSPICIOUS_WORDS = ["login", "verify", "verification", "secure", "account", "update", "confirm", "suspend",
                    "unlock", "billing", "wallet", "bonus", "winner", "prize", "gift", "free", "claim",
                    "support", "security", "alert", "refund"]


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {c: s.count(c) for c in set(s)}
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


def extract_url_features(url: str) -> dict:
    parsed = urlparse(url if "://" in url else f"http://{url}")
    host = (parsed.hostname or "").lower()
    ext = tldextract.extract(url)
    domain = f"{ext.domain}.{ext.suffix}" if ext.suffix else ext.domain
    path_q = (parsed.path or "") + ("?" + parsed.query if parsed.query else "")
    labels = host.split(".")

    feats = {
        "url_length": len(url),
        "host_length": len(host),
        "path_length": len(parsed.path or ""),
        "num_dots_host": host.count("."),
        "num_subdomains": max(len(labels) - 2, 0),
        "num_params": len(parsed.query.split("&")) if parsed.query else 0,
        "num_digits": sum(c.isdigit() for c in url),
        "digit_ratio": round(sum(c.isdigit() for c in url) / max(len(url), 1), 4),
        "num_hyphens_host": host.count("-"),
        "has_at_symbol": int("@" in url),
        "has_double_slash_redirect": int("//" in (parsed.path or "")),
        "has_ip_host": int(bool(re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host))),
        "is_punycode": int("xn--" in host),
        "has_port": int(parsed.port is not None and parsed.port not in (80, 443)),
        "uses_https": int(parsed.scheme == "https"),
        "host_entropy": round(_entropy(ext.domain), 4),
        "path_entropy": round(_entropy(parsed.path or ""), 4),
        "pct_encoded": len(re.findall(r"%[0-9a-fA-F]{2}", url)),
        "non_ascii": int(any(ord(c) > 127 for c in url)),
        "is_shortener": int(domain in SHORTENERS),
        "suspicious_tld": int(ext.suffix.lower() in SUSPICIOUS_TLDS),
        "abused_tld": int(ext.suffix.lower() in ABUSED_TLDS),
        "ugc_host": int(host not in (domain, "www." + domain) and (domain in UGC_HOSTS or ext.suffix.lower() in UGC_HOSTS)),
        "known_brand_host": int(domain.lower() in KNOWN_BRAND_APEX),
        "tld_length": len(ext.suffix),
        "url_depth": len([p for p in (parsed.path or "").split("/") if p]),
    }
    host_and_path = (host + " " + path_q).lower()
    # لُغة اللينك: عدد كلمات الإغراء في الهوست نفسه (مش في الساب دومين بس)
    lure_host = sum(1 for w in SUSPICIOUS_WORDS if w in host)
    lure_path = sum(1 for w in SUSPICIOUS_WORDS if w in path_q.lower())
    reg_label = ext.domain or ""
    feats.update({
        "host_lure_count": lure_host,
        "path_lure_count": lure_path,
        "host_multi_lure": int(lure_host >= 2),
        "reg_label_len": len(reg_label),
        "reg_label_alpha_only": int(reg_label.isalpha()) if reg_label else 0,
        "longest_label_len": max((len(lb) for lb in labels), default=0),
        "num_host_words": len([w for w in re.split(r"[^a-z0-9]+", host) if w]),
        "risky_cc_tld": int(ext.suffix.lower() in RISKY_CC),
    })
    for kw in BRAND_KEYWORDS:
        feats[f"brand_{kw.replace('.', '_')}"] = int(kw in host_and_path)
    for w in SUSPICIOUS_WORDS:
        feats[f"word_{w}"] = int(w in host_and_path)
    # علامة مهمة: اسم براند في ساب دومين مش في الدومين الأساسي
    feats["brand_in_subdomain_not_domain"] = int(
        any(kw in host and kw not in domain for kw in BRAND_KEYWORDS))
    return feats


def static_url_findings(url: str, feats: dict) -> list[dict]:
    """Findings deterministic من الـ static analysis (قواعد مكتوبة وقابلة للمراجعة)."""
    findings = []

    def add(rule, detail, weight):
        findings.append({"rule": rule, "detail": detail, "weight": weight})

    if feats["has_ip_host"]:
        add("IP_HOST", "اللينك بيستخدم IP بدل اسم دومين", 35)
    # @ بس في الـ authority (user@host) بيخفي الوجهة؛ @ في المسار (@username) طبيعي
    if feats["has_at_symbol"] and "@" in urlparse(url if "://" in url else f"http://{url}").netloc:
        add("AT_SYMBOL", "وجود @ في اللينك بيخفي الوجهة الحقيقية", 30)
    if feats["brand_in_subdomain_not_domain"]:
        add("BRAND_SPOOF", "اسم براند معروف في subdomain مش في الدومين الأساسي", 40)
    if feats["is_punycode"]:
        add("PUNYCODE", "دومين punycode ممكن يقلد حروف مواقع حقيقية", 30)
    if feats["is_shortener"]:
        add("SHORTENER", "خدمة اختصار روابط بتخفي الوجهة", 15)
    if feats["suspicious_tld"]:
        add("SUSPICIOUS_TLD", "امتداد دومين كتير بيستخدم في التصيد", 15)
    if feats["url_length"] > 100:
        add("LONG_URL", f"طول اللينك غير معتاد ({feats['url_length']} حرف)", 10)
    if feats["num_subdomains"] >= 3:
        add("DEEP_SUBDOMAINS", f"{feats['num_subdomains']} subdomains", 10)
    if feats["host_entropy"] > 4.2:
        add("HIGH_ENTROPY_HOST", "اسم الدومين عشوائي الشكل (DGA-like)", 20)
    # دومين مبني من كلمات إغراء: policysupportverified.my — مش براند، طويل، وفيه أكتر من كلمة
    lure = feats.get("host_lure_count", 0)
    if not feats["known_brand_host"] and lure >= 1 and feats.get("reg_label_len", 0) >= 14:
        add("LURE_WORD_DOMAIN", "الدومين نفسه مبني من كلمات إغراء (support/verify/secure) ومش براند معروف", 40)
    if feats["word_verify"] or feats["word_suspend"] or feats["word_confirm"]:
        add("URGENCY_WORDS", "كلمات تصيد شائعة في اللينك (verify/suspend/confirm)", 10)
    return findings
