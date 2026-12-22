"""SMS analysis: features + findings (عربي + إنجليزي)."""
import json
import re
from pathlib import Path

from app.analysis.sms_eg_rules import eg_context_findings
from app.analysis.sms_phone_rules import phone_smishing_findings

import tldextract

_VOCAB: list[str] | None = None
_KNOWN: list[str] | None = None
_TOKEN_RE = re.compile(r"\w+")


def _load_vocab() -> list[str]:
    """TF-IDF vocab for sms_xgb >= 4.0.0. Missing file -> base features only."""
    global _VOCAB
    if _VOCAB is None:
        path = Path(__file__).resolve().parents[2] / "models" / "sms_tfidf_vocab.json"
        try:
            _VOCAB = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            _VOCAB = []
    return _VOCAB


def _load_known_domains() -> list[str]:
    """Well-known registered domains for sms_xgb >= 4.3.0. Missing file -> feature always 0."""
    global _KNOWN
    if _KNOWN is None:
        path = Path(__file__).resolve().parents[2] / "models" / "known_domains.json"
        try:
            _KNOWN = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            _KNOWN = []
    return _KNOWN


def _registered_domain(url: str) -> str:
    ext = tldextract.extract(url)
    if not ext.suffix:
        return ""
    return f"{ext.domain}.{ext.suffix}".lower()

URGENCY_AR = ["فورا", "فوراً", "عاجل", "حسابك", "اتوقف", "موقوف", "محظور", "كسبت", "جايزة", "جائزة",
              "مبروك", "رصيد", "شحن", "اضغط", "ادخل", "سجل", "فعّل", "تفعيل", "تحديث", "بياناتك",
              "منحة", "دعم", "استلام", "حوالة", "تحويل", "فودافون", "انستا باي", "انستاباي"]
URGENCY_EN = ["urgent", "verify", "suspended", "locked", "account", "winner", "prize", "congratulations",
              "claim", "free", "click", "confirm", "update", "billing", "refund", "password", "expire"]
PHONE_RE = re.compile(r"(?:\+?\d[\d\s-]{7,}\d)")
# عناوين اللينك بتتاخد بره قبل ما ندور على رقم تليفون أو كلمة استعجال: orderId جوه URL مش رقم تليفون،
# و"account"/"update" جوه المسار مش كلمات استعجال في نص الرسالة.
URL_MASK_RE = re.compile(r"(?i)\b(?:https?://|hxxps?://|www\.)[^\s<>\"']+")
_AR_LETTERS = "\u0621-\u064a"


def _ar_hits_strict(text: str, words: list[str]) -> int:
    """كلمة عربية تتحسب بس لو بادئة كلمة، مش جوه كلمة تانية ("شحن" جوه "اتشحن" مش استعجال)."""
    return sum(1 for w in words if re.search(rf"(?<![{_AR_LETTERS}]){re.escape(w)}", text))


def _en_hits_strict(lower: str, words: list[str]) -> int:
    return sum(1 for w in words if re.search(rf"\b{re.escape(w)}", lower))
# بريميوم SMS / رناتون / دعوات محادثة: نمط شايع في السبام مش مربوط برسالة بعينها
PREMIUM_MARKERS = ["cst std", "ntwk chg", "std ntwk", "reply stop", "stop to", "txt stop", "ringtone",
                   "tones", "txt to", "text no", "txt no"]
ADULT_HITS = ["girls", "dating service", "singles", "sexy", "horny", "live chat", "hunks", "gigolo",
              "lapdancer", "fantasies", "adult "]


def extract_sms_features(text: str, urls: list[str]) -> dict:
    lower = text.lower()
    feats = {
        "length": len(text),
        "num_urls": len(urls),
        "has_shortener": int(any(any(s in u for s in ("bit.ly", "t.co", "tinyurl", "cutt.ly")) for u in urls)),
        "caps_ratio": round(sum(c.isupper() for c in text) / max(sum(c.isalpha() for c in text), 1), 4),
        "has_phone": int(bool(PHONE_RE.search(text))),
        "urgency_ar_hits": sum(1 for w in URGENCY_AR if w in text),
        "urgency_en_hits": sum(1 for w in URGENCY_EN if w in lower),
        "has_currency": int(bool(re.search(r"(جنيه|ج\.م|egp|\$|usd|euro|يورو)", lower))),
        "num_exclaim": text.count("!"),
    }
    vocab = _load_vocab()
    words = lower.split()
    feats.update({
        "has_currency_symbol": int(bool(re.search(r"[£€$Â¥]|gbp|usd|egp|جنيه", text))),
        "premium_hits": sum(1 for w in PREMIUM_MARKERS if w in lower),
        "adult_hits": sum(1 for w in ADULT_HITS if w in lower),
        "word_count": len(words),
        "avg_word_len": round(sum(len(w) for w in words) / max(len(words), 1), 2),
        "digit_ratio": round(sum(c.isdigit() for c in text) / max(len(text), 1), 4),
        "has_bare_www": int("www." in lower and not urls),
    })
    if vocab:
        toks = set(_TOKEN_RE.findall(lower))
        for w in vocab:
            if w in toks:
                feats[f"tok_{w}"] = 1
    # نسخ صارمة للقواعد بس (مش مدخلات الموديل: الموديل بيفضل على نفس الـ1514 فيتشر اللي اتدرب عليها)
    no_urls = URL_MASK_RE.sub(" ", text)
    feats["urgency_ar_strict_hits"] = _ar_hits_strict(no_urls, URGENCY_AR)
    feats["urgency_en_strict_hits"] = _en_hits_strict(no_urls.lower(), URGENCY_EN)
    feats["has_phone_strict"] = int(bool(PHONE_RE.search(no_urls)))
    known = set(_load_known_domains())
    feats["all_urls_known_domain"] = int(
        bool(urls) and bool(known) and
        all(_registered_domain(u) in known for u in urls))
    return feats


def sms_findings(feats: dict) -> list[dict]:
    findings = []

    def add(rule, detail, weight):
        findings.append({"rule": rule, "detail": detail, "weight": weight})

    # القواعد بتستخدم النسخ الصارمة؛ لو مش موجودة (dict قديم في تست) ترجع للنسخة القديمة
    total_urgency = (feats.get("urgency_ar_strict_hits", feats["urgency_ar_hits"])
                     + feats.get("urgency_en_strict_hits", feats["urgency_en_hits"]))
    if total_urgency >= 3:
        add("SMS_URGENCY", f"{total_urgency} كلمة استعجال/تخويف في الرسالة", 25)
    elif total_urgency >= 1 and feats["num_urls"] > 0:
        add("SMS_URGENCY_LINK", "كلمات استعجال مع لينك في نفس الرسالة", 15)
    if feats["has_shortener"]:
        add("SMS_SHORTENER", "لينك مختصر جوه رسالة", 15)
    if feats.get("has_phone_strict", feats["has_phone"]) and feats["num_urls"] > 0:
        add("SMS_PHONE_AND_LINK", "رقم تليفون ولينك في نفس الرسالة", 10)
    # خدمة SMS بريميوم/اشتراك (رناتون، خصم من الرصيد، "ابعت كلمة كذا") مش رسالة شخصية
    if feats.get("premium_hits", 0) >= 1:
        add("PREMIUM_SMS", "رسالة خدمة/اشتراك مدفوع (رناتون أو خصم من الرصيد) مش رسالة شخصية", 40)
    if feats.get("adult_hits", 0) >= 1 and feats["length"] <= 60:
        add("ADULT_SPAM", "رسالة إعلان/دعوة محادثة مدفوعة قصيرة، مش رسالة شخصية", 40)
    return findings


def is_arabic_sms(text: str) -> bool:
    letters = [c for c in text if c.isalpha()]
    arabic = sum("\u0621" <= c <= "\u064a" for c in letters)
    return arabic >= 5 and arabic / max(len(letters), 1) >= 0.2


# Cheap new gTLDs heavily abused for brand "support/pay/verify" lures. Kept separate from url_features.SUSPICIOUS_TLDS
# on purpose: that set is a model input, changing it would change the URL model's features.
ABUSED_LURE_TLDS = {"cfd", "sbs", "icu", "cyou", "buzz", "bond", "rest", "monster", "vip", "pw", "lol",
                    "quest", "xyz", "top", "site", "online", "info", "click"}
LURE_HOST_WORDS = ("support", "pay", "verify", "secure", "login", "billing", "refund", "help", "account",
                   "update", "unlock", "service", "customs", "claim", "wallet", "confirm",
                   # كلمات بتتكرر في دومينات النصب المصري اللي وصلت فعلاً: تحفيز/تفعيل/جوايز/رسوم/تنبيه
                   "activation", "activate", "release", "winner", "gift", "fee", "fees", "alert",
                   "recharge", "prize", "bonus", "delivery", "suspend", "blocked", "verification")


# أسماء خدمات/بنوك مصرية بتتقلد في الدومينات: بتسمح بالاسم المفرد (cib-secure.site) بدل الاسم المركّب.
LURE_BRAND_WORDS = ("cib", "nbe", "banque", "bank", "vodafone", "etisalat", "orange", "amazon", "aramex",
                    "fawry", "apple", "eehc", "instapay", "paymob", "jumia", "post", "we ", "etisalat")


def abused_tld_lure(urls: list[str]) -> str | None:
    """A link on an abused cheap TLD whose host carries a support/pay/verify style word.

    الدومين المسجّل المعروف (بنك/شركة حقيقية) مستثنى: الاسم الحقيقي على امتداد رخيص مش نصب.
    """
    known = set(_load_known_domains())
    for u in urls:
        ext = tldextract.extract(u)
        if ext.suffix.lower() not in ABUSED_LURE_TLDS:
            continue
        registered = f"{ext.domain}.{ext.suffix}".lower()
        if registered in known:
            continue
        # دومين من كلمة واحدة على امتداد رخيص ("account.online") مش دليل كفاية:
        # النصب بيبني اسم مركّب (brand + إجراء) زي cib-secure-update.site أو customs-release-eg.info.
        label = ext.domain.lower()
        if len([p for p in label.split("-") if p]) < 2 and not any(b in label for b in LURE_BRAND_WORDS):
            continue
        host = f"{ext.subdomain}.{label}".lower()
        if any(w in host for w in LURE_HOST_WORDS):
            return registered
    return None


# ---------- investment / trading-account lure behind a shortened link ----------
# الشكل اللي بيتكرر في رسايل النصب الاستثماري بالعربي: "افتح حساب تداول/استثمار عبر النت"
# مع لينك مختصر (bit.ly وأخواته). اتقاس على ٤ مجموعات: ٣ رسايل احتيال حقيقية زيادة،
# وصفر إنذارات كاذبة في ٢٦٧٩ رسالة سليمة، لأن شرط اللينك المختصر بيستبعد تسويق الوسطاء الحقيقي.
_SHORTENER = re.compile(
    r"bit[./]ly|cutt\.ly|tinyurl\.com|t\.co/|goo\.gl|is\.gd|rb\.gy|shorturl\.at|ow\.ly|tiny\.cc", re.I)
_INVEST_WORDS = re.compile(
    r"تداول|استثمار|عملات|بيتكوين|كريبتو|فوركس|forex|توصيات|ارباح|أرباح|دخل\s*اضافي|دخل\s*إضافي|محفظة|\bvip\b", re.I)


def investment_shortlink_findings(text: str, urls: list[str]) -> list[dict]:
    """فتح حساب تداول/استثمار عبر النت مع لينك مختصر."""
    if not urls or not _SHORTENER.search(text) or not _INVEST_WORDS.search(text):
        return []
    return [{"rule": "SMS_INVEST_SHORTLINK",
             "detail": "دعوة لفتح حساب تداول/استثمار عبر النت مع لينك مختصر يخفي الوجهة",
             "weight": 40}]


# ---------- Arabic recruitment scam ----------
# الشكلين اللي بيتكرروا في رسايل "وظيفة/راتب إضافي" النصابة:
# (أ) رقم راتب + "بدون ترك عملك"/"من المنزل"/"دوام جزئي" + لينك
# (ب) إعلان توظيف + لينك تليجرام/واتساب مباشر بدل موقع الشركة
# اتقاس على ٤ مجموعات: ٤ رسايل احتيال حقيقية زيادة، وصفر إنذارات كاذبة في ٢٦٧٩ سليمة.
_JOB_MONEY = re.compile(r"راتب|الراتب|دخل", re.I)
_JOB_NUM = re.compile(r"\d[\d,\.]{2,}")
_JOB_EASY = re.compile(r"بدون\s*ترك\s*عملك|من\s*المنزل|دوام\s*جزئي|دوام\s*جزئى", re.I)
_JOB_OFFER = re.compile(r"توظيف|الشواغر|وظائف|وظيف|دوام\s*جزئي|العمل\s*من\s*المنزل", re.I)
_JOB_CHAT = re.compile(r"t\.me/|wa\.me/|api\.whatsapp\.com|chat\.whatsapp\.com", re.I)


def job_scam_findings(text: str, urls: list[str]) -> list[dict]:
    """وظيفة/راتب إضافي بأسلوب النصب: سهل جدًا ومكافأته كبيرة، والوجهة لينك مختصر أو تليجرام."""
    if not urls:
        return []
    easy_money = bool(_JOB_MONEY.search(text)) and bool(_JOB_NUM.search(text)) and bool(_JOB_EASY.search(text))
    chat_recruit = bool(_JOB_OFFER.search(text)) and bool(_JOB_CHAT.search(text))
    if not (easy_money or chat_recruit):
        return []
    return [{"rule": "SMS_JOB_SCAM",
             "detail": "عرض وظيفة/راتب إضافي بمكافأة كبيرة وشروط سهلة مع لينك مختصر أو محادثة مباشرة",
             "weight": 40}]


# ---------- Arabic credential-handoff lure ----------
# رسالة بتسلّم اسم مستخدم وكلمة مرور ورصيد: مفيش خدمة حقيقية بتبعت كلمة سر ورصيد في SMS.
# الشكل ده بيستخدم في محافظ/منصات عملات وهمية، والضحية بيدخل بحساب مش بتاعه ويحوّل فلوس.
# اتقاس: رسالتين احتيال حقيقيتين زيادة، وصفر إنذارات كاذبة في ٢٦٧٩ رسالة سليمة.
_CRED_SECRET = re.compile(r"كلمة\s*المرور|كلمه\s*المرور|كلمة\s*السر|كلمه\s*السر", re.I)
_CRED_BALANCE = re.compile(r"الرصيد|رصيد|usdt|\bbtc\b|\beth\b", re.I)


def credential_handoff_findings(text: str) -> list[dict]:
    """كلمة مرور + رصيد في نفس الرسالة."""
    if not (_CRED_SECRET.search(text) and _CRED_BALANCE.search(text)):
        return []
    return [{"rule": "SMS_CRED_HANDOFF",
             "detail": "رسالة بتحتوي كلمة مرور ورصيد معًا، وهو شكل محافظ ومنصات العملات الوهمية",
             "weight": 40}]


def sms_context_findings(text: str, urls: list[str], findings: list[dict]) -> list[dict]:
    """A money/prize lure corroborated by an unsafe destination, not keywords alone."""
    prize = any(w in text.lower() for w in ("جائزة", "جايزة", "ربحت", "كسبت", "prize", "winner"))
    money = bool(re.search(r"(جنيه|ج\.م|egp|\$|usd|euro|يورو)", text.lower()))
    unsafe = any(f.get("rule") in {"NO_DNS", "SUSPICIOUS_TLD", "BRAND_SPOOF", "IP_HOST", "PUNYCODE"} for f in findings)
    out = []
    if urls and prize and money and unsafe:
        out.append({"rule": "SMS_PRIZE_UNSAFE_DESTINATION", "detail": "وعد بجائزة مالية مع رابط له مؤشرات خطورة مستقلة", "weight": 25})
    # مبلغ + لينك لوحده مش دليل: رسايل البنوك والمتاجر الحقيقية بتحط الاتنين مع بعض
    # (اتقاس: 7 من 8 رسايل حقيقية كان فيها المبلغ جنب اللينك، و8 من 8 نصب برضه).
    # الشرط بقى إن اللينك نفسه عليه مؤشر خطر مستقل، زي قاعدة الجايزة.
    if urls and money and unsafe:
        out.append({"rule": "SMS_MONEY_LINK", "detail": "مبلغ مالي مع لينك عليه مؤشرات خطورة مستقلة", "weight": 10})
    hit = abused_tld_lure(urls) if urls else None
    if hit:
        out.append({"rule": "SMS_ABUSED_TLD_LURE", "detail": f"الرابط على امتداد كتير بيستخدم في التصيد ({hit}) واسم الدومين فيه كلمة دعم/دفع/تحقق", "weight": 40})
    out.extend(eg_context_findings(text, urls))
    # نصب بالعربي برقم تليفون بدل لينك: طبقة منفصلة تتقاس لوحدها
    out.extend(phone_smishing_findings(text))
    out.extend(investment_shortlink_findings(text, urls))
    out.extend(job_scam_findings(text, urls))
    out.extend(credential_handoff_findings(text))
    return out
