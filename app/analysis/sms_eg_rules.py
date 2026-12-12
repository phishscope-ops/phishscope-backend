"""قواعد النصب المصرية اللي بتيجي من غير لينك: «حوّلتلك بالغلط رجّعها» ونقاط/مكافآت مزيفة.

الرسالة العربي من غير لينك مبتوصلش للموديل خالص (الموديل بيتنادى على اللينك بس)، فالقواعد دي
هي الطبقة اللي بتغطي الحالتين. بتتنادى من sms_text.sms_context_findings وبتضيف findings بس،
ومش بتغيّر أي feature من features الموديل.
"""
import re

_AR = "\u0621-\u064a"

WRONG_TRANSFER_AR = ["بالغلط", "بالخطأ", "حوّلتلك", "حولتلك", "حوّلت لك", "حولت لك"]
RETURN_ASK_AR = ["رجّع", "رجعهم", "رجعها", "ترجعهم", "ترجعها", "إعادة المبلغ", "ارجع المبلغ", "تحويل المبلغ"]
POINTS_AR = ["نقاط", "نقطتك", "مكافآت", "مكافاة"]
BRAND_AR = ["انستاباي", "إنستاباي", "فودافون", "بنك", "فوري", "اتصالات", "أورنج", "اورنج", "فاليو", "ميزة"]
MONEY_RE = re.compile(r"(جنيه|ج\.م|egp|\$|usd)")


def _ar_hits(text: str, words: list[str]) -> int:
    """كلمة عربية تتحسب بس لو بادئة كلمة، مش جوه كلمة تانية."""
    return sum(1 for w in words if re.search(rf"(?<![{_AR}]){re.escape(w)}", text))


def eg_context_findings(text: str, urls: list[str]) -> list[dict]:
    """قواعد عائلات النصب المصري اللي مش محتاجة لينك عشان تتلقط."""
    out: list[dict] = []
    money = bool(MONEY_RE.search(text.lower()))
    # «حوّلتلك بالغلط رجّعها»: مبلغ + دعوى إعادة + كلمة الغلط. المحافظ والبنوك مش بتحوّل بالغلط من رقم شخصي.
    if money and _ar_hits(text, WRONG_TRANSFER_AR) and _ar_hits(text, RETURN_ASK_AR):
        out.append({"rule": "SMS_WRONG_TRANSFER_SCAM",
                    "detail": "رسالة بتدّعي تحويل بالغلط وتطلب إعادة المبلغ - المحافظ والبنوك مش بتحوّل بالغلط من رقم شخصي",
                    "weight": 40})
    # نقاط/مكافآت مزيفة باسم خدمة معروفة بتطلب الضغط على لينك
    if (_ar_hits(text, POINTS_AR) and any(b in text for b in BRAND_AR)
            and ("الرابط" in text or "رابط" in text.lower() or "اضغط" in text)):
        out.append({"rule": "SMS_REWARD_POINTS_LURE",
                    "detail": "وعد بنقاط/مكافآت باسم خدمة معروفة مع طلب الضغط على رابط",
                    "weight": 35})
    out.extend(eg_short_scam_findings(text))
    return out

# --- v2: عائلات النصب القصيرة اللي من غير لينك ---
TRANSFER_CLAIM = ["حوّلتلك", "حولتلك", "حوّلته", "حولته", "حوّلت لك", "حولت لك", "تم تحويل", "تحويل مبلغ"]
MISTAKE = ["بالغلط", "بالخطأ"]
RETURN_ASK = ["رجّع", "رجعه", "رجعهم", "رجعها", "رجّعهم", "ترجعهم", "ترجعها", "إعادت", "اعادت", "ارجع المبلغ"]
SUSPEND = ["تم تعليق", "تم إيقاف", "سيتم إيقاف", "سيتم تعليق", "حسابك موقوف"]
UPDATE_ASK = ["حدّث بياناتك", "حدث بياناتك", "تحديث بياناتك"]
VERIFY_ASK = ["تحقق من", "تأكيد", "رابط", "اضغط"]
PRIZE = ["فزت", "ربحت", "جائزة", "جايزة", "مكافأة"]
FEE = ["ادفع", "رسوم", "عمولة"]


def eg_short_scam_findings(text: str) -> list[dict]:
    """ادعاءات تحويل/تعليق حساب/جوايز من غير لينك. مش بتشترط ذكر العملة."""
    out: list[dict] = []
    if _ar_hits(text, TRANSFER_CLAIM) and _ar_hits(text, MISTAKE) and _ar_hits(text, RETURN_ASK):
        out.append({"rule": "SMS_FAKE_TRANSFER_CLAIM", "weight": 40,
                    "detail": "ادعاء تحويل بالغلط مع طلب إرجاع المبلغ، من غير ذكر عملة"})
    if _ar_hits(text, SUSPEND) and (_ar_hits(text, UPDATE_ASK) or _ar_hits(text, VERIFY_ASK)):
        out.append({"rule": "SMS_ACCOUNT_SUSPENDED_LURE", "weight": 40,
                    "detail": "ادعاء تعليق الحساب مع طلب تحديث بيانات أو تحقق"})
    if _ar_hits(text, SUSPEND) and "وإلا" in text:
        out.append({"rule": "SMS_WALLET_SUSPEND_THREAT", "weight": 35,
                    "detail": "تهديد بإيقاف المحفظة خلال وقت محدد"})
    if _ar_hits(text, PRIZE) and _ar_hits(text, FEE):
        out.append({"rule": "SMS_PRIZE_FEE_NO_LINK", "weight": 40,
                    "detail": "وعد بجائزة مع طلب دفع رسوم من غير لينك"})
    return out
