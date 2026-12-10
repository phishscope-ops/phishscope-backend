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
    return out
