"""Accuracy regressions. Run: python -m unittest discover -s tests -v"""
import unittest
import logging
from app.core.logging import RedactingFilter
from unittest.mock import patch

import httpx

from app.analysis.normalize import extract_urls
from app.analysis.domain_intel import domain_findings
from app.analysis.sms_text import is_arabic_sms, sms_context_findings
from app.engine.ml_client import ml_finding
from app.engine.risk import decide, score_findings
from app.engine.threat_types import classify_threat
from app.intel import providers
from app.models import ScanType, Verdict


class AccuracyTests(unittest.TestCase):
    def test_redaction_preserves_numeric_log_formatting(self):
        record=logging.LogRecord('httpx',logging.INFO,'test',1,'HTTP %s status %d password=%s',('https://example.org/private',200,'test-value'),None)
        self.assertTrue(RedactingFilter().filter(record))
        message=record.getMessage()
        self.assertIn('status 200',message)
        self.assertNotIn('https://',message)
        self.assertNotIn('test-value',message)

    def test_risk_index_is_monotonic_and_does_not_always_saturate(self):
        scores=[score_findings([{'weight':w}]) for w in [80,90,100,130,170]]
        self.assertEqual(scores,sorted(set(scores)))
        self.assertLess(scores[-1],100)
        self.assertGreaterEqual(scores[0],80)

    def test_multiple_independent_confirmations_can_reach_100(self):
        f=[{'rule':'TI_'+p+'_MALICIOUS','weight':40} for p in ['URLSCAN','URLHAUS','VIRUSTOTAL']]
        self.assertEqual(score_findings(f),100)

    def test_arabic_sms_model_guard(self):
        self.assertTrue(is_arabic_sms('المقال اللي اتكلمنا عنه موجود هنا https://www.wikipedia.org'))
        self.assertFalse(is_arabic_sms('Congratulations you won a prize! ا'))

    def test_prize_keywords_alone_do_not_trigger_context_rule(self):
        self.assertEqual(sms_context_findings('ربحت جائزة 500 جنيه', ['https://example.com'], []), [])

    def test_prize_with_independent_unsafe_url_signal_is_flagged(self):
        f=sms_context_findings('ربحت جائزة 500 جنيه', ['http://example.tk'], [{'rule':'SUSPICIOUS_TLD'}])
        self.assertEqual(f[0]['weight'],25)

    def test_money_with_link_needs_an_independent_unsafe_signal(self):
        # real merchant/bank domain: an amount next to a link is normal traffic, not a finding
        self.assertNotIn('SMS_MONEY_LINK', [x['rule'] for x in sms_context_findings(
            'تم خصم 120 جنيه. التفاصيل على https://www.cibeg.com', ['https://www.cibeg.com'], [{'rule':'NO_MX'}])])
        # an amount next to a link that itself looks dangerous still fires
        f = sms_context_findings('ادفع 50 جنيه من http://wallet-verify.top',
                                 ['http://wallet-verify.top'], [{'rule':'NO_DNS'}])
        self.assertIn('SMS_MONEY_LINK', [x['rule'] for x in f])

    def test_phone_smishing_rule_needs_a_mobile_number_not_a_short_code(self):
        # scam shape: account-threat plus a mobile number to call
        f = sms_context_findings('مصرف الراجحي تم إيقاف حسابك لتنشيط الحساب اتصل بنا ٠٥٨٢٧٥٠٧٣٥', [], [])
        self.assertIn('SMS_PHONE_ACCOUNT_THREAT', [x['rule'] for x in f])
        # a real bank notice uses a short code, and must stay clean
        self.assertEqual([x['rule'] for x in sms_context_findings(
            'لحماية حسابك تم إيقاف البطاقة مؤقتا. كلمنا على 19666', [], [])], [])

    def test_blocked_card_smishing_needs_a_mobile_number(self):
        # real corpus message: "you want to update a card, so call this number" + mobiles
        f = sms_context_findings('تريد تحديث بطاقة ,فاتصل بهذا الرقم 0596462942 0590273143', [], [])
        self.assertIn('SMS_PHONE_CARD_UPDATE', [x['rule'] for x in f])
        # a real card-stopped notice with a short code must stay clean
        self.assertEqual([x['rule'] for x in sms_context_findings(
            'بطاقتك محظورة مؤقتا. للاستفسار اتصل 19666', [], [])], [])

    def test_investment_account_lure_behind_a_shortened_link(self):
        # real corpus shape: "open an online trading account" plus a shortened link
        f = sms_context_findings('حسابVIP محمد افتح حساب تداول عبر النت http://bit.ly/2HXECWu',
                                 ['http://bit.ly/2HXECWu'], [])
        self.assertIn('SMS_INVEST_SHORTLINK', [x['rule'] for x in f])
        # a broker or retail message with a normal destination stays clean
        self.assertEqual([x['rule'] for x in sms_context_findings(
            'افتح حساب تداول من تطبيقنا https://www.cibeg.com/invest', ['https://www.cibeg.com/invest'], [])], [])

    def test_recruitment_scam_shape(self):
        # real corpus shape: big salary, no need to leave your job, shortened link
        f = sms_context_findings('راتب إضافي 37,200 بدون ترك عملك! ابدأ الآن https://bit.ly/2Tjfhgl',
                                 ['https://bit.ly/2Tjfhgl'], [])
        self.assertIn('SMS_JOB_SCAM', [x['rule'] for x in f])
        # a real vacancy pointing at the company's own site stays clean
        self.assertEqual([x['rule'] for x in sms_context_findings(
            'وظائف شاغرة في شركتنا، التقديم من موقعنا https://careers.example.com/jobs',
            ['https://careers.example.com/jobs'], [])], [])

    def test_credential_handoff_lure(self):
        # real corpus shape: a login, a password and a balance in one message
        f = sms_context_findings('حساب تسجيل الدخول الجديد (usdtrust.top): tkkae ، كلمة المرور: qz86523 ، الرصيد الحالي: 7,135,488USDT', [], [])
        self.assertIn('SMS_CRED_HANDOFF', [x['rule'] for x in f])
        # a password-change notice with no balance stays clean
        self.assertEqual([x['rule'] for x in sms_context_findings(
            'تم تغيير كلمة المرور بنجاح. لو مش إنت، كلمنا على 19666', [], [])], [])

    def test_callback_card_smishing_variants(self):
        # real corpus shapes: number glued to the Arabic word, tashkeel, Arabic-Indic digits
        cases = [
            'عزيزي العميل.بطاقه صراف وقف لازم اسوي تحديث اتصل رقم0591795820',
            'عزیزی العمیل حَظِر بَطاَقَة اَلصِراَف اَلخَاصِة بّك اِذْا كُنت تَریدَ تَحدیِث بَطاَقَة ،فَاتصِل ھْذّا الرقمّ 0597516278',
            'تم حظر بطاقة الصراف الآلی الخاصة بك. اتصل بھذا الرقم على الفور للتحدیث ٠٥٠٧٤٩٤٤٨1',
        ]
        for text in cases:
            f = sms_context_findings(text, [], [])
            self.assertIn('SMS_PHONE_CARD_UPDATE', [x['rule'] for x in f], text)
        # a real bank notice points at a short code, never at a personal mobile number
        for text in ('لحماية حسابك تم إيقاف البطاقة مؤقتا. كلمنا على 19666',
                     'بطاقتك موقوفة مؤقتاً، للاستفسار اتصل بـ19666'):
            self.assertEqual(sms_context_findings(text, [], []), [], text)

    def test_abused_tld_support_lure_is_flagged(self):
        for u in ('https://cib-support.cfd/login', 'http://microsoft-support.cfd', 'https://paypal-verify.sbs/pay'):
            f = sms_context_findings('Your account has a problem', [u], [])
            self.assertEqual([x['rule'] for x in f], ['SMS_ABUSED_TLD_LURE'], u)
            self.assertEqual(f[0]['weight'], 40)

    def test_cheap_tld_brand_lures_beyond_the_original_list(self):
        # real Egyptian shapes: brand or service + action word on a cheap TLD
        for u in ('http://cib-secure-update.site/confirm', 'http://customs-release-eg.info/pay',
                  'http://eehc-pay.xyz', 'http://nbe-verify-account.xyz', 'http://vodafone-cash-fees.site'):
            f = sms_context_findings('شحنتك محتجزة، أكد بياناتك', [u], [])
            self.assertIn('SMS_ABUSED_TLD_LURE', [x['rule'] for x in f], u)
        # a single ordinary word on a cheap TLD is not evidence on its own
        for u in ('https://account.online/login', 'https://shop.info/', 'https://my-shop.vip/'):
            self.assertEqual(sms_context_findings('اطلب من موقعنا', [u], []), [], u)

    def test_abused_tld_backstop_does_not_hit_normal_links(self):
        for u in ('https://www.amazon.com/gp/css/order-history', 'https://www.cibeg.com/en/', 'https://example.cfd/',
                  'https://support.microsoft.com/en-us', 'https://drive.google.com/file/d/abc/view', 'https://my-shop.vip/'):
            self.assertEqual(sms_context_findings('Your order has shipped', [u], []), [], u)

    def test_schemeless_free_tld(self):
        self.assertEqual(extract_urls('عرض vodafone-cash-win.tk/claim'), ['vodafone-cash-win.tk/claim'])

    def test_long_tld_not_truncated(self):
        self.assertEqual(extract_urls('winner.example.international/claim'), ['winner.example.international/claim'])

    def test_explicit_url_not_double_counted(self):
        self.assertEqual(extract_urls('افتح https://example.com/login'), ['https://example.com/login'])

    def test_equivalent_repeated_urls_deduplicated(self):
        self.assertEqual(len(extract_urls('http://example.com example.com')), 1)

    def test_path_case_is_preserved(self):
        self.assertEqual(len(extract_urls('https://example.com/A https://example.com/a')), 2)

    def test_otp_and_time_are_not_urls(self):
        self.assertEqual(extract_urls('الساعة 10.30 والكود 123456'), [])

    def test_legit_ml_cannot_cancel_static_evidence(self):
        f = ml_finding({'state':'confirmed','data':{'probability':0.01,'label':'legit','model_version':'test'}})
        self.assertEqual(f['weight'], 0)
        self.assertEqual(score_findings([{'weight':75},f]),75)

    def test_confident_phishing_is_high_risk(self):
        for probability,weight in [(0.79,59),(0.80,60),(0.89,69),(0.95,74)]:
            f=ml_finding({'state':'confirmed','data':{'probability':probability,'label':'phishing','model_version':'test'}})
            self.assertEqual(f['weight'],weight)
            if probability>=0.8:
                self.assertEqual(decide(weight,[f],[])[0],Verdict.HIGH_RISK)

    def test_no_mx_on_website_is_not_a_threat(self):
        self.assertEqual(sum(f['weight'] for f in domain_findings({'has_mx':False},{'age_days':9000})),0)

    def test_confirmed_urlscan_malicious_is_decisive(self):
        f=[{'rule':'TI_URLSCAN_MALICIOUS','weight':30}]
        score=score_findings(f)
        self.assertGreaterEqual(score,80)
        self.assertEqual(decide(score,f,[])[0],Verdict.MALICIOUS)

    def test_conflict_does_not_change_scored_total(self):
        f=[{'rule':'TI_URLSCAN_MALICIOUS','weight':30},{'rule':'ML_PHISHING','weight':60}]
        e=[{'source':'threat_intel','state':'confirmed','verdict':v} for v in ['SAFE','MALICIOUS']]
        score=score_findings(f)
        self.assertEqual(decide(score,f,e)[0],Verdict.MALICIOUS)
        self.assertEqual(score_findings(f),score)

    def test_ml_phishing_has_a_phishing_label(self):
        self.assertEqual(classify_threat(ScanType.url,Verdict.HIGH_RISK,[{'rule':'ML_PHISHING'}],'http://example.org',{}),'phishing')


class ProviderTests(unittest.IsolatedAsyncioTestCase):
    async def lookup(self, provider, payload, detail=None):
        def handle(request):
            return httpx.Response(200,json=detail if '/result/' in str(request.url) else payload)
        with patch.object(providers,'_from_cache',return_value=None),patch.object(providers,'_to_cache'),patch.object(providers.settings,'urlscan_api_key','test'),patch.object(providers.settings,'urlhaus_auth_key','test'):
            async with httpx.AsyncClient(transport=httpx.MockTransport(handle)) as client:
                return await provider(client,None,'https://example.org/')

    async def test_urlhaus_not_listed_is_inconclusive(self):
        r=await self.lookup(providers.check_urlhaus,{'query_status':'no_results'})
        self.assertEqual((r['state'],r['verdict']),('inconclusive',None))

    async def test_urlhaus_positive_is_malicious(self):
        r=await self.lookup(providers.check_urlhaus,{'query_status':'ok','threat':'malware_download'})
        self.assertEqual(r['verdict'],'MALICIOUS')

    async def test_urlhaus_api_error_is_not_safe(self):
        r=await self.lookup(providers.check_urlhaus,{'query_status':'invalid_auth_key'})
        self.assertEqual(r['state'],'unavailable')

    async def test_urlscan_missing_verdict_is_not_safe(self):
        r=await self.lookup(providers.check_urlscan,{'results':[{'_id':'00000000-0000-4000-8000-000000000001'}]}, {})
        self.assertEqual((r['state'],r['verdict']),('inconclusive',None))

    async def test_urlscan_reads_real_result_verdict(self):
        r=await self.lookup(providers.check_urlscan,{'results':[{'_id':'00000000-0000-4000-8000-000000000001'}]}, {'verdicts':{'overall':{'malicious':True,'score':100,'tags':['phishing']}}})
        self.assertEqual(r['verdict'],'MALICIOUS')
        self.assertEqual(r['data']['verdict_source'],'result_api')


if __name__=='__main__':
    unittest.main()
