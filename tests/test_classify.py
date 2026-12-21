"""Taxonomie UA (P0-1) : 14 classes, Meta séparé (D4), aucun ASN ni plage IP embarqué (D5)."""

import json
import os
import re
import tempfile
import unittest
from unittest import mock

import helpers  # noqa: F401
from logpeek import classify
from logpeek.classify import CLASSES, Taxonomy, classify_ua

UAS = [
    # (User-Agent, classe, famille, agent)
    ("meta-externalagent/1.1 (+https://developers.facebook.com/docs/sharing/webmasters/crawler)", "bot-ai", "Meta", "meta-externalagent"),
    ("meta-externalfetcher/1.1 (+https://developers.facebook.com/docs/sharing/webmasters/crawler)", "bot-ai", "Meta", "meta-externalfetcher"),
    ("facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)", "bot-social", "Meta", "facebookexternalhit"),
    ("facebookcatalog/1.0", "bot-social", "Meta", "facebookcatalog"),
    ("Mozilla/5.0 (compatible; Facebot)", "bot-social", "Meta", "Facebot"),
    ("Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)", "bot-ai", "OpenAI", "GPTBot"),
    ("Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; ChatGPT-User/1.0; +https://openai.com/bot", "bot-ai", "OpenAI", "ChatGPT-User"),
    ("Mozilla/5.0 (compatible; OAI-SearchBot/1.0; +https://openai.com/searchbot)", "bot-ai", "OpenAI", "OAI-SearchBot"),
    ("Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ClaudeBot/1.0; +claudebot@anthropic.com)", "bot-ai", "Anthropic", "ClaudeBot"),
    ("Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; PerplexityBot/1.0; +https://perplexity.ai/perplexitybot)", "bot-ai", "Perplexity", "PerplexityBot"),
    ("Mozilla/5.0 (Linux; Android 5.0) AppleWebKit/537.36 (KHTML, like Gecko) Mobile Safari/537.36 (compatible; Bytespider; spider-feedback@bytedance.com)", "bot-ai", "ByteDance", "Bytespider"),
    ("CCBot/2.0 (https://commoncrawl.org/faq/)", "bot-ai", "Common Crawl", "CCBot"),
    ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_10_1) AppleWebKit/600.2.5 (KHTML, like Gecko) Version/8.0.2 Safari/600.2.5 (Amazonbot/0.1; +https://developer.amazon.com/support/amazonbot)", "bot-ai", "Amazon", "Amazonbot"),
    ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15 (Applebot-Extended/0.1)", "bot-ai", "Apple", "Applebot-Extended"),
    ("Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)", "bot-search", "Google", "Googlebot"),
    ("Mozilla/5.0 (Linux; Android 6.0.1; Nexus 5X Build/MMB29P) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.6099.71 Mobile Safari/537.36 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)", "bot-search", "Google", "Googlebot"),
    ("AdsBot-Google (+http://www.google.com/adsbot.html)", "bot-search", "Google", "AdsBot-Google"),
    ("Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)", "bot-search", "Bing", "bingbot"),
    ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_5) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/13.1.1 Safari/605.1.15 (Applebot/0.1; +http://www.apple.com/go/applebot)", "bot-search", "Apple", "Applebot"),
    ("DuckDuckBot/1.1; (+http://duckduckgo.com/duckduckbot.html)", "bot-search", "DuckDuckGo", "DuckDuckBot"),
    ("Mozilla/5.0 (compatible; YandexBot/3.0; +http://yandex.com/bots)", "bot-search", "Yandex", "YandexBot"),
    ("Mozilla/5.0 (compatible; Baiduspider/2.0; +http://www.baidu.com/search/spider.html)", "bot-search", "Baidu", "Baiduspider"),
    ("Mozilla/5.0 (compatible; Qwantbot/1.0; +https://help.qwant.com/bot/)", "bot-search", "Qwant", "Qwantbot"),
    ("Mozilla/5.0 (compatible; AhrefsBot/7.0; +http://ahrefs.com/robot/)", "bot-seo", "Ahrefs", "AhrefsBot"),
    ("Mozilla/5.0 (compatible; SemrushBot/7~bl; +http://www.semrush.com/bot.html)", "bot-seo", "Semrush", "SemrushBot"),
    ("Mozilla/5.0 (compatible; MJ12bot/v1.4.8; http://mj12bot.com/)", "bot-seo", "Majestic", "MJ12bot"),
    ("Mozilla/5.0 (compatible; DotBot/1.2; +https://opensiteexplorer.org/dotbot)", "bot-seo", "Moz", "DotBot"),
    ("Mozilla/5.0+(compatible; UptimeRobot/2.0; http://www.uptimerobot.com/)", "bot-monitor", "UptimeRobot", "UptimeRobot"),
    ("Pingdom.com_bot_version_1.4_(http://www.pingdom.com/)", "bot-monitor", "Pingdom", "Pingdom"),
    ("Uptime-Kuma/1.23.0", "bot-monitor", "Uptime Kuma", "Uptime-Kuma"),
    ("kube-probe/1.29", "bot-monitor", "kube-probe", "kube-probe"),
    ("Feedly/1.0 (+http://www.feedly.com/fetcher.html; 3 subscribers)", "bot-feed", "Feedly", "Feedly"),
    ("Twitterbot/1.0", "bot-social", "X / Twitter", "Twitterbot"),
    ("LinkedInBot/1.0 (compatible; Mozilla/5.0; Apache-HttpClient +http://www.linkedin.com)", "bot-social", "LinkedIn", "LinkedInBot"),
    ("Slackbot-LinkExpanding 1.0 (+https://api.slack.com/robots)", "bot-social", "Slack", "Slackbot"),
    ("WhatsApp/2.23.20.0", "bot-social", "WhatsApp", "WhatsApp"),
    ("Mozilla/5.0 zgrab/0.x", "scanner", "Scanners", "zgrab"),
    ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 Nuclei - Open-source project (github.com/projectdiscovery/nuclei)", "scanner", "Scanners", "Nuclei"),
    ("sqlmap/1.7.2#stable (https://sqlmap.org)", "scanner", "Scanners", "sqlmap"),
    ("Mozilla/5.0 (compatible; CensysInspect/1.1; +https://about.censys.io/)", "scanner", "Scanners", "CensysInspect"),
    ("Mozilla/5.0 (l9explore/1.2.2)", "scanner", "Scanners", "l9explore"),
    ("WPScan v3.8.25 (https://wpscan.com/wordpress-security-scanner)", "scanner", "Scanners", "WPScan"),
    ("Mozilla/5.00 (Nikto/2.5.0) (Evasions:None) (Test:000001)", "scanner", "Scanners", "Nikto"),
    ("curl/8.5.0", "script", "Scripts", "curl"),
    ("Wget/1.21.4", "script", "Scripts", "Wget"),
    ("python-requests/2.31.0", "script", "Scripts", "python-requests"),
    ("Go-http-client/1.1", "script", "Scripts", "Go-http-client"),
    ("okhttp/4.12.0", "script", "Scripts", "okhttp"),
    ("Scrapy/2.11.0 (+https://scrapy.org)", "script", "Scripts", "Scrapy"),
    ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/120.0.0.0 Safari/537.36", "script-headless", "Headless", "HeadlessChrome"),
    ("Mozilla/5.0 (compatible; ExampleBot/1.0; +https://bot.example.org/)", "bot-unknown", "Bots non identifiés", "ExampleBot"),
    ("SomeCrawler/3", "bot-unknown", "Bots non identifiés", "SomeCrawler"),
    ("Mozilla/5.0 (X11; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0", "human", "Navigateurs", "Firefox"),
    ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36", "human", "Navigateurs", "Chrome"),
    ("Mozilla/5.0 (iPhone; CPU iPhone OS 17_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Mobile/15E148 Safari/604.1", "human", "Navigateurs", "Safari"),
    ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 Edg/120.0.0.0", "human", "Navigateurs", "Edge"),
    ("Mozilla/5.0 (Windows NT 6.1; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/41.0.2228.0 Safari/537.36", "human-suspicious", "Navigateurs suspects", "Chrome"),
    ("Mozilla/5.0 (compatible; MSIE 9.0; Windows NT 6.1; Trident/5.0)", "human-suspicious", "Navigateurs suspects", "IE"),
    ("Mozilla/5.0 (iPhone; CPU iPhone OS 17_2 like Mac OS X; Windows NT 10.0) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148", "human-suspicious", "Navigateurs suspects", "Autre navigateur"),
    ("-", "empty", "UA vide", "(vide)"),
    ("", "empty", "UA vide", "(vide)"),
    ("Opera/9.80 (X11; Linux i686) Presto/2.12.388 Version/12.16", "unknown", "Inconnus", "Opera"),
    ("something-strange", "unknown", "Inconnus", "something-strange"),
]


class TaxonomyTests(unittest.TestCase):
    def test_table_of_user_agents(self):
        self.assertGreaterEqual(len(UAS), 40)
        for ua, cls, fam, agent in UAS:
            with self.subTest(ua=ua):
                self.assertEqual(classify_ua(ua), (cls, fam, agent))

    def test_meta_is_one_family_two_classes(self):
        """D4 : meta-externalagent (respecte robots.txt) ≠ facebookexternalhit (l'ignore, aperçus de liens)."""
        agent = classify_ua("meta-externalagent/1.1 (+https://developers.facebook.com/docs/sharing/webmasters/crawler)")
        hit = classify_ua("facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)")
        self.assertEqual((agent[0], agent[1]), ("bot-ai", "Meta"))
        self.assertEqual((hit[0], hit[1]), ("bot-social", "Meta"))
        tax = classify.taxonomy()
        self.assertEqual(tax.meta("meta-externalagent")["robots"], "respected")
        self.assertEqual(tax.meta("facebookexternalhit")["robots"], "ignored")
        for name in ("Googlebot", "bingbot", "Applebot"):
            self.assertTrue(tax.meta(name)["no_ua_block"], name)

    def test_fourteen_classes_all_reachable(self):
        self.assertEqual(len(CLASSES), 14)
        reached = {cls for _, cls, _, _ in UAS}
        self.assertEqual(reached, set(CLASSES))

    def test_data_file_is_versioned_and_has_no_asn_nor_ip_range(self):
        with open(classify.DATA_FILE, encoding="utf-8") as fh:
            raw = fh.read()
        data = json.loads(raw)
        self.assertRegex(data["version"], r"^\d{4}-\d\d-\d\d$")
        self.assertNotRegex(raw, r"\bAS\d{3,}")
        self.assertNotRegex(raw, r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b")
        self.assertNotRegex(raw, r"\b[0-9a-f]{1,4}:[0-9a-f]{1,4}:[0-9a-f:]*/\d+", "plage IPv6")
        self.assertNotRegex(raw.lower(), r'"(asn|asns|ip_ranges?|cidrs?|prefixes|networks)"\s*:')
        self.assertEqual(classify.UNVERIFIED, "UA déclaré · non vérifié (RDNS/ASN)")

    def test_user_override_is_evaluated_first(self):
        base = json.load(open(classify.DATA_FILE, encoding="utf-8"))
        extra = {"rules": [{"cls": "bot-monitor", "fam": "Maison", "agent": "curl-maison", "match": "^curl/"}]}
        tax = Taxonomy(base, extra)
        self.assertEqual(tax.classify("curl/8.5.0"), ("bot-monitor", "Maison", "curl-maison"))
        self.assertTrue(tax.version.endswith("+local"))
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, "logpeek"))
            with open(os.path.join(tmp, "logpeek", "ua-taxonomy.json"), "w") as fh:
                json.dump(extra, fh)
            with mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": tmp}):
                classify.taxonomy.cache_clear()
                try:
                    self.assertEqual(classify.classify_ua("curl/8.5.0")[0], "bot-monitor")
                finally:
                    classify.taxonomy.cache_clear()
        self.assertEqual(classify.classify_ua("curl/8.5.0")[0], "script")

    def test_invalid_user_rules_are_ignored(self):
        base = json.load(open(classify.DATA_FILE, encoding="utf-8"))
        tax = Taxonomy(base, {"rules": [{"cls": "nope", "match": "x"}, {"cls": "bot-ai", "match": "("}]})
        self.assertEqual(tax.classify("curl/8")[0], "script")

    def test_result_is_cached_per_ua(self):
        tax = classify.taxonomy()
        tax.cache.cache_clear()
        for _ in range(50):
            classify_ua("curl/8.5.0")
        info = tax.cache.cache_info()
        self.assertEqual(info.misses, 1)
        self.assertGreaterEqual(info.hits, 49)

    def test_hostile_user_agent_never_raises(self):
        for ua in ("\x00\x1b[31m", "A" * 5000, "Mozilla/5.0 " + "(" * 300, "${jndi:ldap://x}"):
            cls, fam, agent = classify_ua(ua)
            self.assertIn(cls, CLASSES)
            self.assertLessEqual(len(agent), 60)
            self.assertFalse(re.search(r"[\x00-\x1f]", agent) and cls != "unknown")


if __name__ == "__main__":
    unittest.main()
