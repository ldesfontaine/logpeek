"""Causes et chiffres d'une vue (P0-5, fonctions pures) et mitigations générées (P0-6)."""

import re
import shlex
import unittest

import helpers  # noqa: F401
from logpeek import actions, verdict
from logpeek.facets import parse_query


def ctx(*, n=1000, cls=(900, 20, 30, 50, 0), b=None, facets=None, sensitive=None, query=""):
    w = {"n": n, "cls": list(cls), "codes": {"429": 0, "444": 0, "499": 0}, "minutes": 10, "global_n": n * 2,
         "uris": 100, "vhosts_total": 23, "max_rpm": n / 10, "median_rpm": 50, "ips": 80, "nets": 9, "bots_n": n // 2,
         "vhosts_hit": 4}
    if b is not None:
        b = {"n": b[0], "cls": list(b[1]), "minutes": 40, "max_rpm": 30}
    return {"w": w, "b": b, "facets": facets or {}, "sensitive": sensitive or {"hits": [], "post_bf": 0},
            "base_label": "40 min avant", "selected": b is not None, "query": parse_query(query)}


def rows(name, items, total):
    return {name: {"total": total, "rows": items}}


class VerdictTests(unittest.TestCase):
    def test_calm(self):
        self.assertEqual(verdict.causes(ctx(b=(4000, (3600, 80, 120, 200, 0)))), [])

    def test_empty_combination(self):
        self.assertEqual(verdict.causes(ctx(n=0, cls=(0, 0, 0, 0, 0))), [])  # la page le dit : tests/test_e2e.py, test_6
        kpis = {k["id"]: k for k in verdict.kpis(ctx(n=0, cls=(0, 0, 0, 0, 0)))}
        self.assertEqual((kpis["volume"]["value"], kpis["errors"]["value"], kpis["errors"]["level"]), ("0 req", "0\u00a0% de 5xx", "ok"))

    def test_crawl_storm_meta(self):
        facets = rows("bot", [{"cls": "bot-ai", "fam": "Meta", "v": "meta-externalagent", "n": 610, "b": 40},
                              {"cls": "human", "fam": "Navigateurs", "v": "Chrome", "n": 390, "b": 3800}], 1000)
        facets.update(rows("vhost", [{"v": f"v{i}.example.com", "n": 250, "b": 1000, "c5": 70} for i in range(4)], 1000))
        c = verdict.causes(ctx(cls=(700, 20, 50, 230, 0), b=(1000, (970, 10, 15, 5, 0)), facets=facets))[0]
        self.assertEqual(c["name"], "crawl")
        self.assertEqual(c["cause"], "crawl Meta · meta-externalagent ×61 · 61\u00a0% (610 sur 1\u202f000)")
        self.assertEqual(c["effects"], "5xx 23\u00a0% (230 sur 1\u202f000) · 4/23 vhosts")
        self.assertEqual(c["filter"], {"agent": "meta-externalagent"})
        self.assertIn("61\u00a0% (610 sur 1\u202f000) des requêtes", c["detail"])  # jamais une part sans son nombre
        self.assertEqual(c["unverified"], "UA déclaré · non vérifié (RDNS/ASN)")

    def test_flood_and_bruteforce(self):
        facets = rows("uri", [{"v": "/xmlrpc.php", "n": 700, "b": 10}, {"v": "/", "n": 300, "b": 3000}], 1000)
        facets.update(rows("ip", [{"v": "203.0.113.9", "n": 400, "b": None}], 1000))
        found = verdict.causes(ctx(b=(4000, (3900, 40, 50, 10, 0)), facets=facets, sensitive={"hits": [], "post_bf": 2000}))
        self.assertEqual([c["name"] for c in found], ["bruteforce", "flood"])
        self.assertIn("mono-source 203.0.113.9", found[1]["facts"][0])

    def test_served_secret_is_left_to_the_watch_block(self):
        sens = {"hits": [{"v": "/.git/config", "n": 30, "ok": 0, "secret": True}, {"v": "/.env", "n": 12, "ok": 3, "secret": True}],
                "post_bf": 0, "probes": {"n": 42}}
        facets = rows("bot", [{"cls": "bot-ai", "fam": "Meta", "v": "meta-externalagent", "n": 900, "b": 1}], 1000)
        found = verdict.causes(ctx(b=(4000, (3900, 40, 50, 10, 0)), facets=facets, sensitive=sens))
        self.assertEqual([c["name"] for c in found], ["crawl", "scanner"])
        self.assertNotIn("/.env", str([{k: v for k, v in c.items() if k != "facts"} for c in found]))

    def test_nothing_competes_with_the_watch_block(self):
        """5xx, temps, 404 et redirections : seul « À regarder » en juge ; un 3xx n'est jamais signalé."""
        facets = rows("vhost", [{"v": "old.example.com", "n": 1000, "b": 900, "c5": 100}], 1000)
        facets.update(rows("status", [{"v": "301", "n": 500}, {"v": "404", "n": 400}, {"v": "502", "n": 100}], 1000))
        for cls in ((0, 1000, 0, 0, 0), (100, 0, 800, 100, 0), (880, 10, 10, 100, 0)):
            self.assertEqual(verdict.causes(ctx(cls=cls, b=(4000, (3960, 20, 18, 2, 0)), facets=facets)), [], cls)

    def test_headline_says_no_more_than_the_numbers(self):
        bot = rows("bot", [{"cls": "bot-ai", "fam": "Meta", "v": "meta-externalagent", "n": 610, "b": 40}], 1000)
        hurt = rows("vhost", [{"v": "a.example.com", "n": 500, "b": 1, "c5": 230}, {"v": "b.example.com", "n": 500, "b": 1, "c5": 0}], 1000)
        base = (1000, (970, 10, 15, 5, 0))
        c = verdict.causes(ctx(cls=(700, 20, 50, 230, 0), b=base, facets={**bot, **hurt}))[0]
        self.assertEqual(c["headline"], "Un crawl Meta met a.example.com en erreur")
        c = verdict.causes(ctx(cls=(996, 0, 0, 4, 0), b=base, facets=bot))[0]  # 0,4 % de 5xx : pas « en erreur »
        self.assertEqual(c["headline"], "Un crawl Meta prend 61\u00a0% (610 sur 1\u202f000) du trafic")
        # gravité du chiffre « Erreurs » : la même règle que le bloc, minimum d'erreurs compris
        for cls, n, want in (((700, 20, 50, 230, 0), 1000, "crit"), ((900, 0, 0, 100, 0), 1000, "crit"), ((980, 0, 0, 20, 0), 1000, "warn"),
                             ((996, 0, 0, 4, 0), 1000, "ok"), ((1000, 0, 0, 0, 0), 1000, "ok"), ((91, 0, 0, 9, 0), 100, "warn"), ((6, 0, 0, 4, 0), 10, "ok")):
            errors = next(k for k in verdict.kpis(ctx(n=n, cls=cls, b=base)) if k["id"] == "errors")
            self.assertEqual(errors["level"], want, cls)

    def test_kpis_value_share_and_baseline(self):
        k = verdict.kpis(ctx(b=(1000, (900, 20, 30, 50, 0))))
        self.assertEqual([x["title"] for x in k], ["Erreurs", "Débit", "Volume", "Origines"])  # l'urgence d'abord
        self.assertEqual(k[0]["sub"], "50 sur 1\u202f000 req, 4xx : 3,0\u00a0% (30)")  # le nombre à côté de chaque part
        self.assertIn("50\u00a0% bots (500 req)", k[3]["sub"])
        k = [k[2], k[1], k[0], k[3]]
        self.assertEqual(k[0]["value"], "1\u202f000 req")
        self.assertEqual(k[0]["sub"], "50\u00a0% des 2\u202f000 req")
        self.assertEqual(k[0]["ratio_label"], "×4,0 vs 40 min avant")
        self.assertEqual(k[2]["click"], {"status": "5xx"})
        self.assertEqual(k[3]["alt_click"], {"cls": "human-*"})
        self.assertIn("non loggé", k[3]["note"])  # bande passante absente : jamais 0, au survol seulement
        self.assertEqual(k[3]["ratio_label"], "")  # zéro bloc vide (R3)
        k = verdict.kpis(ctx(cls=(970, 20, 10, 0, 0)))
        self.assertEqual([x["title"] for x in k], ["Débit", "Erreurs", "Volume", "Origines"])  # rien de grave
        self.assertTrue(k[2]["ratio_label"].startswith("—"))


    def test_every_share_carries_its_requests(self):
        """Règle demandée : aucun pourcentage de requêtes sans leur nombre, dans aucun texte de la vue."""
        facets = rows("bot", [{"cls": "bot-ai", "fam": "Meta", "v": "meta-externalagent", "n": 610, "b": 4}], 1000)
        facets.update(rows("uri", [{"v": "/p", "n": 700, "b": 1}], 1000))
        facets.update(rows("ip", [{"v": "203.0.113.9", "n": 400, "b": None}], 1000))
        facets.update(rows("vhost", [{"v": "a.example.com", "n": 1000, "b": 1, "c5": 230}], 1000))
        c = ctx(cls=(700, 20, 50, 230, 0), b=(1000, (970, 10, 15, 5, 0)), facets=facets,
                sensitive={"hits": [{"v": "/.env", "n": 400, "ok": 0, "secret": True}], "post_bf": 0, "probes": {"n": 400}})
        c["w"]["codes"]["499"] = 40
        found = verdict.causes(c)
        self.assertEqual([x["name"] for x in found], ["crawl", "flood", "scanner"])
        texts = [t for x in found for t in (x["cause"], x["effects"], x["headline"], x["detail"], *x["facts"])]
        texts += [k["sub"] for k in verdict.kpis(c)]
        self.assertIn("499 : 4,0\u00a0% (40), autres 4xx : 1,0\u00a0% (10)", texts[-4])
        for text in texts:
            for part in re.split(r"(?<=\u00a0%)", text)[:-1]:
                after = text[text.index(part) + len(part):]
                self.assertTrue(re.match(r" (?:bots )?\((?:\d|\u202f)+(?: req| sur [\d\u202f]+)?\)| des [\d\u202f]+ req", after)
                                or re.search(r"\d+ sondes sur [\d\u202f]+ req · [\d,]+\u00a0%$", part), text)


class ActionTests(unittest.TestCase):
    def acts(self, qs, bot_rows=(), ip_rows=(), v=None):
        facets = {"bot": {"rows": list(bot_rows)}, "ip": {"rows": list(ip_rows)}}
        return actions.for_view(parse_query(qs), facets, v or [], logs_hint="/var/log/nginx/access.log*",
                                fmt="combined")

    def code(self, act, tab):
        return next(t["code"] for t in act["tabs"] if t["name"] == tab)

    def test_meta_externalagent_is_blocked_444_with_robots(self):
        a = self.acts("agent=meta-externalagent")[0]
        self.assertEqual(a["level"], "bloquer")
        nginx = self.code(a, "Nginx")
        self.assertIn('map $http_user_agent $logpeek_block_meta_externalagent {', nginx)
        self.assertIn('"~*meta\\-externalagent" 1;', nginx)
        self.assertIn("return 444;", nginx)
        self.assertIn("location ^~ /.well-known/acme-challenge/ { }", nginx)
        self.assertIn("User-agent: meta-externalagent\nDisallow: /", self.code(a, "robots.txt"))
        self.assertIn("ne stoppe pas", next(t["note"] for t in a["tabs"] if t["name"] == "robots.txt"))
        for tab in ("Apache", "Caddy", "Traefik", "fail2ban", "Vérifier"):
            self.assertTrue(self.code(a, tab))
        self.assertIn("zcat -f /var/log/nginx/access.log* | grep -F -- meta-externalagent | wc -l", self.code(a, "Vérifier"))
        self.assertIn("-A meta-externalagent", a["test"])

    def test_facebookexternalhit_is_slowed_not_blocked(self):
        a = self.acts("agent=facebookexternalhit")[0]
        self.assertEqual((a["id"], a["level"]), ("limit-ua-meta", "ralentir"))
        nginx = self.code(a, "Nginx")
        self.assertIn("limit_req_zone $logpeek_meta_key zone=logpeek_meta:10m rate=2r/s;", nginx)
        self.assertIn("limit_req_status 429;", nginx)
        self.assertNotIn("444", nginx)
        for agent in ("facebookexternalhit", "facebookcatalog", "Facebot"):
            self.assertIn(actions.ua_regex(agent), nginx)
        self.assertNotIn("meta\\-externalagent", nginx)
        self.assertIn("confirmation", a["warning"])

    def test_search_engines_and_monitors_never_blocked_by_ua(self):
        ips = [{"v": "192.0.2.10"}, {"v": "not-an-ip"}]
        for agent in ("Googlebot", "bingbot", "Applebot", "UptimeRobot", "AdsBot-Google"):
            acts = self.acts(f"agent={agent}", ip_rows=ips)
            ids = [a["id"] for a in acts]
            self.assertFalse(any(i.startswith("block-ua") or i.startswith("limit-ua") for i in ids), (agent, ids))
            self.assertIn("rDNS", acts[0]["title"])
            self.assertIn("host 192.0.2.10", self.code(acts[0], "Hors logs"))
            spoof = next((a for a in acts if a["id"] == "block-ip"), None)
            self.assertIsNotNone(spoof)
            self.assertTrue(spoof["title"].startswith("Si spoof confirmé"))
            self.assertNotIn("not-an-ip", self.code(spoof, "Nginx"))
        acts = self.acts("cls=bot-monitor", bot_rows=[{"cls": "bot-monitor", "fam": "Pingdom", "v": "Pingdom"}])
        self.assertFalse(any(a["id"].startswith("block-ua") for a in acts))

    def test_hostile_user_agent_is_neutralised(self):
        evil = 'evil"; return 200; } $host\n{ \'x\' `id` ${jndi:ldap://a}'
        acts = self.acts("ua=" + "evil%22%3B+return+200%3B+%7D+%24host", bot_rows=[])
        rx = actions.ua_regex(evil)
        self.assertRegex(rx, r"^[A-Za-z0-9_\\.\-]+$")
        for ch in ('"', "$", ";", "\n", "{", "}", "'", "`", " "):
            self.assertNotIn(ch, rx)
        block = actions._ua_block([evil], None, "/var/log/nginx/access.log*", "combined", robots=True)
        nginx = self.code(block, "Nginx")
        for line in nginx.splitlines():
            if line.strip().startswith('"~*'):
                self.assertRegex(line, r'^    "~\*[A-Za-z0-9_\\.\-]+" 1;$')
        self.assertNotIn("$host", nginx)
        self.assertNotIn("${jndi", nginx)
        argv = shlex.split(block["test"].split("   #")[0])
        self.assertEqual(argv[argv.index("-A") + 1], evil)  # shlex.quote : un seul argument, inerte
        self.assertIsInstance(acts, list)

    def test_ip_rules_only_for_valid_networks(self):
        a = self.acts("ip=203.0.113.0/24&ip=2001:db8::/48")[0]
        self.assertEqual(a["id"], "block-ip")
        self.assertIn("deny 203.0.113.0/24;\ndeny 2001:db8::/48;", self.code(a, "Nginx"))
        nft = self.code(a, "nft")
        self.assertIn("203.0.113.0/24 timeout 1h", nft)
        self.assertIn("ip6 saddr @block6 drop", nft)
        self.assertNotRegex(nft, r"\bAS\d+")  # D6 : jamais d'ASN
        a = self.acts("ip=198.51.100.7")[0]
        self.assertIn("deny 198.51.100.7;", self.code(a, "Nginx"))

    def test_acme_and_odd_paths_never_rate_limited(self):
        self.assertIsNone(actions._uri_limit("/.well-known/acme-challenge/x", "/var/log/x"))
        self.assertIsNone(actions._uri_limit("/a b;rm", "/var/log/x"))
        self.assertIn("return 403", self.code(actions._uri_limit("/xmlrpc.php", "/var/log/x"), "Nginx"))
        self.assertIn("limit_req zone=logpeek_uri", self.code(actions._uri_limit("/produit/{n}?ref=*", "/var/log/x"), "Nginx"))

    def test_backend_5xx_gives_checklist(self):
        a = self.acts("vhost=api.example.com&status=5xx")[0]
        self.assertEqual(a["level"], "observer")
        self.assertIn("journalctl", self.code(a, "Hors logs"))
        self.assertIn("awk '$9 ~ /^5/'", self.code(a, "Vérifier"))
        self.assertIn("head -n 10", self.code(a, "Échantillon"))

    def test_every_action_has_test_and_rollback(self):
        for qs in ("agent=meta-externalagent", "agent=facebookexternalhit", "ip=203.0.113.5", "uri=/xmlrpc.php"):
            for a in self.acts(qs):
                self.assertTrue(a["test"], qs)
                self.assertTrue(a["rollback"], qs)
                self.assertTrue(all(t["code"] for t in a["tabs"]))
                for t in a["tabs"]:
                    self.assertFalse(re.search(r"\bAS\d{3,}", t["code"]))


if __name__ == "__main__":
    unittest.main()
