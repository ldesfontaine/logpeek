"""Sondes de chemins sensibles, brute-force, latence facultative, logo : ce qui apparaît, et surtout ce qui n'apparaît pas."""

import base64
import json
import os
import random
import re
import shlex
import struct
import subprocess
import time
import unittest
from urllib.parse import unquote

import helpers
from logpeek import actions, latency, probes
from logpeek.analyzer import analyze
from logpeek.facets import QueryError, parse_query
from logpeek.formats import detect, parse_combined, parse_json, parse_vhost_combined
from logpeek.parser import RT, UT, normalize_uri
from logpeek.render_cli import render as render_cli
from logpeek.render_html import FAVICON, LOGO_SVG, mask_view, render, render_home

SITE = "www.example.com"


def calm(minutes=60, extra=""):
    return [helpers.clf(f"198.51.100.{k + 1}", m, k * 5, path=f"/page/{k}", vhost=SITE) + extra
            for m in range(minutes) for k in range(6)]


def scan(paths, status=404, minute=30, ip="203.0.113.9"):
    return [helpers.clf(ip, minute, k % 60, path=p, status=status, vhost=SITE, ua="zgrab/0.x") for k, p in enumerate(paths)]


class ProbeTaxonomyTests(unittest.TestCase):
    def test_kinds(self):
        for kind, paths in {
            "secret": ("/.env", "/.env.local", "/app/.git/config", "/.aws/credentials", "/db.sql.gz", "/wp-config.php",
                       "/config.php.bak", "/backup.zip"),
            "exploit": ("/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php", "/actuator", "/actuator/env",
                        "/../../etc/passwd", "/%2e%2e/%2E%2E/x", "/cgi-bin/luci", "/?f=../*"),
            "auth": ("/wp-login.php", "/blog/xmlrpc.php", "/phpmyadmin/index.php", "/phpMyAdmin/"),
            "login": ("/login", "/user/login", "/api/auth/token"),
            "": ("/", "/.well-known/acme-challenge/x", "/.github/x", "/actuator/health", "/server-status?auto=*",
                 "/backup-service", "/config.json", "/blog/login-securise", "/a..b/", "/data.sqlite"),
        }.items():
            for path in paths:
                self.assertEqual(probes.KINDS[probes.kind(path)], kind, path)

    def test_prefilter_never_hides_a_rule(self):
        samples = ("/.env /.GIT/config /.svn/x /.ssh/id_rsa /.kube/config /.DS_Store /WP-config.php /a.SQL /a.bak.gz /a.swp /backup.zip "
                   "/dump.tar /database.7z /id_rsa /server.key /ssl/privkey.pem /vendor/phpunit/x /x/eval-stdin.php /Actuator /_ignition/x /cgi-bin/x /boaform /HNAP1 "
                   "/solr/admin /server-status ${JNDI:x} %24%7bjndi /../x /%2E%2e%5cx /a..\\b /etc/passwd /wp-login.php /XMLRPC.php "
                   "/phpMyAdmin /pma/ /adminer.php /login /signin /sign-in /connexion /api/auth /api/login /administrator/").split()
        hit = set()
        for path in samples:
            expected = [i for i, (_, regex, _) in enumerate(probes._RULES) if regex.search(path)]
            self.assertTrue(expected, path)
            self.assertEqual(probes.kind(path), probes._RULES[expected[0]][0], path)
            hit.update(expected)
        self.assertEqual(hit, set(range(len(probes._RULES))))  # chaque règle a son exemple

    def test_legitimate_admin_is_not_a_probe(self):
        self.assertFalse(probes.counts(probes.kind("/wp-login.php"), 200))
        self.assertFalse(probes.counts(probes.kind("/wp-login.php"), 302))
        self.assertTrue(probes.counts(probes.kind("/wp-login.php"), 404))
        self.assertTrue(probes.counts(probes.kind("/.env"), 200))
        self.assertFalse(probes.leaks("/wp-config.php"))  # exécuté par PHP : 200 vide normal
        self.assertTrue(probes.leaks("/wp-config.php.bak"))

    def leaking(self, *urls):
        return [u for u in urls if probes.leaks(normalize_uri(u)[0])]

    def test_encoded_path_is_read_like_the_server_does(self):
        """Une passe : point et lettres encodés désignent le même fichier ; doublement encodé, c'en est un autre."""
        same = ("/%2eenv", "/.%65nv", "/%2E%65%6E%76", "/a/%2egit/config", "/%69d_rsa", "/%2eenv?x=1", "/backup%2ezip")
        self.assertEqual(self.leaking(*same), list(same))
        self.assertEqual({normalize_uri(u)[0] for u in same[:3]}, {"/.env"})
        other = ("/%252eenv", "/%25%32%65env", "/%2e", "/caf%C3%A9", "/env%69ronment", "/%2fenv", "/a%20.environment", "/%zzenv", "/x?file=%2eenv", "/%2")
        self.assertEqual(self.leaking(*other), [])
        for u in ("/caf%C3%A9", "/a%2Fb%3Fc%23d", "/%252eenv", "/%00", "/%1b%5b31m"):  # rien d'autre n'est décodé : ni séparateur, ni contrôle
            self.assertEqual(normalize_uri(u), (u, 0))

    def test_encoded_slash_is_read_to_classify_only(self):
        """Un serveur lit ``/a%2f.env`` comme ``/a/.env`` : même alerte. Mais ``/fichier/a%2fb`` est une autre page que ``/fichier/a/b``."""
        served = ("/%2f.env", "/a%2f.env", "/a%2F%2eenv", "/a%2fb%2F.git/config", "/x%2fid_rsa", "/x%2fserver.key", "/a%2fbackup.zip", "/a%2factuator/env", "/%2f.env?x=1")
        self.assertEqual(self.leaking(*served), list(served))
        safe = ("/%252f.env", "/%25%32%66.env", "/a%2fb", "/a%2fenv", "/%2f", "/a%2f.gitignore", "/a%2fid_rsa.pub", "/a%2fwp-config.php", "/x?next=%2f.env", "/x?%2f.env", "/a%5c.env")
        self.assertEqual(self.leaking(*safe), [])
        for url in ("/a%2f.env", "/fichier/a%2Fb", "/fichier/a%2fb"):
            self.assertEqual(normalize_uri(url), (url, 0))  # ni l'adresse affichée ni le regroupement ne changent
        self.assertEqual(probes.rules_for(["/a%2f.env"]), probes.rules_for(["/.env"]))

    def levels(self, want, *urls):
        for u in urls:
            self.assertEqual(probes.level(normalize_uri(u)[0]), want, u)

    def test_a_name_is_sure_ambiguous_or_public(self):
        """Sûr : le nom suffit (rouge). Ambigu : à vérifier avec la taille et les visiteurs (orange). Public : rien."""
        self.levels(probes.SURE, "/.env", "/.env.local", "/.env.prod", "/.git/config", "/.aws/credentials", "/id_rsa", "/id_ed25519", "/x/id_ecdsa.old", "/privkey.pem", "/live/privkey1.pem",
                    "/private.key", "/ssl/private.pem", "/server.key", "/server.key.gz", "/privkey.pem.save", "/backup.zip", "/dump.tar.gz", "/db.sql", "/db.sql.gz", "/server.key.bak",
                    "/actuator/env", "/PRIVKEY.PEM", "/server.key?dl=1")
        self.levels(probes.MAYBE, "/monkey.pem", "/fr.key", "/ssl/www.example.com.key", "/certs/server-key.pem", "/key.pem", "/myserver.pem", "/api.p12", "/client.pfx", "/id.ppk",
                    "/app.keystore", "/cert-key.pem", "/ca.key", "/pub.example.com.key", "/gpg-private.key", "/public-secret.pem", "/www.example.com-privkey.pem",
                    "/.env.example", "/.env.dist", "/app/.env.local.example", "/.env-sample", "/.env.template",
                    # relevés par la relecture : rouges à tort au tour précédent
                    "/certs/my-pub-cert.key", "/certs/oauth-pub-2026.key", "/files/my_pub_1.key", "/up/pub-2026.key", "/up/pub-cert.key", "/fr/pub-strings.key",
                    "/up/epub-reader.key", "/up/publisher.key", "/up/publicite.key",
                    "/certs/server.pem", "/certs/server.pem.gz", "/certs/server.pem.old", "/plugins/ssl-zen/certs/server.pem",
                    "/certs/cacerts.jks", "/certs/truststore.jks", "/certs/truststore.jks.gz", "/certs/root-ca.p12", "/up/presentation.key.zip", "/up/slides.key.gz", "/up/slides.key.old",
                    "/d/keynote-deck.key.zip", "/d/product-tour.key.save", "/fr/app.key.gz", "/l10n/en_GB/strings.key.old")
        self.levels(0, "/certs/key-pub.pem", "/certs/key_pub.pem", "/certs/key.pub.pem", "/certs/ssh-key-pub.pem", "/fr/cle-key-pub.pem", "/up/2026/12/key-pub.pem", "/api/v1/certs/key-pub.pem",
                    "/x-pub.pem", "/id_rsa.pub", "/server.pub", "/public.key", "/public-key.pem", "/pub_key.pem", "/pubkey.pem.gz", "/server.pub.key", "/gpg.key", "/cert.pem", "/fullchain.pem",
                    "/chain.pem", "/ca.pem", "/server-cert.pem", "/cacert.pem", "/server.crt", "/monkey", "/fr.keys", "/a.p12x", "/server.pem.html", "/wp-config.php", "/.gitignore")
        for u in ("/fr.key", "/.env.example", "/server.pem"):  # un nom ambigu servi n'est pas une sonde ; refusé, si
            self.assertEqual((probes.counts(probes.kind(u), 200), probes.counts(probes.kind(u), 404)), (False, True), u)
        self.assertEqual(probes.rules_for(["/fr.key", "/server.pem", "/a.p12"]), [])  # aucun blocage proposé : ces fichiers se publient
        self.assertEqual(len(probes.rules_for(["/server.key"])), 1)

    def test_public_and_certificate_words_need_their_boundaries(self):
        """« pub », « ca » et « crt » au milieu d'un autre mot ne font pas un fichier public ni un certificat."""
        self.levels(probes.MAYBE, "/epub.key", "/monkey-publisher.key", "/local.pem", "/scrt.pem")
        self.levels(0, "/pub.key", "/key-pub.pem", "/ca.pem", "/my-crt.pem")

    def test_every_sample_suffix_and_every_git_file_keep_their_level(self):
        self.levels(probes.MAYBE, "/.env.exemple", "/.env.tpl")
        self.levels(probes.SURE, "/a%2f.git%2fHEAD", "/a%2f.git%2findex")

    def test_every_kind_of_copy_keeps_the_level(self):
        for copy in ("gz", "zip", "bz2", "xz", "old", "orig", "save"):
            self.levels(probes.SURE, f"/id_rsa.{copy}", f"/privkey.pem.{copy}", f"/x%2fserver.key.{copy}")
            self.levels(probes.MAYBE, f"/fr.key.{copy}", f"/server.pem.{copy}", f"/a.p12.{copy}")
            self.levels(0, f"/id_rsa.pub.{copy}", f"/cert.pem.{copy}", f"/public.key.{copy}")

    def test_an_api_identifier_with_an_encoded_slash_is_never_red_by_itself(self):
        """``/files/config%2f.env.example`` est un nom donné à une API. Mais ``/a%2f.env`` est servi comme ``/a/.env``."""
        api = "/api/v4/projects/group%2fproject/repository/files/"
        self.levels(probes.MAYBE, api + "config%2f.env.example", "/docs/config%2f.env.dist", "/docs/config%2f.env.test", "/api/objects/org%2f.gitlab-ci.yml", "/api/objects/org%2f.gitmodules",
                    "/api/branches/chore%2f.git", "/files/uploads%2fbackup-guide.zip", "/files%2fbackup-manual.zip", "/files%2fdump-truck.tar.gz", "/files%2fdatabase-icon.zip", "/s3/dir%2f.DS_Store",
                    api + "spring%2factuator%2fenv", "/docs/tls%2fserver.pem", "/docs/java%2ftruststore.jks", "/a%2f.env%00")
        self.levels(probes.SURE, "/a%2f.env", "/%2f.env", "/a%2F%2eenv", "/api/i18n/keys/en%2f.env", "/a%2f.env?x=1", "/a%2f.git/config", "/a%2f.git%2fconfig", "/a%2f.aws%2fcredentials",
                    "/x%2fid_rsa", "/x%2fprivkey.pem", "/x%2fserver.key", "/a%2fbackup.zip", "/a%2fdump.sql")
        self.levels(0, "/a%2fcert.pem", "/a%2fpub.key", "/a%2f.gitignore", "/%252f.env")
        ids = ("/docs/vendor%2fphpunit", api + "vendor%2fphpunit%2fphpunit.xml", api + "scripts%2fcgi-bin%2ftest.sh", "/packages/@scope%2factuator", "/branches/fix%2fserver-status",
               "/packages/@scope%2fpma", "/packages/@scope%2fadminer", "/pages/blog%2fwp-login.php", "/i18n/fr%2flogin", "/i18n/fr%2fconnexion", "/i18n/en%2fsignin", "/branches/feat%2flogin",
               "/proxy/https:%2f%2fexample.com%2fapi%2fauth", "/proxy/https:%2f%2fexample.com%2fserver-status")
        for u in ids:  # ni sonde, ni porte d'administration, ni connexion
            self.assertEqual((probes.kind(u), probes.level(u)), (0, 0), u)
        for u, kind in (("/vendor/phpunit/x", "exploit"), ("/actuator", "exploit"), ("/wp-login.php", "auth"), ("/fr/login", "login"), ("/x/..%2f..%2fetc%2fpasswd", "exploit")):
            self.assertEqual(probes.KINDS[probes.kind(u)], kind, u)
        self.assertEqual(probes.rules_for(["/files/config%2f.env.example", "/files%2fbackup-manual.zip"]), [])  # bloquer /.env fermerait l'API

    def test_decoding_is_one_strict_pass(self):
        """``/%2%66.env`` n'est pas un encodage valide : le décoder écrirait ``/%2f.env``, que personne n'a demandé."""
        for u in ("/%2%66.env", "/%2%46.env", "/%%32f.env"):
            self.assertEqual((normalize_uri(u), probes.level(normalize_uri(u)[0])), ((u, 0), 0), u)
        rnd = random.Random(5)
        hot = 0
        for _ in range(20_000):  # au hasard, contre un décodeur strict qui lit de gauche à droite, une fois
            url = "/" + "".join(rnd.choice(("%", "2", "f", "F", "%2", "%2f", "%66", "%46", "%32", "%25", "/", ".env", "%2eenv", "a")) for _ in range(rnd.randrange(1, 6)))
            read = "/.env" in unquote(url)
            hot += read
            self.assertEqual(probes.level(normalize_uri(url)[0]) > 0, read, url)
        self.assertGreater(hot, 2000)

    def test_a_cut_path_keeps_its_level(self):
        """Couper un long chemin garde ce qui le classe : fin du nom, « priv » ou « key » au milieu, barre encodée au bord."""
        for word in ("priv", "key", "secret"):
            for a, b in ((100, 100), (20, 300), (300, 20), (900, 900)):
                for head in ("/", "/cert-", "/d%2fcert-", *(("/x/pub.key-",) if word != "key" else ())):
                    path = normalize_uri(head + "a" * a + word + "b" * b + ".pem")[0]
                    self.assertEqual(probes.level(path), probes.MAYBE, (word, a, b, path))
                    self.assertLessEqual(len(path), 162)
                    self.assertTrue(path.endswith("b.pem") and path.startswith(head), path)
        for n in range(140, 176):  # la coupe tombe partout autour de %2f et du nom
            for name, want in (("%2f.env", probes.SURE), ("%2fprivkey.pem", probes.SURE), ("/fr.key.gz", probes.MAYBE), ("%2f.env.example", probes.MAYBE), ("/.env.example", probes.MAYBE), ("/cert.pem", 0)):
                path = normalize_uri("/" + "a" * n + name)[0]
                self.assertEqual(probes.level(path), want, (n, name, path))
        self.assertTrue(normalize_uri("/" + "a" * 170 + "%2f.env")[0].endswith("a…%2f.env"))  # la barre encodée reste entière
        path = normalize_uri("/backup-" + "b" * 180 + ".zip")[0]
        self.assertEqual((path.count("backup"), path.count("…"), probes.level(path)), (1, 1, probes.SURE))  # le début n'est pas écrit deux fois

    def test_grep_for_probes_finds_the_encoded_slash_too(self):
        lines = {f'203.0.113.9 - - [x] "GET {u} HTTP/1.1" 404': hit for u, hit in (
            ("/.env", 1), ("/a%2f.env", 1), ("/a%2F%2eenv", 1), ("/x%2fid_rsa", 1), ("/id_ed25519", 1), ("/environment", 0), ("/a%2fenv", 0), ("/grid_rsa", 0))}
        out = subprocess.run(["grep", "-iE", "--", actions.PROBE_GREP], input="\n".join(lines), capture_output=True, text=True).stdout.splitlines()
        self.assertEqual(out, [line for line, hit in lines.items() if hit])

    def test_very_long_file_names_keep_what_makes_them_sensitive(self):
        for start, end in (("/", ".key"), ("/", ".p12"), ("/", ".sql"), ("/backup-", ".zip"), ("/" + "x" * 200 + "/backup-", ".tar.gz"), ("/publicite" + "q" * 160 + "/", ".key"),
                           ("/a%2f" * 50, ".key"), ("/dir%2fbackup-", ".zip")):
            for size in (60, 107, 200, 3000):
                path = normalize_uri(start + "n" * size + end)[0]
                self.assertTrue(probes.leaks(path), (start[:12], size, path))
                self.assertLessEqual(len(path), 162)
                self.assertTrue(path.endswith(end) and path.startswith(start[:10]), path)
        self.assertEqual(self.leaking("/" + "n" * 200 + ".keys", "/" + "n" * 200 + "/public.key", "/" + "n" * 200 + ".pub"), [])

    def test_key_bundles_copies_and_names_with_pub(self):
        found = ("/server.pem", "/myserver.pem", "/api.p12", "/cert/client.pfx", "/id.ppk", "/store.jks", "/app.keystore", "/server.key.gz", "/server.key.old", "/id_rsa.old", "/id_ed25519.zip",
                   "/privkey.pem.save", "/pub.example.com.key", "/publicite.example.com.key", "/api.p12?dl=1")
        self.assertEqual(self.leaking(*found), list(found))
        public = ("/public.key", "/public-key.pem", "/publickey.pem", "/pub.key", "/pub_key.pem", "/server.pub.key", "/id_rsa.pub.old", "/gpg.key", "/server-cert.pem", "/server.crt",
                  "/a.p12x", "/ppk", "/jks.html", "/server.pem.html")
        self.assertEqual(self.leaking(*public), [])
        start = time.process_time()
        for u in ("/" + "server.pem" * 800, "/" + "%2f" * 2700 + ".env", "/" + "pub" * 2600 + ".key", "/" + ".p12.gz" * 1100, "/" + "gz.old" * 1300 + ".key", "/" + "a%2f" * 2000 + "backup-" + "b" * 2000 + ".zip"):
            probes.leaks(normalize_uri(u)[0])
        self.assertLess(time.process_time() - start, 1)

    def test_sensitive_file_at_the_end_of_a_very_long_path(self):
        for name in ("/.env", "/.git/config", "/dump.sql", "/id_rsa", "/server.key", "/%2eenv"):
            for head in ("/" + "a" * 155, "/" + "a" * 170, "/a" * 100, "/" + "a" * 4000):
                path = normalize_uri(head + name)[0]
                self.assertTrue(probes.leaks(path), (name, len(head)))
                self.assertTrue(path.startswith("/a") and path.endswith(name.replace("%2e", ".")), path[-30:])
                self.assertLessEqual(len(path), 162)
        for tail in ("/env", "/index.html", "/.gitignore", "/id_rsa.pub", "/x.environment", "/.enviable"[:4]):
            self.assertEqual(self.leaking("/" + "a" * 170 + tail), [], tail)
        self.assertEqual(normalize_uri("/" + "a" * 300)[0], "/" + "a" * 159 + "…")  # chemin long ordinaire : coupé comme avant

    def test_private_keys_but_not_public_ones(self):
        private = ("/id_rsa", "/cles/id_ed25519", "/ID_RSA", "/id_ecdsa", "/id_dsa", "/server.key", "/ssl/www.example.com.key", "/privkey.pem",
                   "/ssl/private.pem", "/certs/server-key.pem", "/key.pem?dl=1")
        self.assertEqual(self.leaking(*private), list(private))
        public = ("/id_rsa.pub", "/id_ed25519.pub", "/public.key", "/pubkey.pem", "/gpg.key", "/apt/example-gpg.key", "/cert.pem", "/fullchain.pem", "/chain.pem", "/ca.pem",
                  "/id_rsa_guide", "/monkey", "/keyboard.html", "/api/key", "/key/pem", "/a.keys", "/hockey.png")
        self.assertEqual(self.leaking(*public), [])

    def test_ignore_lists_are_probes_but_never_a_leak(self):
        harmless = ("/.gitignore", "/theme/.gitignore", "/.gitignore?x=1", "/.gitattributes", "/.dockerignore", "/%2egitignore")
        self.assertEqual(self.leaking(*harmless), [])
        self.assertTrue(all(probes.kind(normalize_uri(u)[0]) == probes.SECRET for u in harmless))  # un scanner les demande : toujours compté
        near = ("/.git", "/.git/config", "/.gitlab-ci.yml", "/.gitconfig", "/.git-credentials", "/.gitignore.bak", "/.gitignore/config")
        self.assertEqual(self.leaking(*near), list(near))

    def test_head_sends_no_content(self):
        self.assertEqual([probes.served(s, m) for s, m in ((200, "GET"), (206, "GET"), (200, "POST"), (200, "HEAD"), (206, "HEAD"), (304, "GET"), (404, "GET"))],
                         [True, True, True, False, False, False, False])

    def test_hostile_path_is_classified_in_reasonable_time(self):
        """8 Ko est la longueur maximale habituelle d'une ligne de requête : aucun motif ne doit y devenir explosif."""
        start = time.process_time()
        for u in ("/" + "key" * 2700 + ".pem", "/" + ".pem" * 2000 + "x", "/.key" * 1600, "/backup" * 1100, "/" + "%2e" * 2700, "/" + ".key" * 2000 + "/x", "/priv" * 1600):
            probes.leaks(normalize_uri(u)[0])
        self.assertLess(time.process_time() - start, 1)

    def test_traversal_in_query_is_flagged_without_keeping_the_value(self):
        self.assertEqual(normalize_uri("/dl?file=../../etc/passwd&v=2")[0], "/dl?file=../*&v=*")
        self.assertEqual(normalize_uri("/dl?file=%2e%2e%2fsecret-client&v=2")[0], "/dl?file=../*&v=*")
        self.assertEqual(normalize_uri("/dl?range=1..5")[0], "/dl?range=*")


class ProbeStoreTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        lines = (calm() + scan(["/.env"] * 5 + ["/.git/config"] * 3 + ["/wp-login.php"] * 4)
                 + scan(["/xmlrpc.php"] * 2, ip="203.0.113.10")
                 + [helpers.clf("198.51.100.1", 10, 1, path="/wp-login.php", status=200, vhost=SITE)])  # admin légitime
        cls.records, cls.report, cls.store = helpers.build_store(lines)
        cls.view = cls.store.query(parse_query(""))

    @classmethod
    def tearDownClass(cls):
        cls.store.close()

    def test_counts_and_one_click_filter_agree(self):
        seen = self.view["sensitive"]["probes"]
        self.assertEqual((seen["n"], seen["ips"], seen["ok"]), (14, 2, 0))
        self.assertEqual(seen["kinds"], {"secret": 8, "auth": 6})
        expected = sum(probes.counts(probes.kind(r[5]), r[6]) for r in self.records)
        for qs, n in (("probe=*", expected), ("probe=secret", 8), ("probe=auth", 6), ("probe=exploit", 0),
                      ("no_probe=*", len(self.records) - expected), ("probe=*&ip=203.0.113.10", 2)):
            self.assertEqual(self.store.query(parse_query(qs))["totals"]["n"], n, qs)
        for bad in ("probe=x", "probe=1)"):
            with self.assertRaises(QueryError):
                parse_query(bad)

    def test_pages_are_tagged_and_report_matches(self):
        rows = {r["v"]: r for r in self.store.query(parse_query("probe=*"))["facets"]["uri"]["rows"]}
        self.assertEqual(rows["/.env"]["probe"], "secret")
        legit = self.store.query(parse_query("status=200"))["facets"]["uri"]["rows"]
        self.assertIn("/wp-login.php", [r["v"] for r in legit])
        self.assertFalse(any("probe" in r for r in legit))  # admin légitime : listé, jamais accusé
        self.assertEqual((self.report["probes"]["n"], self.report["probes"]["ips"]), (14, 2))
        text = render_cli(self.report)
        self.assertIn("▲ 14 sondes de 2 IP", text)
        self.assertIn("/.env ×5", text)

    def test_blocking_rule_is_constant_and_keeps_wp_login(self):
        acts = self.store.query(parse_query("probe=*"))["actions"]
        self.assertEqual((acts[0]["id"], acts[0]["primary"]), ("block-probes", True))
        nginx = next(t["code"] for t in acts[0]["tabs"] if t["name"] == "Nginx")
        rule = re.search(r'location ~\* "(.+)" \{ return 444; \}', nginx).group(1)
        for path, blocked in (("/.env", True), ("/.git/config", True), ("/wp-login.php", False), ("/", False),
                              ("/.well-known/acme-challenge/x", False)):
            self.assertEqual(bool(re.search(rule, path, re.I)), blocked, path)
        jail = next(t["code"] for t in acts[0]["tabs"] if t["name"] == "fail2ban")
        failregex = re.search(r"failregex = (.*)", jail).group(1).replace("<HOST>", r"(?P<host>\S+)")
        self.assertEqual(re.search(failregex, scan(["/.env"])[0]).group("host"), "203.0.113.9")
        self.assertIsNone(re.search(failregex, calm(1)[0]))

    def test_hostile_path_never_reaches_a_rule(self):
        evil = '/.env";return 200;`id`$(id)'
        act = actions._probe_block([evil], None, "/var/log/nginx/access.log*", "combined")
        for tab in act["tabs"]:
            for bit in ("return 200", "`id`", "$(id)"):
                self.assertNotIn(bit, tab["code"])
        self.assertIn("https://example.com/.env", shlex.split(act["test"].split("   #")[0]))


class SilenceAndAlertTests(unittest.TestCase):
    def view(self, lines, qs=""):
        _, report, store = helpers.build_store(lines)
        self.addCleanup(store.close)
        return report, store.query(parse_query(qs))

    def test_nothing_shown_when_there_is_nothing(self):
        report, view = self.view(calm() + [helpers.clf("198.51.100.1", m, 3, path="/wp-login.php", status=200, vhost=SITE)
                                           for m in range(20)])
        self.assertIsNone(view["sensitive"]["probes"])
        self.assertIsNone(view["sensitive"]["bf"])
        self.assertIsNone(view["totals"]["latency"])
        self.assertEqual(len(view["kpis"]), 4)
        self.assertFalse({"probes", "latency"} & set(report))
        self.assertNotIn("sonde", render_cli(report))
        self.assertNotIn("latence", render_cli(report))
        self.assertFalse(any(a["id"] == "block-probes" for a in view["actions"]))

    def test_served_secret_is_critical_and_action_closes_it(self):
        report, view = self.view(calm() + scan(["/.env"], status=200))
        self.assertEqual(view["watch"]["rows"][0]["rule"], "leak")
        self.assertNotIn("/.env", json.dumps(view["causes"]))  # dit une fois, dans « À regarder », jamais deux
        self.assertEqual(view["actions"][0]["id"], "block-probes")
        self.assertRegex(render_cli(report), r"200 sur /\.env \(\d+×\), à vérifier")

    def test_short_bruteforce_seen_on_whole_window(self):
        lines = calm() + [helpers.clf("203.0.113.66", 20 + m, k, method="POST", path="/wp-login.php", status=200, vhost=SITE)
                          for m in range(3) for k in range(40)]
        _, view = self.view(lines)
        self.assertEqual(view["sensitive"]["bf"], {"ip": "203.0.113.66", "uri": "/wp-login.php", "n": 120, "per_min": 40.0})
        self.assertIn("brute-force /wp-login.php 40/min depuis 203.0.113.66", view["causes"][0]["cause"])
        self.assertEqual(view["actions"][0]["id"], "block-ip")
        limit = next(a for a in view["actions"] if a["id"] == "limit-uri")
        self.assertIn("rate=10r/m", limit["tabs"][1]["code"])

    def test_masked_export_hides_the_attacker_everywhere(self):
        lines = calm() + [helpers.clf(ip, 20 + m, k, method="POST", path="/wp-login.php", status=403, vhost=SITE)
                          for m in range(3) for k in range(40) for ip in ("203.0.113.66", "2001:db8:5:6::7")]
        report, view = self.view(lines)
        self.assertEqual(view["causes"][0]["filter"]["ip"], view["sensitive"]["bf"]["ip"])
        filtered = mask_view(view)
        for ip in ("203.0.113.66", "2001:db8:5:6::7"):
            self.assertNotIn(ip, json.dumps(filtered))
            self.assertNotIn(ip, render(report, nonce="n", export=True, view=view, mask_ip=True))
        self.assertEqual(filtered["totals"], view["totals"])

    def test_regular_api_token_refresh_is_not_bruteforce(self):
        lines = calm() + [helpers.clf("198.51.100.7", m, 5, method="POST", path="/api/auth/token", status=200, vhost=SITE)
                          for m in range(60)]
        self.assertIsNone(self.view(lines)[1]["sensitive"]["bf"])


class LatencyTests(unittest.TestCase):
    def times(self, tail):
        rec = parse_combined(helpers.clf("192.0.2.1", 1) + tail, "n")[0]
        return rec[RT:] if len(rec) > RT else None

    def test_nginx_extended_formats(self):
        for tail, want in ((' rt=0.123 uct="0.000" uht="0.010" urt="0.120"', (123, 120)), (" 0.123 0.120", (123, 120)),
                           (' "203.0.113.7" 0.250', (250, None)), (' rt=0.1 urt="0.004, 0.120"', (100, 124)),
                           (' rt=0.200 urt="-"', (200, None)), (' 7 "app@docker" "http://10.0.0.2:80" 45ms', (45, None)),
                           (' "rt=99999" rt=0.050', (50, None))):
            self.assertEqual(self.times(tail), want, tail)

    def test_standard_and_unrelated_tails_stay_untimed(self):
        for tail in ("", ' "-"', ' "192.168.100.200"', " 1797886885.914", ' "gzip" 2.41', " TLSv1.3 1234"):
            self.assertIsNone(self.times(tail), tail)
        self.assertEqual(detect([helpers.clf("192.0.2.1", 1) + " 0.010 0.009"]), "combined")

    def test_json_sources(self):
        base = {"remote_addr": "192.0.2.1", "time_iso8601": "2026-12-19T14:02:11+01:00", "request": "GET / HTTP/1.1",
                "status": 200}
        for extra, want in (({"request_time": "0.120", "upstream_response_time": "0.100"}, (120, 100)),
                            ({"request_time": 0.12}, (120, None)), ({"Duration": 45_000_000, "OriginDuration": 40_000_000},
                                                                   (45, 40)),
                            ({"request_time": "abc"}, None), ({"request_time": -1}, None), ({}, None)):
            rec = parse_json(json.dumps({**base, **extra}), "n")[0]
            self.assertEqual(rec[RT:] or None, want, extra)
        caddy = {"ts": 1797886885.1, "status": 200, "duration": 0.0123,
                 "request": {"remote_ip": "192.0.2.1", "method": "GET", "uri": "/", "host": "a.example.com"}}
        self.assertEqual(parse_json(json.dumps(caddy), "n")[0][RT], 12)

    def test_percentiles_within_a_bin(self):
        hist: dict = {}
        for ms in range(1, 1001):
            b = latency.bin_of(ms)
            hist[b] = hist.get(b, 0) + 1
        for q, exact in ((0.5, 500), (0.95, 950), (0.99, 990)):
            self.assertLess(abs(latency.quantile(hist, q) / exact - 1), 0.13)
        self.assertEqual([latency.fmt_ms(x) for x in (0, 12, 128, 1234, 12000)],
                         ["< 1 ms", "12\u00a0ms", "130\u00a0ms", "1,2\u00a0s", "12\u00a0s"])

    def test_latency_card_and_rollup_match_facts(self):
        lines = [line for m in range(60) for k, line in enumerate(
            helpers.clf(f"198.51.100.{k + 1}", m, k, path=f"/p/{k}", vhost=SITE)
            + (" rt=2.500 urt=\"2.400\"" if 40 <= m < 50 else " rt=0.080 urt=\"0.070\"") for k in range(20))]
        qs = "from={0}&to={1}"
        results = []
        for keep in (True, False):
            _, report, store = helpers.build_store(lines, keep_rollups=keep)
            self.addCleanup(store.close)
            t0 = report["series"]["t0"]
            results.append(store.query(parse_query(qs.format(t0 + 40 * 60, t0 + 50 * 60))))
        self.assertEqual(results[0]["totals"]["latency"], results[1]["totals"]["latency"])
        view = results[0]
        self.assertEqual(view["causes"], [])  # la lenteur est l'affaire du bloc « À regarder », pas d'une seconde alerte
        self.assertEqual(view["watch"]["total"], 0)  # médiane 80 ms, p95 2,5 s : sous les deux seuils
        self.assertEqual(view["kpis"][4]["id"], "latency")
        self.assertIn("p95 2,", view["kpis"][4]["value"])
        self.assertGreater(view["kpis"][4]["ratio"], 3)  # la hausse reste lisible au survol du chiffre
        self.assertRegex(view["kpis"][4]["sub"], r"backend 2,\d\u00a0s$")  # et le temps passé dans le backend, à l'écran
        self.assertIn("latence médiane", render_cli(report))

    def test_untimed_neighbour_does_not_dilute(self):
        timed = [parse_vhost_combined(x + " 0.100", "web1")[0] for x in calm(20)]
        plain = [parse_vhost_combined(x, "web2")[0] for x in calm(20)]
        report = analyze(timed + plain, sources=helpers.SOURCES, window={"last": None}, fmt="vhost_combined", tz=3600)
        self.assertEqual(report["latency"]["n"], len(timed))


class LogoTests(unittest.TestCase):
    def test_png_is_512_with_transparent_corners(self):
        with open(os.path.join(helpers.ROOT, "assets", "logo.png"), "rb") as fh:
            head = fh.read(33)
        self.assertEqual(head[:8], b"\x89PNG\r\n\x1a\n")
        self.assertEqual(struct.unpack(">IIBB", head[16:26]), (512, 512, 8, 6))  # 6 = RGBA

    def test_icon_and_favicon_on_both_screens(self):
        records = [parse_vhost_combined(x, "web1")[0] for x in calm(15)]
        report = analyze(records, sources=helpers.SOURCES, window={"last": None}, fmt="vhost_combined", tz=3600)
        for page in (render(report, nonce="n"), render(report, nonce="n", export=True), render_home(nonce="n", csrf="x")):
            self.assertIn(FAVICON, page)
            self.assertIn(f'<span class="brand">{LOGO_SVG}logpeek</span>', page)
        self.assertEqual(base64.b64decode(FAVICON.split("base64,")[1].split('"')[0]).decode(), LOGO_SVG)


if __name__ == "__main__":
    unittest.main()
