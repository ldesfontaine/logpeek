"""Formats : ``vhost_node`` et ses cas limites, détection par échantillon, secours, motifs de rejet. Données fictives."""

import itertools
import os
import tempfile
import time
import unittest

import helpers  # chemins de tests/fixtures compris
import gen_vhost_node as gen
from logpeek import formats
from logpeek.formats import (combined, detect, parse_combined, parse_json, parse_vhost_node, parse_secours,
                             parse_vhost_combined, reasons, why)
from logpeek.parser import NO_STATUS, NO_VALUE, RT, SIZE, UT, compile_custom, parse_clf_time
from logpeek.sources import LoadOptions, load_source, parse_source

EXAMPLE = ('front-1 www.example.com - 203.0.113.10 - "example.com"- [22/Dec/2026:08:18:06 +0100] '
           '"GET /contact/?a=1 HTTP/1.1" StatusCode:200 7356 "serve_time: 609477" "https://www.example.com/" '
           '"Mozilla/5.0 (compatible; bingbot/2.0)"')


def read(line):
    parsed = parse_vhost_node(line, "dossier")
    return parsed and parsed[0]


# utilisateur authentifié, collé au host : les trois formes, avec ou sans espace, puis des noms choisis pour piéger la lecture
USERS = ("- ", "-", '"" ', '""', "alice ", "alice", "jean dupont ", "jean  dupont", r'al\"ice ', r"al\\ice ", "al[ice ", "[] ",
         "203.0.113.77 ", r'x [01/Jan/2020:00:00:00 +0000] \"GET /faux HTTP/1.1\" StatusCode:500 ', "é\u00a0ü ")


class VhostNodeTests(unittest.TestCase):
    def test_every_field_of_the_example(self):
        rec, tz = parse_vhost_node(EXAMPLE, "dossier")
        self.assertEqual(rec[0], parse_clf_time("22/Dec/2026:08:18:06 +0100")[0])
        self.assertEqual(rec[1:8], ("front-1", "www.example.com", "203.0.113.10", "GET", "/contact/?a=*", 200,
                                    "Mozilla/5.0 (compatible; bingbot/2.0)"))
        self.assertEqual((rec[RT], rec[UT], tz), (609, None, 3600))  # 609 477 µs → 609 ms
        self.assertNotIn("example.com", [f for f in rec if f != "www.example.com"])  # host demandé non conservé

    def test_microseconds_are_rounded_to_milliseconds(self):
        for micros, ms in (("0", 0), ("499", 0), ("500", 1), ("1499", 1), ("2000000", 2000)):
            self.assertEqual(read(gen.line(micros=micros))[RT], ms, micros)
        self.assertEqual(len(read(gen.line(micros="-"))), 9)  # durée absente : aucun champ, pas un zéro

    def test_size_is_read_for_ambiguous_names_only(self):
        """Lue dans chaque format qui la porte, gardée pour un fichier au nom ambigu servi. Absente, elle n'est ni 0 ni devinée."""
        clf = '203.0.113.9 - - [21/Dec/2026:00:00:00 +0100] "{m} {p} HTTP/1.1" {s} {z} "-" "x"'
        js = '{{"remote_addr": "203.0.113.9", "time_iso8601": "2026-12-21T00:00:00+01:00", "status": {s}, "request": "{m} {p} HTTP/1.1", "%s": {q}}}'
        node = lambda **k: gen.line(request=f"{k['m']} {k['p']} HTTP/1.1", status=str(k["s"]), size=k["z"], micros="-")  # noqa: E731
        custom = compile_custom(r'^(?P<ip>\S+) - - \[(?P<time>[^]]+)\] "(?P<request>[^"]*)" (?P<status>\d+) (?P<size>\S+)')
        readers = [(parse_vhost_node, node), (parse_combined, clf.format), (parse_vhost_combined, ("a.example.com:443 " + clf).format), (custom, clf.format),
                   *((parse_json, (js % key).format) for key in ("body_bytes_sent", "bytes_sent", "DownstreamContentSize", "size"))]
        for parse, write in readers:
            def got(p="/fr.key", s=200, z="1704", m="GET"):
                rec = parse(write(p=p, s=s, z=z, q="null" if z == "-" else z, m=m), "n")[0]
                return rec[SIZE] if len(rec) > SIZE else None
            self.assertEqual([got(), got(z="0"), got(z="-"), got(z="2456789"), got(s=206), got(s=206, z="2456789"), got(s=404), got(s=304), got(m="HEAD"), got(p="/"), got(p="/.env"), got(p="/a.pub")],
                             [1704, 0, None, 2456789, None, 2456789] + [None] * 6)
        self.assertEqual(len(parse_combined(clf.format(m="GET", p="/", s=200, z=5), "n")[0]), 9)  # requête ordinaire : enregistrement inchangé
        rec = read(gen.line(request="GET /fr.key HTTP/1.1", size="1704"))
        self.assertEqual((rec[RT], rec[SIZE]), (609, 1704))  # avec la durée
        odd = parse_secours('[21/Dec/2026:00:00:00 +0100] 203.0.113.9 "GET /fr.key HTTP/1.1" 200 1704', "n")[0]
        self.assertEqual(len(odd), 9)  # format inconnu : un nombre n'est pas une taille

    def test_size_limits(self):
        """Un 206 d'exactement ``KEY_MAX_BYTES`` ne prouve rien ; à partir de 10¹⁵ octets, la taille est aberrante."""
        def got(status, size):
            rec = read(gen.line(request="GET /fr.key HTTP/1.1", status=status, size=str(size)))
            return rec[SIZE] if len(rec) > SIZE else None
        self.assertEqual([got("206", 100_000), got("206", 100_001)], [None, 100_001])
        self.assertEqual([got("200", 10 ** 15 - 1), got("200", 10 ** 15)], [10 ** 15 - 1, None])

    def test_ipv6_and_unreadable_ip(self):
        self.assertEqual(read(gen.line(ip="2001:db8::7"))[3], "2001:db8::7")
        self.assertEqual(read(gen.line(ip="2001:DB8:0:0::7"))[3], "2001:db8::7")
        self.assertEqual(read(gen.line(ip="999.1.1.1"))[3], NO_VALUE)

    def test_dash_after_host(self):
        for glue in ('"- [', '" - [', '" [', '"-['):
            self.assertIsNotNone(read(EXAMPLE.replace('"- [', glue)), glue)

    def test_authenticated_user_in_every_form_is_read_then_forgotten(self):
        want = read(gen.line())
        for user in USERS:
            self.assertEqual(read(gen.line(user=user)), want, user)  # même enregistrement : rien du nom n'y reste
        self.assertEqual(detect([gen.line(user=u) for u in USERS]), "vhost_node")

    def test_user_field_never_hides_a_broken_line(self):
        for user in ('"', '"alice', 'alice" ', '"""" '):  # guillemet nu : ligne ambiguë, refusée
            self.assertIsNone(read(gen.line(user=user)), user)
        for user in USERS:
            whole = gen.line(user=user)
            self.assertIsNone(read(whole.replace(gen.stamp(gen.T0), "")), user)  # sans date
            self.assertIsNone(read(whole[:-1]), user)  # coupée
            self.assertIsNone(read(whole.replace("StatusCode:200", "StatusCode:")), user)

    def test_missing_values(self):
        rec = read(gen.line(status="-", size="-", referer="-", ua="-"))
        self.assertEqual((rec[6], rec[7]), (NO_STATUS, "-"))
        rec = read(gen.line(site="-"))
        self.assertEqual(rec[2], NO_VALUE)

    def test_empty_or_malformed_request(self):
        for request in ("", "-", r"\x16\x03\x01\x02", "n'importe quoi"):
            rec = read(gen.line(request=request, status="400"))
            self.assertEqual((rec[4], rec[6]), ("-", 400), request)

    def test_escaped_quotes_everywhere(self):
        rec = read(gen.line(request=r'GET /a\"b?x=\"1\" HTTP/1.1', referer=r'https://www.example.com/\"', ua=r'x \"y\" \\'))
        self.assertEqual((rec[4], rec[6], rec[7]), ("GET", 200, r'x \"y\" \\'))
        self.assertTrue(rec[5].startswith(r'/a\"b'))
        # un visiteur ne peut pas faire passer son User-Agent pour un autre champ
        rec = read(gen.line(ua=r'\" StatusCode:500 1 \"serve_time: 9\"'))
        self.assertEqual((rec[6], rec[RT]), (200, 609))

    def test_control_characters_are_neutralised(self):
        rec = read(gen.line(ua="x\x1b[31m\u202ey", site="\x1b[2Jwww.example.com"))
        self.assertTrue(all(f.isprintable() for f in rec if isinstance(f, str)))

    def test_broken_lines_are_refused(self):
        for cut in (20, 60, 90, 130, 170, len(EXAMPLE) - 1):
            try:
                self.assertIsNone(read(EXAMPLE[:cut]), cut)
            except ValueError:
                pass
        with self.assertRaises(ValueError):
            read(EXAMPLE.replace("22/Dec", "22/Foo"))


class DetectionTests(unittest.TestCase):
    CLF = [helpers.clf("192.0.2.1", m) for m in range(50)]
    VHOST = [helpers.clf("192.0.2.1", m, vhost="a.example.com") for m in range(50)]
    JSON = ['{"remote_addr":"192.0.2.1","time_local":"19/Dec/2026:14:02:11 +0100","request":"GET / HTTP/1.1","status":200}'] * 50
    VHOST_NODE = list(itertools.islice(gen.lines(), 50))

    def test_each_format_is_recognised_and_only_by_itself(self):
        samples = {"combined": self.CLF, "vhost_combined": self.VHOST, "json": self.JSON, "vhost_node": self.VHOST_NODE}
        self.assertEqual(set(samples), {f.name for f in formats.KNOWN})
        for name, lines in samples.items():
            self.assertEqual(detect(lines), name)
            for other in formats.KNOWN:
                self.assertEqual(other.parse(lines[0], "") is not None, other.name == name, (name, other.name))

    def test_majority_wins_over_the_first_line(self):
        self.assertEqual(detect(["", "bruit"] + self.CLF[:3] + self.VHOST_NODE), "vhost_node")
        self.assertEqual(detect(["bruit"] * 60 + self.VHOST_NODE[:20]), "vhost_node")  # surtout du bruit : un format connu suffit
        self.assertIsNone(detect(["bonjour", "", "tout le monde"]))
        self.assertIsNone(detect([]))

    def test_fallback_never_replaces_a_fitting_format(self):
        odd = 'x [21/Dec/2026:08:00:00 +0100] "GET / HTTP/1.1" 200'
        self.assertEqual(detect(self.VHOST_NODE[:30] + [odd] * 20), "vhost_node")
        self.assertEqual(detect(self.VHOST_NODE[:2] + [odd] * 40), "secours")


class FallbackTests(unittest.TestCase):
    def parse(self, line):
        parsed = parse_secours(line, "n")
        return parsed and parsed[0]

    def test_fields_found_by_shape(self):
        rec = self.parse('edge7 pid=4242 [21/Dec/2026:08:00:00 +0100] client=203.0.113.7:51234 "POST /a/12?x=1 HTTP/2" status=503 0.120')
        self.assertEqual(rec[1:9][:7], ("n", NO_VALUE, "203.0.113.7", "POST", "/a/{n}?x=*", 503, NO_VALUE))
        self.assertEqual(len(rec), 9)  # « 0.120 » : unité inconnue, jamais lue comme une durée
        rec = self.parse('[2026-12-21T08:00:00Z] 2001:db8::1 "GET / HTTP/1.1" 304 1500')
        self.assertEqual((rec[3], rec[6]), ("2001:db8::1", 304))

    def test_date_request_and_code_are_required(self):
        whole = '192.0.2.1 [21/Dec/2026:08:00:00 +0100] "GET / HTTP/1.1" 200 5'
        self.assertIsNotNone(self.parse(whole))
        for broken in (whole.replace("[21/Dec/2026:08:00:00 +0100]", ""), whole.replace("21/Dec", "xx/Dec"),
                       whole.replace('"GET / HTTP/1.1"', '"BONJOUR /"'), whole.replace(" 200 5", " 5"), whole.replace("200", "700"),
                       '192.0.2.1 200 [21/Dec/2026:08:00:00 +0100] "GET / HTTP/1.1"'):
            self.assertIsNone(self.parse(broken), broken)

    def test_uncertain_values_stay_empty(self):
        rec = self.parse('10.0.0.1 203.0.113.7 [21/Dec/2026:08:00:00 +0100] "GET / HTTP/1.1" 200 5')
        self.assertEqual(rec[3], NO_VALUE)  # deux IP possibles : aucune n'est choisie
        self.assertIsNone(self.parse('x [21/Dec/2026:08:00:00 +0100] "GET / HTTP/1.1" t=9 200 404'))  # deux codes possibles
        rec = self.parse('x [21/Dec/2026:08:00:00 +0100] "GET / HTTP/1.1" 7356 200')
        self.assertEqual(rec[6], 200)

    def test_quoted_text_of_the_visitor_is_never_a_field(self):
        rec = self.parse('192.0.2.1 [21/Dec/2026:08:00:00 +0100] "GET / HTTP/1.1" 200 5 '
                         r'"203.0.113.9 [01/Jan/2020:00:00:00 +0000] status=500" "GET /faux HTTP/1.1"')
        self.assertEqual((rec[3], rec[5], rec[6]), ("192.0.2.1", "/", 200))
        self.assertEqual(rec[0], parse_clf_time("21/Dec/2026:08:00:00 +0100")[0])


class ReasonTests(unittest.TestCase):
    def test_reasons_are_constant_and_explain(self):
        whole = gen.line()
        for line, reason in ((None, reasons.TOO_LONG), ('{"a":', reasons.JSON), (whole[:-9], reasons.QUOTES),
                             ("bonjour", reasons.NO_DATE), (whole.replace("/Dec/", "/Foo/"), reasons.BAD_DATE),
                             ("[21/Dec/2026:08:00:00 +0100] rien", reasons.NO_REQUEST),
                             ('[21/Dec/2026:08:00:00 +0100] "GET / HTTP/1.1" ok', reasons.NO_CODE),
                             (whole.replace("serve_time", "duree"), reasons.ORDER)):
            self.assertEqual(why(line), reason, line)

    def test_no_pattern_blows_up_on_hostile_lines(self):
        """64 Kio (longueur maximale d'une ligne) : un retour arrière, même quadratique, prendrait des minutes."""
        n = 65_000
        head = 'n s - 192.0.2.1 - "h"- [21/Dec/2026:08:00:00 +0100] '
        hostile = ['"' + '\\"' * (n // 2), '\\"' * (n // 2), '"' * n, "\\" * n, "[" * n, "[a" * (n // 2), "a " * (n // 2), " " * n,
                   head + '"' + "\\" * n, head + '"GET ' + '\\"' * (n // 2), "status" * (n // 6), "1.1.1.1 " * (n // 8), "::" * (n // 2),
                   'n s - 192.0.2.1 - "h"' + "[" * n, 'n s - 192.0.2.1 - "h"' + "[a] " * (n // 4), 'n s - 192.0.2.1 - "h"' + "a " * (n // 2),
                   'n s - 192.0.2.1 - "h"' + '\\"[' * (n // 3), 'n s - 192.0.2.1 - "h"' + '""' * (n // 2),
                   '"GET /' + "a" * n, "200 " * (n // 4), head + '"GET / HTTP/1.1" StatusCode:' + "2" * n]
        for line in hostile:
            for fmt in (*formats.KNOWN, formats.FALLBACK, None):
                began = time.perf_counter()
                try:
                    fmt.parse(line, "n") if fmt else why(line)
                except (ValueError, IndexError):
                    pass
                self.assertLess(time.perf_counter() - began, 1, (fmt and fmt.name, line[:60]))


class FileTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = self.tmp.name

    def load(self, **options):
        return load_source(parse_source(self.dir), LoadOptions(**options))

    def write(self, name, lines, gz=False):
        return helpers.write(os.path.join(self.dir, name), lines, gz=gz)

    def test_folder_of_four_nodes_is_read_entirely(self):
        """``node1.log`` à ``node4.log`` : reconnus sans ``--glob``, tous lus même si le premier dépasse 24 h."""
        for k in range(1, 5):
            self.write(f"node{k}.log", [gen.line(node=f"front-{k}", ts=gen.T0 + h * 3600) for h in range(72)])
        self.write("error.log", ["[Mon Dec 21 08:00:00 2026] [error] rien"])
        records, report = self.load(last=86400)
        self.assertEqual([(f["name"], f["parsed"], f["format"]) for f in report.files],
                         [(f"node{k}.log", 72, "vhost_node") for k in range(1, 5)])
        self.assertEqual({r[1] for r in records}, {f"front-{k}" for k in range(1, 5)})
        self.assertEqual([f["nodes"] for f in report.files], [[f"front-{k}"] for k in range(1, 5)])

    def test_old_rotations_are_still_skipped_node_by_node(self):
        for k in (1, 2):
            self.write(f"node{k}.log", [gen.line(ts=gen.T0 + 86400 * 2 + h * 3600) for h in range(30)])
            self.write(f"node{k}.log.1", [gen.line(ts=gen.T0 + 86400 + h * 3600) for h in range(24)])
        _, report = self.load(last=86400)
        self.assertEqual({f["name"]: bool(f.get("unread")) for f in report.files},
                         {"node1.log": False, "node2.log": False, "node1.log.1": True, "node2.log.1": True})

    def test_usual_names_and_chosen_glob_keep_their_rule(self):
        self.write("access.log", DetectionTests.CLF)
        self.write("node1.log", DetectionTests.VHOST_NODE)
        self.assertEqual([f["name"] for f in self.load(last=None)[1].files], ["access.log"])
        self.assertIn("aucun fichier", self.load(last=None, glob="rien*.log")[1].error)

    def test_format_is_chosen_file_by_file(self):
        self.write("a.access.log", DetectionTests.CLF)
        self.write("b.access.log.gz", DetectionTests.VHOST_NODE, gz=True)
        self.write("c.access.log", DetectionTests.VHOST)
        self.write("d.access.log", DetectionTests.JSON)
        _, report = self.load(last=None)
        self.assertEqual({f["name"][0]: (f["format"], f["parsed"]) for f in report.files},
                         {"a": ("combined", 50), "b": ("vhost_node", 50), "c": ("vhost_combined", 50), "d": ("json", 50)})

    def test_broken_lines_never_block_the_file(self):
        good = DetectionTests.VHOST_NODE
        self.write("access.log", ["bruit"] * 450 + good[:20] + [EXAMPLE[:-5], "", "x" * 70_000, "   "] + good[20:])
        records, report = self.load(last=None)
        stats = report.files[0]
        self.assertEqual((len(records), stats["format"]), (50, "vhost_node"))
        self.assertEqual((stats["lines"], stats["parsed"], stats["skipped"], stats["blank"]), (504, 50, 452, 2))
        self.assertEqual(stats["reasons"], {reasons.NO_DATE: 450, reasons.QUOTES: 1, reasons.TOO_LONG: 1})
        self.assertEqual(sum(stats["reasons"].values()), stats["skipped"])

    def test_unknown_file_counts_everything_and_keeps_the_first_line_apart(self):
        self.write("access.log", ["", "premier \x1b[31mrefus"] + ["bruit"] * 500)
        _, report = self.load(last=None)
        stats = report.files[0]
        self.assertEqual((stats["format"], stats["lines"], stats["skipped"], stats["blank"]), (formats.UNKNOWN, 502, 501, 1))
        self.assertEqual(report.refused, "premier \ufffd[31mrefus")
        self.assertNotIn("refused", stats)  # jamais dans les statistiques, donc jamais dans --json ni l'export


class NonRegressionTests(unittest.TestCase):
    def test_known_formats_still_give_the_same_records(self):
        clf = helpers.clf("203.0.113.5", 2, 11, "POST", "/a/12?b=1", 401)
        base = (parse_clf_time("19/Dec/2026:14:02:11 +0100")[0], "n")
        rest = ("203.0.113.5", "POST", "/a/{n}?b=*", 401, helpers.UA)
        self.assertEqual(parse_combined(clf, "n")[0][:8], (*base, NO_VALUE, *rest))
        self.assertEqual(parse_vhost_combined("s.example.com:443 " + clf, "n")[0][:8], (*base, "s.example.com", *rest))
        self.assertIsNone(parse_json(clf, "n"))
        self.assertIs(formats.get("custom"), combined.FORMAT)  # --format garde les colonnes de combined


if __name__ == "__main__":
    unittest.main()
