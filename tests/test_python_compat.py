"""Python 3.10 et 3.11 sont annoncés : une f-string à la syntaxe 3.12 y empêche logpeek de démarrer."""

import sys
import tokenize
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def new_style_fstrings(path: Path) -> list[int]:
    """Lignes où une expression de f-string réutilise le guillemet englobant ou contient ``\\`` (PEP 701)."""
    found, opened = [], []
    with tokenize.open(path) as source:
        for token in tokenize.generate_tokens(source.readline):
            if token.type == tokenize.FSTRING_START:
                quote = token.string.lstrip("rRfFbB")
                if any(quote[0] == outer[0] and len(outer) == 1 for outer in opened):
                    found.append(token.start[0])
                opened.append(quote)
            elif token.type == tokenize.FSTRING_END:
                opened.pop()
            elif token.type == tokenize.STRING and opened:
                if any(outer in token.string for outer in opened) or "\\" in token.string:
                    found.append(token.start[0])
    return found


class Python310Tests(unittest.TestCase):
    @unittest.skipUnless(sys.version_info >= (3, 12), "sous 3.10 et 3.11, l'import de logpeek suffit")
    def test_no_fstring_needs_python_312(self):
        for path in sorted([*ROOT.glob("logpeek/**/*.py"), *ROOT.glob("tests/*.py")]):
            with self.subTest(path.name):
                self.assertEqual(new_style_fstrings(path), [])


if __name__ == "__main__":
    unittest.main()
