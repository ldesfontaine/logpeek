import gzip
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tests", "fixtures"))

UA = "Mozilla/5.0 (X11; Linux x86_64)"


def clf(ip, minute, second=0, method="GET", path="/", status=200, ua=UA, vhost=None, day=19, hour=14):
    when = f"{day:02d}/Dec/2026:{hour:02d}:{minute:02d}:{second:02d} +0100"
    prefix = f"{vhost}:443 " if vhost else ""
    return f'{prefix}{ip} - - [{when}] "{method} {path} HTTP/1.1" {status} 512 "-" "{ua}"'


def write(path, lines, gz=False):
    data = ("\n".join(lines) + "\n").encode()
    if gz:
        with gzip.open(path, "wb") as fh:
            fh.write(data)
    else:
        with open(path, "wb") as fh:
            fh.write(data)
    return path


def spike_lines(vhost=None):
    """60 min calmes (10 req/min) puis 5 min d'attaque d'une IP sur wp-login + 502 sur api."""
    lines = []
    for hour, minute in [(13, m) for m in range(60)] + [(14, m) for m in range(10)]:
        for k in range(10):
            lines.append(clf(f"198.51.100.{k + 1}", minute, k, path=f"/page/{k}", vhost=vhost and "www.example.com",
                             hour=hour))
        if hour == 14 and 3 <= minute < 8:
            for k in range(120):
                lines.append(clf("203.0.113.66", minute, k % 60, method="POST", path="/wp-login.php",
                                 ua="python-requests/2.31.0", vhost=vhost and "blog.example.com", hour=hour))
            for k in range(30):
                lines.append(clf(f"192.0.2.{k + 1}", minute, k, path="/v1/orders", status=502,
                                 vhost=vhost and "api.example.com", hour=hour))
    return lines
