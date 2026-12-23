"""Exécute une opération de logpeek en agissant juste avant la N-ième opération disque (voir ``update_lab.Driver``)."""

import os
import resource
import signal
import sys

sys.path.insert(0, os.environ["LAB_TOOL"])
from logpeek import layout, uninstall, update  # noqa: E402

# Un shell non interactif fait ignorer Ctrl-C à ses tâches de fond : l'essai part d'un état connu.
signal.signal(signal.SIGINT, signal.SIG_IGN if os.environ.get("LAB_IGNORED") else signal.default_int_handler)
AT, SIG = int(os.environ["LAB_AT"]), os.environ["LAB_SIG"]
OPS = {"os.rename", "os.mkdir", "os.remove", "os.rmdir", "os.symlink", "os.chmod", "os.listdir", "fcntl.flock", "subprocess.Popen"}
events = 0


def fake_fetch(url, **_options):
    if "info/refs" in url:
        line = b"b" * 40 + b" refs/heads/main\n"
        return b"%04x" % (len(line) + 4) + line + b"0000"
    if "/compare/" in url:
        return b'{"status": "%s"}' % os.environ["LAB_RELATION"].encode()
    with open(os.environ["LAB_ARCHIVE"], "rb") as fh:
        return fh.read()


def hook(event, args):
    global events
    if event not in OPS and not (event == "open" and isinstance(args[2], int) and args[2] & os.O_ACCMODE):
        return
    events += 1
    if events != AT and not (os.environ.get("LAB_REPEAT") and 0 < AT < events):
        return
    detail = f"{event} {args[0] if args else ''}"[:160].replace("\n", " ")
    if SIG == "PAUSE":
        print("PAUSE", detail, file=sys.stderr, flush=True)
        sys.stdin.readline()
        return
    print("AT", detail, file=sys.stderr, flush=True)
    os.kill(os.getpid(), getattr(signal, SIG))


update.fetch_bytes = fake_fetch
if float(os.environ["LAB_TOTAL"]):
    layout.TOTAL_SECONDS = float(os.environ["LAB_TOTAL"])
call = os.environ["LAB_CALL"]
sys.addaudithook(hook)
if call == "update":
    code = update.run(sys.argv[1:])
elif call == "uninstall":
    code = uninstall.main(["uninstall", "--yes"])
else:  # dossier source : ce que lance install.sh
    code = layout.install(call, os.environ["LOGPEEK_PREFIX"])
print("EVENTS", events, file=sys.stderr)
print("RSS", resource.getrusage(resource.RUSAGE_SELF).ru_maxrss // 1024, file=sys.stderr, flush=True)
sys.exit(code)
