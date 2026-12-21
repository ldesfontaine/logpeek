"""Pilote Chromium minimal en stdlib : protocole DevTools par tube (``--remote-debugging-pipe``), sans dépendance."""

import base64
import glob
import json
import os
import select
import shutil
import signal
import subprocess
import tempfile
import time

KEYS = {"Tab": 9, "Enter": 13, "Escape": 27, "ArrowUp": 38, "ArrowDown": 40}


def find_chrome():
    """``LOGPEEK_CHROME``, puis le PATH, puis le cache de Playwright."""
    names = ("chrome-headless-shell", "chromium", "chromium-browser", "google-chrome", "google-chrome-stable")
    cached = sorted(glob.glob(os.path.expanduser("~/.cache/ms-playwright/chromium*/*/chrome-headless-shell"))
                    + glob.glob(os.path.expanduser("~/.cache/ms-playwright/chromium-*/*/chrome")), reverse=True)
    for path in (os.environ.get("LOGPEEK_CHROME"), *(shutil.which(n) for n in names), *cached):
        if path and os.access(path, os.X_OK):
            return path
    return None


class BrowserError(RuntimeError):
    pass


class Browser:
    def __init__(self, width=1280, height=800):
        chrome = find_chrome()
        if not chrome:
            raise BrowserError("Chromium introuvable")
        self.profile = tempfile.mkdtemp(prefix="logpeek-e2e-")
        to_r, self._w = os.pipe()
        self._r, from_w = os.pipe()
        args = ["--headless", "--remote-debugging-pipe", "--no-sandbox", "--disable-gpu", "--hide-scrollbars",
                "--no-first-run", "--disable-background-networking", "--lang=fr-FR", f"--user-data-dir={self.profile}",
                f"--window-size={width},{height}", "about:blank"]
        # Chromium lit les commandes sur le descripteur 3 et répond sur le 4
        self.proc = subprocess.Popen(["/bin/bash", "-c", f'exec "$0" "$@" 3<&{to_r} 4>&{from_w}', chrome, *args],
                                     pass_fds=(to_r, from_w), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                     stderr=subprocess.DEVNULL, start_new_session=True)
        os.close(to_r)
        os.close(from_w)
        self._buffer, self._id, self.session = b"", 0, None
        self.errors, self.requests = [], []
        try:
            target = self.call("Target.createTarget", url="about:blank")["targetId"]
            self.session = self.call("Target.attachToTarget", targetId=target, flatten=True)["sessionId"]
            for domain in ("Page", "Runtime", "Log", "Network"):
                self.call(domain + ".enable")
            self.resize(width, height)
        except Exception:
            self.close()
            raise

    def close(self):
        try:
            os.killpg(self.proc.pid, signal.SIGKILL)  # Chromium et ses processus enfants
        except ProcessLookupError:
            pass
        self.proc.wait()
        for fd in (self._w, self._r):
            os.close(fd)
        for _ in range(50):  # un enfant peut encore écrire quelques millisecondes
            shutil.rmtree(self.profile, ignore_errors=True)
            if not os.path.exists(self.profile):
                break
            time.sleep(0.05)

    # ---------------------------------------------------------------- protocole

    def _read(self, timeout):
        end = time.monotonic() + timeout
        while b"\0" not in self._buffer:
            left = end - time.monotonic()
            if left <= 0 or not select.select([self._r], [], [], left)[0]:
                raise BrowserError("Chromium ne répond pas")
            chunk = os.read(self._r, 1 << 20)
            if not chunk:
                raise BrowserError("Chromium ne démarre pas (bibliothèques système manquantes ?)")
            self._buffer += chunk
        raw, _, self._buffer = self._buffer.partition(b"\0")
        message = json.loads(raw)
        method, params = message.get("method"), message.get("params", {})
        if method == "Runtime.exceptionThrown":
            details = params["exceptionDetails"]
            self.errors.append(details.get("exception", {}).get("description") or details["text"])
        elif method == "Log.entryAdded" and params["entry"]["level"] == "error":
            self.errors.append(params["entry"]["text"] + " " + params["entry"].get("url", ""))
        elif method == "Runtime.consoleAPICalled" and params["type"] == "error":
            self.errors.append("console.error " + json.dumps(params["args"])[:300])
        elif method == "Network.requestWillBeSent":
            self.requests.append(params["request"]["url"])
        return message

    def call(self, method, **params):
        self._id += 1
        message = {"id": self._id, "method": method, "params": params}
        if self.session:
            message["sessionId"] = self.session
        os.write(self._w, json.dumps(message).encode() + b"\0")
        while True:
            answer = self._read(20)
            if answer.get("id") == self._id:
                if "error" in answer:
                    raise BrowserError(f"{method} : {answer['error']}")
                return answer["result"]

    # ---------------------------------------------------------------- gestes

    def resize(self, width, height):
        self.call("Emulation.setDeviceMetricsOverride", width=width, height=height, deviceScaleFactor=1, mobile=False)

    def goto(self, url):
        self.call("Page.navigate", url=url)
        self.wait(f"location.href.startsWith({json.dumps(url)}) && document.readyState === 'complete'")

    def js(self, expression):
        result = self.call("Runtime.evaluate", expression=expression, returnByValue=True, awaitPromise=True)
        if "exceptionDetails" in result:
            raise BrowserError(f"{expression[:200]} : {result['exceptionDetails']}")
        return result["result"].get("value")

    def wait(self, expression, timeout=15):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            try:
                value = self.js(f"!!({expression})")
            except BrowserError:  # page en cours de navigation
                value = None
            if value:
                return
            time.sleep(0.03)
        raise AssertionError(f"jamais vrai : {expression}")

    def text(self, value):
        self.call("Input.insertText", text=value)

    def key(self, name, modifiers=0):
        code = KEYS.get(name) or ord(name.upper())
        base = {"key": name, "code": name if name in KEYS else f"Key{name.upper()}", "windowsVirtualKeyCode": code,
                "modifiers": modifiers}
        text = {"Enter": "\r"}.get(name, name if len(name) == 1 else "")
        self.call("Input.dispatchKeyEvent", type="keyDown" if text else "rawKeyDown", text=text, **base)
        self.call("Input.dispatchKeyEvent", type="keyUp", **base)

    def click(self, element):
        """Vrai clic souris au centre de l'élément (expression JS), qui doit y être réellement atteignable."""
        box = self.js(f"""(() => {{ const e = {element}; if (!e) return null; e.scrollIntoView({{block: "nearest"}});
            const r = e.getBoundingClientRect(), x = r.x + r.width / 2, y = r.y + r.height / 2;
            const top = document.elementFromPoint(x, y);
            return {{x, y, hit: !!top && (e.contains(top) || top.contains(e))}}; }})()""")
        if not box or not box["hit"]:
            raise AssertionError(f"inaccessible à la souris : {element} {box}")
        for kind in ("mouseMoved", "mousePressed", "mouseReleased"):
            self.call("Input.dispatchMouseEvent", type=kind, x=box["x"], y=box["y"], button="left",
                      clickCount=0 if kind == "mouseMoved" else 1)

    def screenshot(self, path):
        data = self.call("Page.captureScreenshot", format="png")["data"]
        with open(path, "wb") as fh:
            fh.write(base64.b64decode(data))
