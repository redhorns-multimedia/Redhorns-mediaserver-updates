#!/usr/bin/env python3
"""Checks redhorns.pl and the installers. Any difference ends with an error, and GitHub mails the owner.

  python sprawdz.py            the site and the signed versions
  python sprawdz.py --pliki    also downloads every installer and counts its SHA-256
  python sprawdz.py --zapisz <folder>   writes strona.sha256 from the site's files (after each change of the site)
Needs only Python and openssl."""
import base64, hashlib, os, shutil, ssl, subprocess, sys, tempfile, time, urllib.error, urllib.parse, urllib.request

SITE = os.environ.get("SITE", "https://redhorns.pl/")
REPO = "redhorns-multimedia/Redhorns-mediaserver-updates"
KEY = "1i9lQDK6xu4P759u1B/kidQKZog5eIu4a4qoxtKVooNts0cWCUjqPSQlVeAqxvuQT9QPU4Xky2pAjpEqgM4Sww=="
HERE = os.path.dirname(os.path.abspath(__file__))
LIST = os.path.join(HERE, "strona.sha256")
bad = []
# Python on Windows takes certificates from the system's store and trips over expired ones there: use the list that comes with Git
CERTS = next((c for c in (r"C:\Program Files\Git\mingw64\ssl\certs\ca-bundle.crt", r"C:\Program Files\Git\mingw64\etc\ssl\certs\ca-bundle.crt", r"C:\Program Files\Git\usr\ssl\certs\ca-bundle.crt") if os.path.exists(c)), None) if os.name == "nt" else None
OPENSSL = shutil.which("openssl") or next((c for c in (r"C:\Program Files\Git\usr\bin\openssl.exe", r"C:\Program Files\Git\ucrt64\bin\openssl.exe", r"C:\Program Files\Git\mingw64\bin\openssl.exe") if os.path.exists(c)), "openssl")
TLS = ssl.create_default_context(cafile=CERTS)


def get(url, sink=None):
    req = urllib.request.Request(url, headers={"User-Agent": "site-check", "Cache-Control": "no-cache", "Accept-Encoding": "identity"})
    for turn in range(3):
        try:
            h, n, data = hashlib.sha256(), 0, b""
            with urllib.request.urlopen(req, timeout=60, context=TLS) as r:
                while chunk := r.read(1 << 20):
                    h.update(chunk); n += len(chunk)
                    if sink is None: data += chunk
            return h.hexdigest(), n, data
        except urllib.error.HTTPError as e:
            if e.code < 500 or turn == 2: raise
        except OSError:
            if turn == 2: raise
        time.sleep(5)


def say(ok, what):
    print(("OK    " if ok else "ERROR ") + what)
    if not ok: bad.append(what)


def number(b):
    b = b.lstrip(b"\0") or b"\0"
    if b[0] & 128: b = b"\0" + b
    return b"\x02" + bytes([len(b)]) + b


def signed(body, sig):
    rs = base64.b64decode(sig, validate=True)
    if len(rs) != 64: return False
    der = number(rs[:32]) + number(rs[32:])
    pub = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d03010703420004") + base64.b64decode(KEY)
    with tempfile.TemporaryDirectory() as d:
        for name, data in (("k", pub), ("s", b"\x30" + bytes([len(der)]) + der), ("b", body)):
            with open(os.path.join(d, name), "wb") as f: f.write(data)
        return subprocess.run([OPENSSL, "dgst", "-sha256", "-verify", "k", "-keyform", "DER", "-signature", "s", "b"], cwd=d, capture_output=True).returncode == 0


def site():
    for line in open(LIST, encoding="utf-8"):
        want, name = line.rstrip("\n").split("  ", 1)
        try: say(get(urllib.parse.urljoin(SITE, urllib.parse.quote(name)))[0] == want, "site: " + (name or "/"))
        except Exception as e: say(False, f"site: {name or '/'}: {e}")


def report():
    """The only program of the site: it answers, and its settings and counter are not served."""
    for name, code in (("report/report.php", 405), ("report/config.php", 403), ("report/counter.json", 403)):
        try: get(urllib.parse.urljoin(SITE, name)); got = 200
        except urllib.error.HTTPError as e: got = e.code
        except Exception as e: got = e
        say(got == code, f"reports: {name}: {got}")


def archive(files):
    try: text = get(f"https://raw.githubusercontent.com/{REPO}/main/archive.txt")[2].replace(b"\r\n", b"\n")
    except Exception as e: return say(False, f"archive: {e}")
    texts = [b"redhorns-update 1\n" + x for x in (b"\n" + text).split(b"\nredhorns-update 1\n")[1:]]
    say(len(texts) > 0, f"archive: {len(texts)} versions")
    for t in texts: check(t, None, files, "archive: ")


def version(platform, files):
    try: text = get(f"https://raw.githubusercontent.com/{REPO}/main/{platform}.txt")[2].replace(b"\r\n", b"\n")
    except urllib.error.HTTPError as e:
        if e.code == 404 and platform == "macos": return print(f"--    {platform}: not published")
        return say(False, f"{platform}: {e}")
    except Exception as e: return say(False, f"{platform}: {e}")
    check(text, platform, files)


def check(text, platform, files, where=""):
    name = where + (platform or "?")
    at = text.rfind(b"\nsignature=")
    try: ok = at > 0 and signed(text[:at + 1], text[at + 11:].strip())
    except Exception: ok = False
    if not ok: return say(False, f"{name}: signature")
    v = dict(l.split("=", 1) for l in text[:at + 1].decode().split("\nnotes:\n")[0].split("\n") if "=" in l)
    if platform: say(True, f"{name}: signature")
    else: name = f"{where}{v['platform']} {v['version']}"
    say((v["platform"] == platform if platform else v["platform"] in ("windows", "macos")) and v["url"].startswith(f"https://github.com/{REPO}/releases/download/"), f"{name}: {v['version']}, signature and address")
    if files:
        try: sha, n, _ = get(v["url"], sink=True); say(sha == v["sha256"] and n == int(v["size"]), f"{name}: file {n} bytes, {sha}")
        except Exception as e: say(False, f"{name}: file: {e}")


if "--zapisz" in sys.argv:
    root = sys.argv[sys.argv.index("--zapisz") + 1]
    rows = []
    for d, _, names in os.walk(root):
        for n in names:
            rel = os.path.relpath(os.path.join(d, n), root).replace("\\", "/")
            if n.startswith(".") or n.endswith(".php"): continue   # programs answer, their text cannot be compared
            sha = hashlib.sha256(open(os.path.join(d, n), "rb").read()).hexdigest()
            rows.append((rel, sha))
            if n == "index.html": rows.append((rel[:-10], sha))
    with open(LIST, "w", encoding="utf-8", newline="\n") as f: f.writelines(f"{s}  {r}\n" for r, s in sorted(rows))
    print(len(rows), "entries"); sys.exit()
site()
report()
for p in ("windows", "macos", "manual-en", "manual-pl"): version(p, "--pliki" in sys.argv)
archive("--pliki" in sys.argv)
if bad: sys.exit(f"{len(bad)} problem(s)")
