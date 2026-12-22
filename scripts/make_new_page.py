import os, sys, hashlib
W = r"C:\SecureAI\web"
SRC = os.path.join(W, "index.html")
DST = os.path.join(W, "index_new.html")
def md5(p):
    with open(p, "rb") as f: return hashlib.md5(f.read()).hexdigest()
if os.path.exists(DST):
    print("ALREADY PATCHED"); sys.exit(0)
before = md5(SRC)
with open(SRC, encoding="utf-8", newline="") as f: t = f.read()
H = "</head>"; B = "</body>"
if t.count(H) != 1 or t.count(B) != 1:
    print("ERROR: expected </head> and </body> once each, found", t.count(H), t.count(B)); sys.exit(1)
LINK = '<link rel="stylesheet" href="theme.css">'
SCR = '<script src="theme.js"></script>'
n = t.replace(H, LINK + H).replace(B, SCR + B)
for name in ("theme.css", "theme.js"):
    p = os.path.join(W, name)
    if not os.path.exists(p):
        with open(p, "w", encoding="utf-8", newline="") as f: f.write("/* SecureAI new look: empty for now */\n")
with open(DST, "w", encoding="utf-8", newline="") as f: f.write(n)
with open(DST, encoding="utf-8", newline="") as f: c = f.read()
ok = (c.count(LINK) == 1 and c.count(SCR) == 1 and c.count("\n") == t.count("\n") and len(c) == len(t) + len(LINK) + len(SCR) and md5(SRC) == before)
if ok: print("PATCH OK")
else:
    os.remove(DST); print("ERROR: self-test failed, new copy deleted, live page untouched"); sys.exit(1)
