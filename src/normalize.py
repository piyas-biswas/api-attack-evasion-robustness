import re
from urllib.parse import unquote_plus

def normalize(p, rounds=5):
    for _ in range(rounds):
        n = unquote_plus(p, encoding="latin-1")
        if n == p:
            break
        p = n
    p = re.sub(r"/\*.*?\*/", " ", p, flags=re.S)   # strip /* ... */ comments
    p = re.sub(r"\s+", " ", p)
    return p.lower().strip()

def normalize_all(texts):
    return [normalize(t) for t in texts]

if __name__ == "__main__":
    tests = [
        "GET /item id=1%27%20OR%201%3D1%20--",
        "GET /item id=1%2527%2520OR%25201%253D1",
        "GET /item Id=1/**/UnIoN/**/SeLeCt user",
        "GET /search q=blue+running+shoes",
    ]
    for t in tests:
        print(t, "->", normalize(t))