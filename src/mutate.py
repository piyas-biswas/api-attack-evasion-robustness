import re
from urllib.parse import unquote_plus, quote, quote_plus
from patterns import SQLI_PATTERN, XSS_PATTERN

ENC = "latin-1"   # CSIC uses latin-1 bytes (%F1 = n with tilde)
PATTERNS = {"sqli": re.compile(SQLI_PATTERN, re.S | re.I),
            "xss": re.compile(XSS_PATTERN, re.S | re.I)}
# for XSS, only randomize case where HTML/CSS is case-insensitive (not JS names like alert)
XSS_CASE_TARGETS = re.compile(r"</?[a-z]+|javascript|\bstyle\b|\bon[a-z]+(?==)", re.I)

TECHNIQUES = {
    "plain": ("sqli", "xss"),        # control: re-serialize with no disguise
    "case": ("sqli", "xss"),
    "urlenc": ("sqli", "xss"),
    "dblenc": ("sqli", "xss"),
    "sqlcomment": ("sqli",),
    "whitespace": ("sqli",),
}

def full_decode(s, rounds=5):
    for _ in range(rounds):
        n = unquote_plus(s, encoding=ENC)
        if n == s:
            break
        s = n
    return s

def wire_plain(v):
    # encode only characters that would break the request structure (& = # % + space)
    return quote_plus(v, safe="'\"<>;()*/:,!@$^[]{}|~?\\", encoding=ENC)

def _randcase(s, rng):
    return "".join(c.swapcase() if c.isascii() and c.isalpha() and rng.random() < 0.5 else c
                   for c in s)

def mutate_value(v, technique, kind, rng):
    """v = fully decoded value. Returns the value as it would be written on the wire."""
    if technique == "plain":
        return wire_plain(v)
    if technique == "case":
        if kind == "xss":
            v = XSS_CASE_TARGETS.sub(lambda m: _randcase(m.group(0), rng), v)
        else:
            v = _randcase(v, rng)
        return wire_plain(v)
    if technique == "urlenc":
        return quote(v, safe="", encoding=ENC)
    if technique == "dblenc":
        return quote(quote(v, safe="", encoding=ENC), safe="")
    if technique == "sqlcomment":
        return wire_plain(v.replace(" ", "/**/"))
    if technique == "whitespace":
        return wire_plain(re.sub(" ", lambda _: rng.choice(["\t", "\n"]), v))
    raise ValueError(technique)

def mutate_field(raw, technique, kind, rng):
    """Rewrite only the values that contain the attack. Returns (new_raw, [(decoded, wire)])."""
    if not raw:
        return raw, []
    pieces, changed = [], []
    for piece in raw.split("&"):
        if "=" in piece:
            key, val = piece.split("=", 1)
            dv = full_decode(val)
            if PATTERNS[kind].search(dv):
                new = mutate_value(dv, technique, kind, rng)
                pieces.append(key + "=" + new)
                changed.append((dv, new))
                continue
        pieces.append(piece)
    return "&".join(pieces), changed

def canon(s):
    """What the backend should see after decoding and undoing the disguise."""
    s = full_decode(s).lower().replace("/**/", " ")
    return re.sub(r"\s+", " ", s).strip()