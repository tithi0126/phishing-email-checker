"""Domain helpers for the indicators (DMARC does its own DNS tree walk in auth.py)."""

# Common two-level suffixes. An approximation of the public suffix list, good enough for hints.
TWO_LEVEL = {"co.uk", "org.uk", "ac.uk", "gov.uk", "co.in", "net.in", "org.in", "ac.in", "gov.in",
             "com.au", "net.au", "org.au", "co.nz", "co.za", "com.br", "co.jp", "com.sg", "com.cn"}
CONFUSABLE = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s"})


def registrable(host):
    """mail.shop.example.co.uk -> example.co.uk"""
    labels = host.lower().strip(".").split(".")
    keep = 3 if ".".join(labels[-2:]) in TWO_LEVEL else 2
    return ".".join(labels[-keep:])


def edit_distance(a, b):
    previous = list(range(len(b) + 1))
    for i, x in enumerate(a, 1):
        current = [i]
        for j, y in enumerate(b, 1):
            current.append(min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + (x != y)))
        previous = current
    return previous[-1]


def looks_like(candidate, real):
    """True when two different registrable domains are easy to mistake for each other."""
    if max(len(candidate), len(real)) > 253:  # longer than any real domain
        return False
    a, b = registrable(candidate), registrable(real)
    if a == b:
        return False
    name_a, name_b = a.split(".")[0], b.split(".")[0]
    skin_a = name_a.translate(CONFUSABLE).replace("rn", "m")
    skin_b = name_b.translate(CONFUSABLE).replace("rn", "m")
    if skin_a == skin_b:
        return True  # examp1e.com, example.net
    if len(name_b) >= 5 and edit_distance(skin_a, skin_b) == 1:
        return True  # exampel / exmple style typos
    # example-secure.com, secure-example.com
    return len(name_b) >= 5 and "-" in name_a and name_b in name_a.split("-")
