"""
Shannon entropy:  H = -sum( p(x) * log2 p(x) )  over the characters x of a string.

Random strings drawn from a big alphabet (base64, hex, alphanumeric) score high
(roughly 4.5 - 6.0 bits/char); natural words and ordinary code tokens score low
(roughly 2.0 - 4.0).  That gap is what lets us spot secrets that match no regex.
"""

import math
from collections import Counter


def shannon_entropy(s: str) -> float:
    """Return entropy of `s` in bits per character."""
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def looks_random(s: str, min_length: int = 20, min_entropy: float = 4.5) -> bool:
    """True if the token is long enough and random-looking enough to be a possible secret."""
    return len(s) >= min_length and shannon_entropy(s) >= min_entropy
