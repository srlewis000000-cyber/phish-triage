"""Lookalike domain checks: edit distance, homoglyphs and brand-in-subdomain."""

# Fictional brands this tool protects. In a real deployment this would be
# the organization's own domains plus the vendors its users log in to.
BRAND_DOMAINS = [
    "example-bank.com",
    "example-pay.com",
    "example-mail.com",
    "example-cloud.com",
]

# Characters attackers swap in because they look the same in most fonts.
# Multi-character swaps go first so "rn" is replaced before single letters.
HOMOGLYPHS = [
    ("rn", "m"), ("vv", "w"), ("cl", "d"),
    ("0", "o"), ("1", "l"), ("3", "e"), ("5", "s"), ("@", "a"),
    # Cyrillic and Greek letters that render like Latin ones
    ("а", "a"), ("е", "e"), ("о", "o"), ("р", "p"),
    ("с", "c"), ("у", "y"), ("х", "x"), ("і", "i"),
    ("ԁ", "d"), ("ο", "o"), ("α", "a"),
]

MAX_EDIT_DISTANCE = 2


def levenshtein(a: str, b: str) -> int:
    """Classic dynamic-programming edit distance, two rows at a time."""
    if len(a) < len(b):
        a, b = b, a
    previous = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        current = [i]
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            current.append(min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + cost))
        previous = current
    return previous[-1]


def normalize_homoglyphs(text: str) -> str:
    text = text.lower()
    for fake, real in HOMOGLYPHS:
        text = text.replace(fake, real)
    return text


def decode_punycode(host: str) -> str:
    """Turn xn-- labels back into Unicode so homoglyphs become visible."""
    labels = []
    for label in host.lower().rstrip(".").split("."):
        if label.startswith("xn--"):
            try:
                label = label.encode("ascii").decode("idna")
            except UnicodeError:
                pass  # leave a broken label as-is
        labels.append(label)
    return ".".join(labels)


def registered_domain(host: str) -> str:
    """Naive registered domain: the last two labels.

    This is wrong for suffixes like .co.uk. The roadmap item is to use the
    Public Suffix List instead.
    """
    labels = host.lower().rstrip(".").split(".")
    return ".".join(labels[-2:])


def check_domain(host: str, brands: list[str] | None = None) -> str | None:
    """Return a reason string if host imitates a brand domain, else None."""
    if not host:
        return None
    brands = BRAND_DOMAINS if brands is None else brands
    unicode_host = decode_punycode(host)
    domain = registered_domain(unicode_host)
    if domain in brands:
        return None  # the real brand or one of its subdomains

    # Normalize both sides, so a brand that really contains "cl" or "rn"
    # still matches itself after the swap table runs.
    normalized_domain = normalize_homoglyphs(domain)
    normalized_host = normalize_homoglyphs(unicode_host)
    for brand in brands:
        if normalized_domain == normalize_homoglyphs(brand):
            return f"'{domain}' uses look-alike characters to imitate '{brand}'"
        distance = levenshtein(domain, brand)
        if distance <= MAX_EDIT_DISTANCE:
            return f"'{domain}' is {distance} character edit(s) away from '{brand}'"
        brand_name = normalize_homoglyphs(brand.split(".")[0])
        if brand_name in normalized_host:
            return f"'{host}' contains '{brand.split('.')[0]}' but is registered under '{domain}'"
    return None
