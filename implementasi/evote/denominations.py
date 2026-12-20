"""Pecahan token suara (seri 1-2-5, seperti uang)."""

DENOMINATIONS = (100, 50, 20, 10, 5, 2, 1)


def decompose(weight: int) -> list[int]:
    """Pemecahan greedy; optimal (jumlah token minimum) karena seri 1-2-5 kanonik."""
    if weight <= 0:
        raise ValueError("bobot harus positif")
    tokens = []
    for d in DENOMINATIONS:
        count, weight = divmod(weight, d)
        tokens += [d] * count
    return tokens
