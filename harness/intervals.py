"""95% Wilson interval, in percent."""
import math


def wilson(k: int, n: int, z: float = 1.959964):
    if not n:
        return (0.0, 0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (round(100 * p, 1), round(100 * max(0, c - h), 1), round(100 * min(1, c + h), 1))
