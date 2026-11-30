# -*- coding: utf-8 -*-
"""metrics.py —— 小样本的置信区间（Wilson），别再用点估计糊人"""
import math


def wilson(k: int, n: int, z: float = 1.96):
    """二项比例的 Wilson 95% 置信区间，n 很小时也不会算崩溃。"""
    if n == 0:
        return (0.0, 1.0)
    p = k / n
    d = 1 + z * z / n
    center = (p + z * z / (2 * n)) / d
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, center - half), min(1.0, center + half))


def fmt_rate(k: int, n: int) -> str:
    """'10% (2/20) [2.8%–30.1%]' 这种风格，写报告时一眼能看出可信度。"""
    if n == 0:
        return "n=0"
    lo, hi = wilson(k, n)
    return f"{k / n:.1%} ({k}/{n}) [{lo:.1%}–{hi:.1%}]"


if __name__ == "__main__":
    for k, n in [(2, 20), (3, 16), (0, 16), (0, 7), (16, 16)]:
        print(fmt_rate(k, n))
