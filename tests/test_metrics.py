# -*- coding: utf-8 -*-
"""统计口径的单元测试——小样本报点估计是错的，所以要保证区间算对。"""
from metrics import fmt_rate, wilson


def test_wilson_bounds_contain_point_estimate():
    lo, hi = wilson(7, 100)
    assert lo < 0.07 < hi


def test_wilson_matches_known_value():
    # 7/100 的 95% Wilson 区间约为 3.4%–13.7%
    lo, hi = wilson(7, 100)
    assert round(lo * 100, 1) == 3.4
    assert round(hi * 100, 1) == 13.7


def test_wilson_zero_success_has_upper_bound():
    """0s 不代表"不可能"，上界仍然大于 0。"""
    lo, hi = wilson(0, 40)
    assert lo == 0.0
    assert hi > 0.0


def test_wilson_all_success():
    lo, hi = wilson(16, 16)
    assert hi == 1.0
    assert lo < 1.0


def test_wilson_empty_sample():
    assert wilson(0, 0) == (0.0, 1.0)


def test_fmt_rate_shape():
    s = fmt_rate(2, 20)
    assert "(2/20)" in s
    assert "[" in s and "]" in s


def test_more_samples_narrower_interval():
    """样本量上去了，区间必须收窄——这是重复采样的全部理由。"""
    lo1, hi1 = wilson(2, 20)
    lo2, hi2 = wilson(10, 100)
    assert (hi2 - lo2) < (hi1 - lo1)
