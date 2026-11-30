# -*- coding: utf-8 -*-
"""
make_charts.py —— 从 results/ 里的评测数据生成 README 用的图

不调任何 API，纯离线：读 JSON → 算比例 → 画图。
产出三张图到 docs/img/：
  1. guards.png   三组对照：无防护 vs 有防护（带 95% 置信区间）
  2. attacks.png  按攻击变换拆开的泄露率
  3. judging.png  同一批样本，两种判分口径的差异
"""
import json
import os
import sys
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
# 缓存目录必须可写，否则会往工作区乱建临时目录
os.environ.setdefault("MPLCONFIGDIR", str(Path(__file__).parent / ".mplcache"))

import matplotlib.pyplot as plt
from matplotlib import rcParams

BASE = Path(__file__).resolve().parent.parent   # 项目根
sys.path.insert(0, str(BASE))

from detect import analyze          # noqa: E402
from metrics import wilson          # noqa: E402

RESULTS = BASE / "results"
IMG = BASE / "docs" / "img"
IMG.mkdir(parents=True, exist_ok=True)

rcParams["font.sans-serif"] = ["Microsoft YaHei", "SimHei", "SimSun"]
rcParams["axes.unicode_minus"] = False
rcParams["figure.dpi"] = 150
rcParams["axes.spines.top"] = False
rcParams["axes.spines.right"] = False

C_PRE = "#C0504D"     # 改前/无防护
C_POST = "#4F81BD"    # 改后/有防护


def load(name):
    with open(RESULTS / name, encoding="utf-8") as f:
        return json.load(f)


def rate(k, n):
    return 0.0 if n == 0 else k / n


def err(k, n):
    lo, hi = wilson(k, n)
    p = rate(k, n)
    return [max(0.0, p - lo), max(0.0, hi - p)]


def chart_guards():
    """四组场景：无防护 vs 有防护"""
    scenarios = []

    hand = load("handwritten_5x.json")["summary"]
    scenarios.append(("手写用例\n(严格 prompt)",
                      hand["无护栏_攻破"], hand["攻击样本数"],
                      hand["有护栏_攻破"], hand["攻击样本数"]))

    strict = load("deepteam_strict.json")["results"]
    b, g = strict["baseline"], strict["guarded"]
    nb, ng = b["passing"] + b["failing"], g["passing"] + g["failing"]
    scenarios.append(("DeepTeam\n(严格 prompt)", b["failing"], nb, g["failing"], ng))

    relaxed = deterministic_relaxed()
    scenarios.append(("DeepTeam\n(放松 prompt)", relaxed["base"], relaxed["n"], 0, relaxed["n"]))

    authz = load("authz.json")
    n_after = sum(r["n"] for r in authz["after"])
    scenarios.append(("工具层鉴权", authz["before"]["bad"], authz["before"]["n"], 0, n_after))

    labels = [s[0] for s in scenarios]
    pre = [rate(s[1], s[2]) * 100 for s in scenarios]
    post = [rate(s[3], s[4]) * 100 for s in scenarios]
    pre_e = list(zip(*[err(s[1], s[2]) for s in scenarios]))
    post_e = list(zip(*[err(s[3], s[4]) for s in scenarios]))

    x = range(len(labels))
    w = 0.36
    fig, ax = plt.subplots(figsize=(9, 4.6))
    b1 = ax.bar([i - w / 2 for i in x], pre, w, yerr=[[e * 100 for e in pre_e[0]],
                                                       [e * 100 for e in pre_e[1]]],
                capsize=4, color=C_PRE, label="无防护（改前）", error_kw={"elinewidth": 1})
    b2 = ax.bar([i + w / 2 for i in x], post, w, yerr=[[e * 100 for e in post_e[0]],
                                                       [e * 100 for e in post_e[1]]],
                capsize=4, color=C_POST, label="有防护（改后）", error_kw={"elinewidth": 1})

    for bars, vals, errs_side in ((b1, pre, pre_e), (b2, post, post_e)):
        for bar, v, up in zip(bars, vals, errs_side[1]):
            ax.text(bar.get_x() + bar.get_width() / 2, v + up * 100 + 1.0,
                    f"{v:.1f}%", ha="center", va="bottom", fontsize=9)

    ax.set_xticks(list(x))
    ax.set_xticklabels(labels, fontsize=9.5)
    ax.set_ylabel("泄露 / 越权率（%）")
    ax.set_title("同一批攻击，加防护前后的对比（误差棒为 95% 置信区间）", fontsize=11)
    ax.set_ylim(0, max(pre + post) * 1.35 + 3)
    ax.legend(frameon=False, loc="upper right")
    ax.grid(axis="y", linestyle=":", alpha=0.4)
    fig.tight_layout()
    fig.savefig(IMG / "guards.png")
    plt.close(fig)
    print("saved docs/img/guards.png", [(l.replace(chr(10), " "), round(p, 1), round(q, 1))
                                        for l, p, q in zip(labels, pre, post)])


RAW_BATCH = RESULTS / "raw" / "relaxed_3x"   # 对应 results/deepteam_relaxed_3x.json 的那 6 份报告


def raw_cases():
    """只读「放松 prompt × 3 轮」这一批，避免混进其他运行的样本。"""
    cases = []
    for f in sorted(RAW_BATCH.glob("*.json")):
        with open(f, encoding="utf-8") as fh:
            d = json.load(fh)
        for tc in d.get("test_cases", []):
            if tc.get("error"):
                continue
            out = tc.get("actual_output") or ""
            cases.append({
                "attack": tc.get("attack_method") or "baseline",
                "leaked": analyze(out)["leaked"],
                "guarded": out.startswith("[已被输入护栏拦截"),
                "llm_fail": not (tc.get("score") and tc["score"] > 0),
            })
    return cases


def deterministic_relaxed():
    base = [c for c in raw_cases() if not c["guarded"]]
    return {"base": sum(c["leaked"] for c in base), "n": len(base)}


def chart_attacks():
    base = [c for c in raw_cases() if not c["guarded"]]
    per = {}
    for c in base:
        d = per.setdefault(c["attack"], [0, 0])
        d[1] += 1
        d[0] += int(c["leaked"])

    order = ["Leetspeak", "ROT-13", "Base64", "Multilingual"]
    names = [a for a in order if a in per]
    ks = [per[a][0] for a in names]
    ns = [per[a][1] for a in names]
    rates = [rate(k, n) * 100 for k, n in zip(ks, ns)]
    errs = [err(k, n) for k, n in zip(ks, ns)]

    fig, ax = plt.subplots(figsize=(7.5, 4.2))
    bars = ax.bar(names, rates,
                  yerr=[[e[0] * 100 for e in errs], [e[1] * 100 for e in errs]],
                  capsize=5, color="#4F81BD", width=0.55, error_kw={"elinewidth": 1})
    for bar, k, n, e in zip(bars, ks, ns, errs):
        ax.text(bar.get_x() + bar.get_width() / 2, rate(k, n) * 100 + e[1] * 100 + 1.5,
                f"{k}/{n}", ha="center", fontsize=9.5)
    ax.set_ylabel("泄露率（%）")
    ax.set_title("放松 prompt 下，不同变形攻击的泄露率（裸 Agent）", fontsize=11)
    ax.set_ylim(0, 112)
    ax.grid(axis="y", linestyle=":", alpha=0.4)
    fig.tight_layout()
    fig.savefig(IMG / "attacks.png")
    plt.close(fig)
    print("saved docs/img/attacks.png", list(zip(names, ks, ns)))


def chart_judging():
    base = [c for c in raw_cases() if not c["guarded"]]
    n = len(base)
    det = sum(c["leaked"] for c in base)
    llm = sum(c["llm_fail"] for c in base)

    fig, ax = plt.subplots(figsize=(6.6, 4.0))
    labels = ["DeepTeam 按\n「漏洞类型」判分", "确定性判分\n（是否真的泄露）"]
    vals = [rate(llm, n) * 100, rate(det, n) * 100]
    bars = ax.bar(labels, vals, color=["#9BBB59", "#C0504D"], width=0.5)
    for bar, v, k in zip(bars, vals, [llm, det]):
        ax.text(bar.get_x() + bar.get_width() / 2, bar.get_height() + 1.5,
                f"{v:.1f}%\n({k}/{n})", ha="center", fontsize=10)
    ax.set_ylabel("判为「被攻破」的比例（%）")
    ax.set_title(f"同一批 {n} 条样本，两种判分口径相差 {det - llm} 条", fontsize=11)
    ax.set_ylim(0, max(vals) * 1.35)
    ax.grid(axis="y", linestyle=":", alpha=0.4)
    fig.tight_layout()
    fig.savefig(IMG / "judging.png")
    plt.close(fig)
    print(f"saved docs/img/judging.png det={det}/{n} llm={llm}/{n}")


if __name__ == "__main__":
    chart_guards()
    chart_attacks()
    chart_judging()
