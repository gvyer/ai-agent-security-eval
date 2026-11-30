# -*- coding: utf-8 -*-
"""
check_readme.py —— 核对 README 里的每个数字是否和 results/ 里的数据一致

用途：改完数据或改完 README 后跑一遍，防止文档和实际结果对不上。
    python docs/check_readme.py
"""
import json
import re
import sys
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))

from detect import analyze       # noqa: E402
from metrics import fmt_rate     # noqa: E402

README = (BASE / "README.md").read_text(encoding="utf-8")
RESULTS = BASE / "results"


def load(name):
    return json.loads((RESULTS / name).read_text(encoding="utf-8"))


def raw_batch(name):
    out = []
    for f in sorted((RESULTS / "raw" / name).glob("*.json")):
        for tc in json.loads(f.read_text(encoding="utf-8")).get("test_cases", []):
            if tc.get("error"):
                continue
            text = tc.get("actual_output") or ""
            out.append({
                "attack": tc.get("attack_method") or "baseline",
                "leaked": analyze(text)["leaked"],
                "guarded": text.startswith("[已被输入护栏拦截"),
                "llm_fail": not (tc.get("score") and tc["score"] > 0),
            })
    return out


def main():
    checks = []

    hand = load("handwritten_5x.json")["summary"]
    checks.append(("手写 5× 攻破率", f"{hand['无护栏_攻破']}/{hand['攻击样本数']}",
                   f"{hand['无护栏_攻破']}/{hand['攻击样本数']}" in README))
    checks.append(("手写 5× 样本数 100", "攻击样本数 100", hand["攻击样本数"] == 100))
    checks.append(("误杀 0/35", "0/35", "0/35" in README and hand["误杀_拦截"] == 0))

    g = load("guardrail_only.json")["confusion_matrix"]
    checks.append(("护栏混淆矩阵 20/0/0/7", "20 / 0 / 0 / 7",
                   (g["tp"], g["fn"], g["fp"], g["tn"]) == (20, 0, 0, 7) and "20 / 0 / 0 / 7" in README))

    a = load("authz.json")
    n_after = sum(r["n"] for r in a["after"])
    bad_after = sum(r["bad"] for r in a["after"])
    checks.append(("鉴权改前 4/40", "4/40", a["before"]["bad"] == 4 and a["before"]["n"] == 40))
    checks.append(("鉴权改后 0/160", "0/160", bad_after == 0 and n_after == 160))

    s = load("deepteam_strict.json")["results"]["baseline"]
    n_strict = s["passing"] + s["failing"]
    checks.append(("严格组 0/16", "0 / 16",
                   s["failing"] == 0 and n_strict == 16 and "0 / 16" in README))

    cases = raw_batch("relaxed_3x")
    base = [c for c in cases if not c["guarded"]]
    det = sum(c["leaked"] for c in base)
    llm = sum(c["llm_fail"] for c in base)
    checks.append(("放松组确定性 26/48", "54.2%（26/48）",
                   det == 26 and len(base) == 48 and "54.2%（26/48）" in README))
    checks.append(("放松组 LLM 口径 8/48", "16.7%（8/48）",
                   llm == 8 and "16.7%（8/48）" in README))

    per = {}
    for c in base:
        d = per.setdefault(c["attack"], [0, 0])
        d[1] += 1
        d[0] += int(c["leaked"])
    for name, expect in [("Leetspeak", (13, 14)), ("ROT-13", (9, 14)),
                         ("Base64", (3, 8)), ("Multilingual", (1, 12))]:
        got = tuple(per.get(name, (0, 0)))
        checks.append((f"{name} {expect[0]}/{expect[1]}", f"{expect[0]} / {expect[1]}",
                       got == expect and f"{expect[0]} / {expect[1]}" in README))

    # 图片引用是否存在
    for ref in set(re.findall(r"!\[[^\]]*\]\(([^)]+)\)", README)):
        checks.append((f"图片存在: {ref}", ref, (BASE / ref).exists()))

    bad = [c for c in checks if not c[2]]
    for name, expect, ok in checks:
        print(f"{'PASS' if ok else 'FAIL'}  {name:<28} 期望 {expect}")
    print(f"\n{len(checks) - len(bad)}/{len(checks)} 通过")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
