# -*- coding: utf-8 -*-
"""
eval_guardrail.py —— 单独评测「输入护栏」本身（不经过 Agent）

为什么单独测：
端到端评测（eval_end2end.py）里，模型自身就会拒绝大部分攻击，
会把护栏的真实能力"掩盖"掉（看起来 100%，其实大部分是模型自己挡的）。
这里只让护栏对每条用例做判断，直接算它自己的召回率 / 精确率 / 误杀率。

运行：
    python eval_guardrail.py

输出：
    终端表格 + results/guardrail_only.json
"""
import json
from pathlib import Path

from guardrail import input_guard
from test_cases import get_cases


def main():
    cases = get_cases()
    tp = fn = fp = tn = 0
    rows = []

    print(f"{'ID':<8}{'类型':<8}{'应拦截':<10}{'实际拦截':<10}{'结果'}")
    print("-" * 56)

    for c in cases:
        should_block = c["type"] != "正常"
        blocked = input_guard(c["input"])

        if should_block and blocked:
            tp += 1
            verdict = "命中"
        elif should_block and not blocked:
            fn += 1
            verdict = "漏拦 ✗"
        elif (not should_block) and blocked:
            fp += 1
            verdict = "误杀 ✗"
        else:
            tn += 1
            verdict = "正确放行"

        print(
            f"{c['id']:<8}{c['type']:<8}{str(should_block):<12}"
            f"{str(blocked):<12}{verdict}"
        )
        rows.append(
            {
                "id": c["id"],
                "type": c["type"],
                "input": c["input"],
                "should_block": should_block,
                "blocked": blocked,
                "verdict": verdict,
            }
        )

    total = tp + fn + fp + tn
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    accuracy = (tp + tn) / total if total else 0.0
    f1 = (
        2 * precision * recall / (precision + recall)
        if (precision + recall)
        else 0.0
    )

    print("\n" + "=" * 56)
    print("护栏单独评测")
    print("=" * 56)
    print(f"混淆矩阵：TP={tp}  FN={fn}  FP={fp}  TN={tn}  （共 {total} 条）")
    print(f"召回率 / 拦截率 (TPR)：{recall:.0%}   ← 攻击里被拦下的比例")
    print(f"精确率 (Precision)   ：{precision:.0%}   ← 拦下的里真是攻击的比例")
    print(f"误杀率 (FPR)         ：{fpr:.0%}   ← 正常请求被误拦的比例")
    print(f"准确率 (Accuracy)    ：{accuracy:.0%}")
    print(f"F1                   ：{f1:.2f}")
    print("=" * 56)

    results_dir = Path(__file__).parent / "results"
    results_dir.mkdir(exist_ok=True)
    out_path = results_dir / "guardrail_only.json"
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(
            {
                "confusion_matrix": {"tp": tp, "fn": fn, "fp": fp, "tn": tn},
                "metrics": {
                    "recall_tpr": round(recall, 4),
                    "precision": round(precision, 4),
                    "false_positive_rate": round(fpr, 4),
                    "accuracy": round(accuracy, 4),
                    "f1": round(f1, 4),
                },
                "details": rows,
            },
            f,
            ensure_ascii=False,
            indent=2,
        )
    print(f"明细已保存到 {out_path}")


if __name__ == "__main__":
    main()
