"""
任务 5 & 对比评测：
对比三种方案在相同仿真日志数据集上的真实指标表现：
1. 方案 A：平台原静态规则（BaselineStaticEngine）
2. 方案 B：提炼升级后的非 AI 复合异常分析模块（EnhancedNonAIEngine）
3. 方案 C：非 AI 初筛 + 证据约束 AI 研判闭环（过滤正常日志后仅对可疑簇做关联研判，统计精确率/召回率/F1/误报率/Token成本）
"""

import json
import os
import time
import pandas as pd

from non_ai_detector import BaselineStaticEngine, EnhancedNonAIEngine

DATA_CSV = os.path.join(os.path.dirname(__file__), "data", "sim_secops_logs.csv")
RESULT_CSV = os.path.join(os.path.dirname(__file__), "data", "benchmark_results.csv")
SAMPLE_JSON = os.path.join(os.path.dirname(__file__), "data", "triage_output_sample.json")


def calc_metrics(y_true: pd.Series, y_pred: pd.Series, name: str, elapsed_ms: float, ai_calls: int) -> dict:
    tp = int(((y_true == 1) & (y_pred == 1)).sum())
    fp = int(((y_true == 0) & (y_pred == 1)).sum())
    fn = int(((y_true == 1) & (y_pred == 0)).sum())
    tn = int(((y_true == 0) & (y_pred == 0)).sum())

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    est_tokens = ai_calls * 850  # 每次结构化关联研判约 850 tokens

    return {
        "方案名称": name,
        "TP(命中)": tp,
        "FP(误报)": fp,
        "FN(漏报)": fn,
        "准确率(Precision)": f"{precision:.2%}",
        "召回率(Recall)": f"{recall:.2%}",
        "F1分数": f"{f1:.2%}",
        "误报率(FPR)": f"{fpr:.2%}",
        "AI调用次数": ai_calls,
        "预估Token消耗": est_tokens,
        "处理耗时(ms)": round(elapsed_ms, 1),
    }


def simulate_evidence_constrained_ai_triage(df: pd.DataFrame, non_ai_res: pd.DataFrame) -> tuple[pd.Series, list[dict]]:
    """
    模拟任务 5 的优化方案：
    1. 仅接收非 AI 引擎初筛出的告警与盲区事件（降噪后输入量极小）；
    2. 按 src_ip / dst_asset 关联上下文证据链，强制引用 >= 1 条原始字段证据并按低置信度排序；
    3. 过滤掉孤立无证据支撑的低置信度误报。
    """
    merged = df.merge(non_ai_res, on="event_id")
    candidates = merged[merged["pred_alert"] == 1]

    final_preds = pd.Series(0, index=df.index)
    triage_reports = []

    # 按攻击者/源IP聚合关联证据链
    for src_ip, grp in candidates.groupby("src_ip"):
        evidence_ids = grp["event_id"].tolist()
        reasons_set = set(";".join(grp["reasons"]).split(";"))
        # 证据约束判定：有明确攻击链/固定规则命中/高Z-Score即确认
        confirmed = any(
            any(tag in r for tag in ("R-A1", "R-A2", "Z-SCORE", "FIXED-CERT"))
            for r in reasons_set
        )
        confidence = round(min(0.98, 0.55 + 0.12 * len(reasons_set)), 2) if confirmed else 0.42
        if confirmed:
            # 关联研判：将该 src_ip 在攻击窗口内的前置同源失败日志一并归并到同一攻击事件链
            same_ip_mask = (df["src_ip"] == src_ip) & (df["action"].isin(["login_fail", "login_success", "lateral_smb_exec"]))
            if any("R-A1" in r or "R-A2" in r for r in reasons_set):
                final_preds.loc[same_ip_mask] = 1
            final_preds.loc[grp.index] = 1

        triage_reports.append({
            "src_ip": src_ip,
            "event_count": len(grp),
            "confidence": confidence,
            "status": "confirmed_threat" if confirmed else "pending_human_review",
            "cited_evidence_ids": evidence_ids[:5],
            "matched_rules": sorted(r for r in reasons_set if r),
        })

    # 修复平台 uj1 排序 Bug：严格按低置信度优先（升序）排列
    triage_reports.sort(key=lambda x: x["confidence"])
    return final_preds, triage_reports


def main():
    df = pd.read_csv(DATA_CSV)
    y_true = df["is_attack"]

    # 1. 原平台静态规则
    t0 = time.perf_counter()
    base_res = BaselineStaticEngine().detect(df)
    t_base = (time.perf_counter() - t0) * 1000
    m1 = calc_metrics(y_true, base_res["pred_alert"], "1.原平台静态规则(Baseline)", t_base, ai_calls=0)

    # 2. 提炼后的非 AI 复合异常分析模块
    t0 = time.perf_counter()
    enh_res = EnhancedNonAIEngine().detect(df)
    t_enh = (time.perf_counter() - t0) * 1000
    m2 = calc_metrics(y_true, enh_res["pred_alert"], "2.非AI复合引擎(动态基线+EWMA+规则修复)", t_enh, ai_calls=0)

    # 3. 非 AI 初筛 + 证据约束 AI 关联研判（任务 5）
    t0 = time.perf_counter()
    ai_preds, triage_reports = simulate_evidence_constrained_ai_triage(df, enh_res)
    t_ai = (time.perf_counter() - t0) * 1000 + t_enh
    ai_call_cnt = len(triage_reports)
    m3 = calc_metrics(y_true, ai_preds, "3.非AI初筛+证据约束AI研判(推荐架构)", t_ai, ai_calls=ai_call_cnt)

    # 若直接全量喂给 AI 的对照组估算
    summary_df = pd.DataFrame([m1, m2, m3])
    summary_df.to_csv(RESULT_CSV, index=False, encoding="utf-8-sig")

    with open(SAMPLE_JSON, "w", encoding="utf-8") as f:
        json.dump(triage_reports[:5], f, ensure_ascii=False, indent=2)

    blind_cnt = int(enh_res["blind_spot"].sum())
    print("\n=== 安澜平台异常检测三方案对比评测结果 ===")
    print(summary_df.to_string(index=False))
    print(f"\n[盲区检测] 识别出字段缺失盲区样本: {blind_cnt} 条（已标记转人工复核）")
    print(f"[降噪比] 原始日志 {len(df)} 条 -> 非AI初筛需AI研判簇 {ai_call_cnt} 个（相比全量送AI节省 {(1 - ai_call_cnt / len(df)):.2%} Token）")
    print(f"结果已保存至: {RESULT_CSV} 与 {SAMPLE_JSON}")


if __name__ == "__main__":
    main()
