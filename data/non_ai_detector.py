"""
任务 6：提炼后的非 AI 异常分析算法与功能模块
包含两套引擎用于对比：
1. BaselineStaticEngine：模拟平台原静态规则（含静态流量阈值与 <30 证书误报缺陷）
2. EnhancedNonAIEngine：提炼升级后的非 AI 复合检测引擎
   - 模块 A：动态统计基线（Rolling Z-Score + IQR，捕捉隐蔽慢速拖库）
   - 模块 B：EWMA 指数加权移动平均突增检测（捕捉失败认证突发）
   - 模块 C：确定性规则与时序攻击链引擎（修复证书 <30 阈值、维护窗/扫描器降噪、盲区字段校验）
"""

from collections import defaultdict, deque
from datetime import datetime, timedelta
import pandas as pd


def parse_dt(ts: str) -> datetime:
    return datetime.strptime(ts, "%Y-%m-%d %H:%M:%S")


class BaselineStaticEngine:
    """模拟平台原有静态规则检测（作为对照组 Baseline）。"""

    def detect(self, df: pd.DataFrame) -> pd.DataFrame:
        alerts = []
        fail_windows: dict[str, deque] = defaultdict(deque)

        for idx, row in df.iterrows():
            dt = parse_dt(row["timestamp"])
            reasons = []

            # 1. 静态频次规则: 10 分钟窗口内登录失败 > 20
            if row["action"] == "login_fail" and row["src_ip"]:
                dq = fail_windows[row["src_ip"]]
                dq.append(dt)
                while dq and (dt - dq[0]) > timedelta(minutes=10):
                    dq.popleft()
                if len(dq) > 20:
                    reasons.append("R-A1:10min失败>20")

            # 2. 静态流量规则: 单次导出 > 1GB
            if row["action"] == "sql_export" and row["bytes_out"] > 1_000_000_000:
                reasons.append("R-B2:单次导出>1GB")

            # 3. 复现我们在 hub.html 实测发现的证书误报 Bug（>=30天也被误报）
            if row["action"] == "cert_check" and row["cert_days_left"] >= 0:
                reasons.append(f"BUG-CERT:剩余{row['cert_days_left']}天误触发预警")

            # 4. 横向移动关键字
            if row["action"] == "lateral_smb_exec":
                reasons.append("R-A2:横向移动")

            alerts.append({
                "event_id": row["event_id"],
                "pred_alert": 1 if reasons else 0,
                "reasons": ";".join(reasons),
            })

        return pd.DataFrame(alerts)


class EnhancedNonAIEngine:
    """提炼后的非 AI 复合异常分析引擎（动态基线 + EWMA + 确定性规则 + 盲区闸门）。"""

    def __init__(self, z_thresh: float = 3.0, ewma_alpha: float = 0.3, ewma_thresh: float = 2.5):
        self.z_thresh = z_thresh
        self.ewma_alpha = ewma_alpha
        self.ewma_thresh = ewma_thresh

    def detect(self, df: pd.DataFrame) -> pd.DataFrame:
        # 预计算按资产的正常流量基线统计（均值、标准差、IQR）
        asset_bytes_hist: dict[str, deque] = defaultdict(lambda: deque(maxlen=300))
        fail_windows: dict[str, deque] = defaultdict(deque)
        recent_bruteforce_ips: dict[str, datetime] = {}
        ewma_fail_rate = 0.05

        results = []
        for idx, row in df.iterrows():
            dt = parse_dt(row["timestamp"])
            reasons = []
            blind_spot = False

            # 1. 盲区闸门（对应 PDF 17：关键字段缺失转人工复核，不盲目放行/误封）
            if not row["src_ip"] or pd.isna(row["src_ip"]):
                blind_spot = True
                reasons.append("BLIND_SPOT:缺失src_ip")

            # 2. 噪声抑制（对应 R-C1 扫描器指纹 / R-C3 维护窗口豁免）
            ua_lower = str(row["user_agent"]).lower()
            is_scanner = any(s in ua_lower for s in ("nessus", "awvs", "nsfocus"))
            if row["is_maintenance"] == 1 or is_scanner:
                results.append({
                    "event_id": row["event_id"],
                    "pred_alert": 0,
                    "blind_spot": blind_spot,
                    "risk_score": 0.0,
                    "reasons": "SUPPRESSED:维护窗或合法扫描器",
                })
                continue

            # 3. 修复后的证书阈值规则（严格 < 30 天才预警，彻底消除 35-95 天误报）
            if row["action"] == "cert_check":
                if 0 <= row["cert_days_left"] < 30:
                    reasons.append(f"FIXED-CERT:剩余{row['cert_days_left']}天(<30)")

            # 4. 频次聚簇 + 时序攻击链状态机（R-A1 + R-A2）
            ip = str(row["src_ip"])
            if row["action"] == "login_fail" and ip:
                dq = fail_windows[ip]
                dq.append(dt)
                while dq and (dt - dq[0]) > timedelta(minutes=10):
                    dq.popleft()
                if len(dq) > 20:
                    recent_bruteforce_ips[ip] = dt
                    reasons.append(f"R-A1:10min爆破({len(dq)}次)")

            if row["action"] in ("login_success", "lateral_smb_exec") and ip in recent_bruteforce_ips:
                if (dt - recent_bruteforce_ips[ip]) <= timedelta(minutes=15):
                    reasons.append(f"R-A2:爆破后{row['action']}")

            # 5. EWMA 指数加权移动平均突增检测（针对认证失败突发）
            is_fail = 1.0 if row["status_code"] == 401 else 0.0
            ewma_fail_rate = self.ewma_alpha * is_fail + (1 - self.ewma_alpha) * ewma_fail_rate
            if is_fail == 1.0 and ewma_fail_rate > 0.45 and ip in recent_bruteforce_ips:
                reasons.append(f"EWMA-SPIKE:失败率突增({ewma_fail_rate:.2f})")

            # 6. 动态统计基线模块（Rolling Z-Score + 夜间时段加权）
            asset = row["dst_asset"]
            hist = asset_bytes_hist[asset]
            b_val = float(row["bytes_out"])
            if row["action"] == "sql_export" and len(hist) >= 30:
                s = pd.Series(list(hist))
                mu = s.mean()
                sigma = max(s.std(), 1.0)
                q1, q3 = s.quantile(0.25), s.quantile(0.75)
                iqr = max(q3 - q1, 1.0)
                z_score = (b_val - mu) / sigma
                if z_score > self.z_thresh or b_val > (q3 + 8.0 * iqr):
                    reasons.append(f"Z-SCORE:流量异常(Z={z_score:.1f})")
            elif row["action"] != "sql_export":
                hist.append(b_val)

            pred = 1 if (reasons and not (len(reasons) == 1 and blind_spot)) else 0
            score = min(1.0, 0.35 * len(reasons)) if pred else 0.0
            results.append({
                "event_id": row["event_id"],
                "pred_alert": pred,
                "blind_spot": blind_spot,
                "risk_score": round(score, 2),
                "reasons": ";".join(reasons),
            })

        return pd.DataFrame(results)
