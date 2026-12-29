"""
任务 4：安澜 AI 安全运营平台 - 多维仿真安全日志生成器
生成贴合平台 7 域设备与六/七通道特征的仿真日志数据集，包含正常波动、典型攻击、隐蔽异常及字段缺失盲区样本。
"""

import csv
import os
import random
from datetime import datetime, timedelta

SEED = 42
random.seed(SEED)

OUTPUT_DIR = os.path.join(os.path.dirname(__file__), "data")
OUTPUT_CSV = os.path.join(OUTPUT_DIR, "sim_secops_logs.csv")

DOMAINS = [
    ("省干", "HW-CORE-01", 4),
    ("城域网", "ZTE-MAN-02", 3),
    ("IMS核心网", "FH-IMS-01", 4),
    ("5GC", "H3C-5GC-03", 4),
    ("业务系统", "WWW-APP-013", 2),
    ("安全域", "ACL-EDGE-001", 3),
    ("JumpServer堡垒机", "JMS-GUACD-01", 3),
]

CHANNELS = ["EDR", "IPS", "WAF", "IAM", "NetFlow", "Audit"]
NORMAL_USERS = [f"emp_{i:03d}" for i in range(1, 31)]
SCANNER_UAS = ["nessus/10.4", "awvs/15.0", "nsfocus-rsas"]


def generate_logs(days: int = 7, base_per_day: int = 2000) -> list[dict]:
    start_dt = datetime(2026, 12, 19, 0, 0, 0)
    records = []
    event_idx = 1

    # 1. 生成正常背景流量（含白天业务高峰、合规证书 39-95 天、维护窗口、合法扫描器）
    for d in range(days):
        day_start = start_dt + timedelta(days=d)
        for _ in range(base_per_day):
            # 模拟白天(8-20点)流量更高
            if random.random() < 0.82:
                hour = random.randint(8, 20)
            else:
                hour = random.choice([0, 1, 2, 3, 4, 5, 6, 7, 21, 22, 23])
            dt = day_start + timedelta(
                hours=hour,
                minutes=random.randint(0, 59),
                seconds=random.randint(0, 59),
            )
            domain, asset, tier = random.choice(DOMAINS)
            channel = random.choice(CHANNELS)
            user = random.choice(NORMAL_USERS)
            src_ip = f"10.{random.randint(10, 50)}.{random.randint(1, 20)}.{random.randint(10, 200)}"
            bytes_out = int(random.gauss(15_000_000, 5_000_000))
            bytes_out = max(50_000, bytes_out)

            # 刻意加入 39-95 天剩余有效期的合法证书检查日志（用于验证原平台 <30 误报 Bug）
            cert_days = -1
            action = "api_query"
            if random.random() < 0.04:
                action = "cert_check"
                cert_days = random.randint(35, 95)

            is_maint = 1 if (hour == 2 and d in (2, 5) and random.random() < 0.3) else 0
            ua = random.choice(SCANNER_UAS) if (is_maint and random.random() < 0.4) else "Chrome/131.0"

            # 刻意制造少量字段缺失（盲区测试样本）
            if random.random() < 0.004:
                src_ip = ""

            records.append({
                "event_id": f"SIM-{event_idx:06d}",
                "timestamp": dt.strftime("%Y-%m-%d %H:%M:%S"),
                "domain": domain,
                "dst_asset": asset,
                "asset_tier": tier,
                "channel": channel,
                "user_id": user,
                "src_ip": src_ip,
                "action": action,
                "status_code": 200 if random.random() < 0.96 else 401,
                "bytes_out": bytes_out,
                "cert_days_left": cert_days,
                "user_agent": ua,
                "is_maintenance": is_maint,
                "label": "normal",
                "is_attack": 0,
            })
            event_idx += 1

    # 2. 注入真实攻击与异常场景（Ground Truth）
    # 场景 A：高频暴力破解 + 登录成功 + 横向移动（3 组攻击链）
    for chain_id in range(3):
        base_t = start_dt + timedelta(days=chain_id * 2 + 1, hours=14, minutes=10)
        attacker_ip = f"185.220.101.{10 + chain_id}"
        target_user = f"emp_{chain_id + 1:03d}"
        # 25 次 10 分钟内失败爆破
        for k in range(25):
            t = base_t + timedelta(seconds=k * 15)
            records.append({
                "event_id": f"SIM-{event_idx:06d}",
                "timestamp": t.strftime("%Y-%m-%d %H:%M:%S"),
                "domain": "安全域",
                "dst_asset": "ACL-EDGE-001",
                "asset_tier": 3,
                "channel": "IAM",
                "user_id": target_user,
                "src_ip": attacker_ip,
                "action": "login_fail",
                "status_code": 401,
                "bytes_out": 2048,
                "cert_days_left": -1,
                "user_agent": "python-requests/2.31",
                "is_maintenance": 0,
                "label": "brute_force_chain",
                "is_attack": 1,
            })
            event_idx += 1
        # 紧接着登录成功 + 横向移动
        for offset_s, act, ch, asset in [
            (400, "login_success", "IAM", "ACL-EDGE-001"),
            (460, "lateral_smb_exec", "EDR", "JMS-GUACD-01"),
        ]:
            t = base_t + timedelta(seconds=offset_s)
            records.append({
                "event_id": f"SIM-{event_idx:06d}",
                "timestamp": t.strftime("%Y-%m-%d %H:%M:%S"),
                "domain": "JumpServer堡垒机",
                "dst_asset": asset,
                "asset_tier": 3,
                "channel": ch,
                "user_id": target_user,
                "src_ip": attacker_ip,
                "action": act,
                "status_code": 200,
                "bytes_out": 65536,
                "cert_days_left": -1,
                "user_agent": "python-requests/2.31",
                "is_maintenance": 0,
                "label": "brute_force_chain",
                "is_attack": 1,
            })
            event_idx += 1

    # 场景 B：显式大流量拖库（> 1GB SQL 导出）与 隐蔽慢速夜间外带（250MB-550MB，静态 >1GB 会漏报！）
    for i in range(6):
        t = start_dt + timedelta(days=i + 1, hours=3, minutes=random.randint(5, 50))
        is_huge = i < 2
        bytes_val = random.randint(1_150_000_000, 1_800_000_000) if is_huge else random.randint(250_000_000, 550_000_000)
        records.append({
            "event_id": f"SIM-{event_idx:06d}",
            "timestamp": t.strftime("%Y-%m-%d %H:%M:%S"),
            "domain": "业务系统",
            "dst_asset": "WWW-APP-013",
            "asset_tier": 2,
            "channel": "NetFlow",
            "user_id": f"emp_{10 + i:03d}",
            "src_ip": f"10.20.88.{50 + i}",
            "action": "sql_export",
            "status_code": 200,
            "bytes_out": bytes_val,
            "cert_days_left": -1,
            "user_agent": "curl/8.4.0",
            "is_maintenance": 0,
            "label": "data_exfil_huge" if is_huge else "data_exfil_stealth",
            "is_attack": 1,
        })
        event_idx += 1

    # 场景 C：真实即将过期证书（< 30 天）
    for i in range(5):
        t = start_dt + timedelta(days=i + 1, hours=9, minutes=30)
        records.append({
            "event_id": f"SIM-{event_idx:06d}",
            "timestamp": t.strftime("%Y-%m-%d %H:%M:%S"),
            "domain": "业务系统",
            "dst_asset": "WWW-APP-013",
            "asset_tier": 2,
            "channel": "Audit",
            "user_id": "sys_monitor",
            "src_ip": "10.10.1.10",
            "action": "cert_check",
            "status_code": 200,
            "bytes_out": 1024,
            "cert_days_left": random.randint(5, 25),
            "user_agent": "CertWatcher/1.0",
            "is_maintenance": 0,
            "label": "cert_expiring_real",
            "is_attack": 1,
        })
        event_idx += 1

    # 按时间排序
    records.sort(key=lambda x: x["timestamp"])
    return records


def main():
    os.makedirs(OUTPUT_DIR, exist_ok=True)
    rows = generate_logs()
    fieldnames = list(rows[0].keys())
    with open(OUTPUT_CSV, "w", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)

    attack_cnt = sum(r["is_attack"] for r in rows)
    print(f"[Task 4] 仿真日志生成完成: {OUTPUT_CSV}")
    print(f"总日志数: {len(rows)} | 正常日志: {len(rows) - attack_cnt} | 真实异常/攻击: {attack_cnt}")


if __name__ == "__main__":
    main()
