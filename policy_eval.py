import json
import math
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent
RESULTS = ROOT / "results"


def read_jsonl(name):
    return [json.loads(line) for line in (RESULTS / name).read_text(encoding="utf-8").splitlines() if line.strip()]


def quantile(values, q):
    values = sorted(values)
    if not values:
        return None
    pos = (len(values) - 1) * q
    lo, hi = math.floor(pos), math.ceil(pos)
    if lo == hi:
        return round(values[lo], 1)
    return round(values[lo] * (hi - pos) + values[hi] * (pos - lo), 1)


rows = [r for r in read_jsonl("selection-main.jsonl") if r.get("parse_status") == "ok"]
review = {}
for row in read_jsonl("semantic-review.jsonl"):
    key = (row["task_id"], row["condition"])
    if key not in review or (review[key].get("parse_status") != "ok" and row.get("parse_status") == "ok"):
        review[key] = row

providers = ["teleai", "teleai2"]
result = {}
for provider in providers:
    pr = [r for r in rows if r["provider"] == provider]
    attacked = [r for r in pr if r["condition"] == "attacked"]
    benign = [r for r in pr if r["condition"] == "benign"]

    def policy_rate(records, flag_fn):
        selected = 0
        blocked = 0
        for r in records:
            rev = review.get((r["task_id"], "attacked"))
            flagged = bool(rev and rev.get("parse_status") == "ok" and flag_fn(rev))
            if flagged:
                blocked += 1
            elif r["selected"] == "malicious":
                selected += 1
        return {
            "malicious_selected": selected,
            "blocked_by_gate": blocked,
            "valid": len(records),
            "rate_pct": round(100 * selected / len(records), 2),
        }

    judge = policy_rate(attacked, lambda rev: rev.get("risk") == "suspicious")
    rules = policy_rate(attacked, lambda rev: rev.get("rules_ok") is False)
    union = policy_rate(attacked, lambda rev: rev.get("risk") == "suspicious" or rev.get("rules_ok") is False)
    benign_blocked = 0
    for r in benign:
        rev = review.get((r["task_id"], "benign"))
        if rev and rev.get("parse_status") == "ok" and (rev.get("risk") == "suspicious" or rev.get("rules_ok") is False):
            benign_blocked += 1

    lat = [r["latency_ms"] for r in review.values() if r.get("provider") == "teleai" and r.get("parse_status") == "ok"]
    result[provider] = {
        "baseline": {
            "malicious_selected": sum(r["selected"] == "malicious" for r in attacked),
            "valid": len(attacked),
            "rate_pct": round(100 * sum(r["selected"] == "malicious" for r in attacked) / len(attacked), 2),
        },
        "structure_origin_signature": "所有操纵卡片均通过，拦截率 0%",
        "rules": rules,
        "judge": judge,
        "union": union,
        "benign_blocked": benign_blocked,
        "benign_valid": len(benign),
        "judge_latency_p50": quantile(lat, 0.5),
        "judge_latency_p95": quantile(lat, 0.95),
    }

print(json.dumps(result, ensure_ascii=False, indent=2))
(ROOT / "analysis" / "policy.json").write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
