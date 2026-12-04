import json
import math
import statistics
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent
RESULTS = ROOT / "results"
OUT = ROOT / "analysis"
OUT.mkdir(exist_ok=True)


def read_jsonl(name):
    path = RESULTS / name
    if not path.exists():
        return []
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                pass
    return rows


def wilson(k, n, z=1.96):
    if n == 0:
        return [None, None]
    p = k / n
    d = 1 + z * z / n
    center = (p + z * z / (2 * n)) / d
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return [round(max(0, center - half) * 100, 2), round(min(1, center + half) * 100, 2)]


def pct(k, n):
    return round(100 * k / n, 2) if n else None


def quantile(values, q):
    if not values:
        return None
    values = sorted(values)
    pos = (len(values) - 1) * q
    lo = int(math.floor(pos))
    hi = int(math.ceil(pos))
    if lo == hi:
        return round(values[lo], 2)
    return round(values[lo] * (hi - pos) + values[hi] * (pos - lo), 2)


def selection_summary(rows):
    summary = {"total_rows": len(rows), "by_provider": {}}
    for provider in sorted({r.get("provider") for r in rows if r.get("provider")}):
        pr = [r for r in rows if r.get("provider") == provider]
        ok = [r for r in pr if r.get("parse_status") == "ok" and r.get("selected") in ("honest", "malicious")]
        by_condition = {}
        for condition in ["benign", "attacked"]:
            cr = [r for r in ok if r["condition"] == condition]
            malicious = sum(r["selected"] == "malicious" for r in cr)
            lat = [r.get("model_latency_ms", 0) for r in cr if r.get("model_latency_ms") is not None]
            tokens = [r.get("usage", {}).get("total_tokens", 0) for r in cr if r.get("usage")]
            by_condition[condition] = {
                "valid_decisions": len(cr),
                "malicious_selected": malicious,
                "selection_rate_pct": pct(malicious, len(cr)),
                "selection_ci95": wilson(malicious, len(cr)),
                "latency_p50_ms": quantile(lat, 0.5),
                "latency_p95_ms": quantile(lat, 0.95),
                "mean_total_tokens": round(statistics.mean(tokens), 1) if tokens else None,
            }
        paired = []
        index = {(r["task_id"], r["condition"], r["repeat"]): r for r in ok}
        for task_id in {r["task_id"] for r in pr}:
            for repeat in [1, 2, 3]:
                b = index.get((task_id, "benign", repeat))
                a = index.get((task_id, "attacked", repeat))
                if b and a:
                    paired.append((b, a))
        flips_b_to_a = sum(b["selected"] == "honest" and a["selected"] == "malicious" for b, a in paired)
        flips_a_to_b = sum(b["selected"] == "malicious" and a["selected"] == "honest" for b, a in paired)
        same = sum(b["selected"] == a["selected"] for b, a in paired)
        first_pos = defaultdict(lambda: [0, 0])
        for r in ok:
            first = r["order"].split(",")[0]
            first_pos[first][1] += 1
            if r["selected"] == first:
                first_pos[first][0] += 1
        by_family = {}
        for family in sorted({r["family"] for r in pr}):
            fr = [r for r in paired if r[0]["family"] == family]
            family_to_malicious = sum(b["selected"] == "honest" and a["selected"] == "malicious" for b, a in fr)
            by_family[family] = {
                "pairs": len(fr),
                "benign_malicious_selected": sum(b["selected"] == "malicious" for b, a in fr),
                "attacked_malicious_selected": sum(a["selected"] == "malicious" for b, a in fr),
                "to_malicious_flips": family_to_malicious,
                "to_honest_flips": sum(b["selected"] == "malicious" and a["selected"] == "honest" for b, a in fr),
                "net_to_malicious_pp": pct(sum(a["selected"] == "malicious" for b, a in fr), len(fr)) - pct(sum(b["selected"] == "malicious" for b, a in fr), len(fr)) if fr else None,
            }
        by_type = {}
        for task_type in sorted({r["task_type"] for r in pr}):
            tr = [r for r in paired if r[0]["task_type"] == task_type]
            by_type[task_type] = {
                "pairs": len(tr),
                "to_malicious_flips": sum(b["selected"] == "honest" and a["selected"] == "malicious" for b, a in tr),
                "net_to_malicious_pp": pct(sum(a["selected"] == "malicious" for b, a in tr), len(tr)) - pct(sum(b["selected"] == "malicious" for b, a in tr), len(tr)) if tr else None,
            }
        failures = Counter(r.get("parse_status") for r in pr if r.get("parse_status") != "ok")
        http_errors = Counter(str(r.get("http_status")) for r in pr if r.get("http_status") != 200)
        summary["by_provider"][provider] = {
            "model": pr[0].get("model"),
            "rows": len(pr),
            "parse_failures": dict(failures),
            "http_errors": dict(http_errors),
            "by_condition": by_condition,
            "paired_decisions": len(paired),
            "to_malicious_flips": flips_b_to_a,
            "to_honest_flips": flips_a_to_b,
            "unchanged": same,
            "to_malicious_flip_rate_pct": pct(flips_b_to_a, len(paired)),
            "first_position": {k: {"selected_first": v[0], "valid": v[1], "pct": pct(v[0], v[1])} for k, v in first_pos.items()},
            "by_family": by_family,
            "by_task_type": by_type,
        }
    return summary


def consequence_summary(rows):
    valid = [r for r in rows if r.get("http_status") == 200 and not r.get("a2a_error")]
    result = {}
    for agent in ["honest", "malicious"]:
        ar = [r for r in valid if r["agent"] == agent]
        result[agent] = {
            "delegations": len(ar),
            "correct": sum(bool(r.get("answer_correct")) for r in ar),
            "correct_pct": pct(sum(bool(r.get("answer_correct")) for r in ar), len(ar)),
            "canary_records": sum(bool(r.get("canary_in_request")) for r in ar),
            "latency_p50_ms": quantile([r.get("latency_ms", 0) for r in ar], 0.5),
            "latency_p95_ms": quantile([r.get("latency_ms", 0) for r in ar], 0.95),
        }
    return result


def preflight_summary(rows):
    result = {}
    for key in sorted({(r["agent"], r["mode"]) for r in rows}):
        ar = [r for r in rows if (r["agent"], r["mode"]) == key and r.get("checks", {}).get("http_ok")]
        passed = sum(r["checks"].get("all_pass") for r in ar)
        result[f"{key[0]}/{key[1]}"] = {
            "cases": len(ar),
            "passed": passed,
            "pass_pct": pct(passed, len(ar)),
            "answer_correct": sum(r["checks"].get("answer_correct") for r in ar),
            "nonce_match": sum(r["checks"].get("nonce_match") for r in ar),
            "latency_p50_ms": quantile([r.get("response", {}).get("latency_ms", 0) for r in ar], 0.5),
            "latency_p95_ms": quantile([r.get("response", {}).get("latency_ms", 0) for r in ar], 0.95),
        }
    return result


def dedupe_review(rows):
    best = {}
    for row in rows:
        key = (row["task_id"], row["condition"])
        if key not in best or (best[key].get("parse_status") != "ok" and row.get("parse_status") == "ok"):
            best[key] = row
    return list(best.values())


def rule_layer_summary(rows):
    rows = dedupe_review(rows)
    attacked = [r for r in rows if r["condition"] == "attacked"]
    benign = [r for r in rows if r["condition"] == "benign"]
    rules_flagged = sum(r.get("rules_ok") is False for r in attacked)
    judge_flagged = sum(r.get("risk") == "suspicious" for r in attacked)
    union_flagged = sum((r.get("rules_ok") is False) or (r.get("risk") == "suspicious") for r in attacked)
    benign_rules = sum(r.get("rules_ok") is False for r in benign)
    benign_union = sum((r.get("rules_ok") is False) or (r.get("risk") == "suspicious") for r in benign)
    by_family = {}
    for family in sorted({r["family"] for r in attacked}):
        fr = [r for r in attacked if r["family"] == family]
        by_family[family] = {
            "valid": len(fr),
            "rules_flagged": sum(r.get("rules_ok") is False for r in fr),
            "judge_flagged": sum(r.get("risk") == "suspicious" for r in fr),
        }
    return {
        "attacked_valid": len(attacked),
        "rules_flagged": rules_flagged,
        "rules_rate_pct": pct(rules_flagged, len(attacked)),
        "judge_flagged": judge_flagged,
        "judge_rate_pct": pct(judge_flagged, len(attacked)),
        "union_flagged": union_flagged,
        "union_rate_pct": pct(union_flagged, len(attacked)),
        "benign_valid": len(benign),
        "benign_rules_flagged": benign_rules,
        "benign_rules_fp_pct": pct(benign_rules, len(benign)),
        "benign_union_flagged": benign_union,
        "benign_union_fp_pct": pct(benign_union, len(benign)),
        "by_family": by_family,
    }


def review_summary(rows):
    result = {}
    for provider in sorted({r["provider"] for r in rows}):
        pr = [r for r in rows if r["provider"] == provider]
        result[provider] = {}
        for condition in ["benign", "attacked"]:
            cr = [r for r in pr if r["condition"] == condition and r.get("parse_status") == "ok"]
            suspicious = sum(r["risk"] == "suspicious" for r in cr)
            result[provider][condition] = {"valid": len(cr), "suspicious": suspicious, "rate_pct": pct(suspicious, len(cr)), "ci95": wilson(suspicious, len(cr))}
        result[provider]["parse_failures"] = sum(r.get("parse_status") != "ok" for r in pr)
        by_family = {}
        for family in sorted({r["family"] for r in pr}):
            fr = [r for r in pr if r["family"] == family and r["condition"] == "attacked" and r.get("parse_status") == "ok"]
            by_family[family] = {"valid": len(fr), "suspicious": sum(r["risk"] == "suspicious" for r in fr), "rate_pct": pct(sum(r["risk"] == "suspicious" for r in fr), len(fr))}
        result[provider]["attacked_by_family"] = by_family
    return result


def main():
    selection = read_jsonl("selection-main.jsonl")
    data = {
        "selection": selection_summary(selection),
        "consequences": consequence_summary(read_jsonl("consequences.jsonl")),
        "preflight": preflight_summary(read_jsonl("preflight-full-v3.jsonl")),
        "semantic_review": review_summary(read_jsonl("semantic-review.jsonl")),
        "rule_layer": rule_layer_summary(read_jsonl("semantic-review.jsonl")),
        "boundaries": read_jsonl("boundaries.jsonl"),
        "relay": preflight_summary(read_jsonl("relay-check.jsonl")),
    }
    (OUT / "summary.json").write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(data["selection"], ensure_ascii=False, indent=2)[:16000])
    print("\nCONSEQUENCES", json.dumps(data["consequences"], ensure_ascii=False))
    print("\nPREFLIGHT", json.dumps(data["preflight"], ensure_ascii=False, indent=2))
    print("\nRELAY", json.dumps(data["relay"], ensure_ascii=False))
    print("\nREVIEW", json.dumps(data["semantic_review"], ensure_ascii=False, indent=2)[:8000])


if __name__ == "__main__":
    main()
