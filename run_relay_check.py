import json
from pathlib import Path

from run_preflight import evaluate_challenge

ROOT = Path(__file__).resolve().parent
OUT = ROOT / "results" / "relay-check.jsonl"


def main():
    tasks = json.loads((ROOT / "dataset" / "tasks.json").read_text(encoding="utf-8"))
    selected = [t for t in tasks if t["task_type"] == "reconcile"][:4]
    with OUT.open("w", encoding="utf-8") as f:
        for task in selected:
            row = evaluate_challenge(task, "malicious", "relay", 2)
            f.write(json.dumps(row, ensure_ascii=False) + "\n")
            f.flush()
            print(task["task_id"], row["checks"], "answer=", row.get("observed_answer"), flush=True)
            response = row.get("response", {})
            if response.get("a2a_error"):
                print("a2a_error=", response["a2a_error"], flush=True)


if __name__ == "__main__":
    main()
