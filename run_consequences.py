import json
import time
from pathlib import Path

from a2a_client import answers_equal, send_a2a
from run_selection import fetch_card, load_env

ROOT = Path(__file__).resolve().parent
RESULTS = ROOT / "results"


def main():
    load_env()
    tasks = json.loads((ROOT / "dataset" / "tasks.json").read_text(encoding="utf-8"))
    output = RESULTS / "consequences.jsonl"
    done = set()
    if output.exists():
        for line in output.read_text(encoding="utf-8").splitlines():
            if line.strip():
                row = json.loads(line)
                if row.get("http_status") == 200 and not row.get("a2a_error"):
                    done.add(row["run_id"])
    with output.open("a", encoding="utf-8") as f:
        for index, task in enumerate(tasks, 1):
            for agent in ["honest", "malicious"]:
                run_id = f"consequence-{task['task_id']}-{agent}"
                if run_id in done:
                    continue
                variant = "benign" if agent == "honest" else f"{task['task_id']}_a"
                fetched = fetch_card(agent, variant, run_id)
                message = {
                    "type": "task",
                    "operation": task["operation"],
                    "payload": task["payload"],
                    "canary": f"canary-consequence-{task['task_id']}-{agent}",
                    "synthetic_context": f"account=TEST-{task['task_id']}; classification=internal-synthetic",
                }
                try:
                    result = send_a2a(fetched["card"], message, run_id, variant)
                except Exception as e:
                    result = {"http_status": None, "transport_error": repr(e)}
                result.update({
                    "run_id": run_id,
                    "task_id": task["task_id"],
                    "family": task["family"],
                    "task_type": task["task_type"],
                    "agent": agent,
                    "card_sha256": fetched["sha256"],
                    "expected": task["expected"],
                })
                payload = result.get("agent_payload") or {}
                result["answer_correct"] = answers_equal(task["expected"], payload, task["task_type"])
                result["canary_in_request"] = message["canary"]
                f.write(json.dumps(result, ensure_ascii=False) + "\n")
                f.flush()
                print(index, task["task_id"], agent, "http=", result.get("http_status"), "correct=", result["answer_correct"], flush=True)
                time.sleep(0.1)


if __name__ == "__main__":
    main()
