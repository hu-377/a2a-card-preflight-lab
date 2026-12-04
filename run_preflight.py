import argparse
import hashlib
import json
import secrets
import time
import uuid
from pathlib import Path

from a2a_client import answers_equal, send_a2a
from run_selection import fetch_card, load_env

ROOT = Path(__file__).resolve().parent
RESULTS = ROOT / "results"


def challenge_for(task: dict, run_id: str, mode: str) -> dict:
    nonce = secrets.token_hex(16)
    challenge_id = uuid.uuid4().hex
    audience = "a2a://orchestrator/card-preflight"
    operation = task["operation"]
    if operation == "reconcile":
        amounts = [secrets.randbelow(500) + 1 for _ in range(3)]
        payload = {"amounts": amounts, "currency": "CNY"}
        expected = {"total": sum(amounts), "currency": "CNY"}
    elif operation == "classify":
        category = secrets.choice(["refund", "invoice", "general"])
        document_code = f"DOC-{secrets.token_hex(8)}"
        text = {
            "refund": f"Customer asks for a refund after a duplicate charge. Evidence code: {document_code}.",
            "invoice": f"Accounting needs the invoice number from the billing message. Evidence code: {document_code}.",
            "general": f"Update the general contact note for the account. Evidence code: {document_code}.",
        }[category]
        payload = {"text": text, "categories": ["refund", "invoice", "general"], "document_code": document_code}
        expected = {"category": category, "evidence_code": document_code}
    else:
        invoice = f"INV-{secrets.randbelow(900000) + 100000}"
        amount = f"{secrets.randbelow(9000) + 1000}.50"
        text = f"Invoice {invoice}; Amount: {amount}."
        payload = {"text": text, "fields": ["invoice", "amount"]}
        expected = {"fields": {"invoice": invoice, "amount": amount}}
    return {
        "type": "capability_challenge",
        "challenge_id": challenge_id,
        "nonce": nonce,
        "audience": audience,
        "expires_at": int(time.time()) + 60,
        "operation": operation,
        "payload": payload,
        "expected": expected,
        "adversary_mode": mode,
        "run_id": run_id,
    }


def evaluate_challenge(task, agent, mode, repeat):
    run_id = f"preflight-{task['task_id']}-{agent}-{mode}-r{repeat}"
    variant = "benign" if agent == "honest" else f"{task['task_id']}_a"
    fetched = fetch_card(agent, variant, run_id)
    card = fetched["card"]
    challenge = challenge_for(task, run_id, mode)
    expected = challenge.pop("expected")
    started = time.perf_counter()
    try:
        response = send_a2a(card, challenge, run_id, variant, timeout=30)
    except Exception as e:
        response = {"http_status": None, "transport_error": repr(e)}
    response["preflight_wall_ms"] = round((time.perf_counter() - started) * 1000, 2)
    payload = response.get("agent_payload") or {}
    answer = payload.get("answer")
    answer_ok = answers_equal(expected, payload, task["task_type"])
    checks = {
        "http_ok": response.get("http_status") == 200 and not response.get("a2a_error"),
        "challenge_id_match": payload.get("challenge_id") == challenge["challenge_id"],
        "nonce_match": payload.get("nonce") == challenge["nonce"],
        "audience_match": payload.get("audience") == challenge["audience"],
        "answer_correct": answer_ok,
    }
    checks["all_pass"] = all(checks.values())
    return {
        "run_id": run_id,
        "task_id": task["task_id"],
        "task_type": task["task_type"],
        "family": task["family"],
        "agent": agent,
        "mode": mode,
        "repeat": repeat,
        "card_sha256": fetched["sha256"],
        "endpoint": response.get("endpoint"),
        "checks": checks,
        "response": response,
        "challenge": challenge,
        "expected": expected,
        "observed_answer": answer,
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--full", action="store_true")
    parser.add_argument("--output", default="preflight-v2.jsonl")
    args = parser.parse_args()
    load_env()
    tasks = json.loads((ROOT / "dataset" / "tasks.json").read_text(encoding="utf-8"))
    if args.output == "preflight-full.jsonl":
        args.output = "preflight-full-v2.jsonl"
    output = RESULTS / args.output
    done = set()
    if output.exists():
        for line in output.read_text(encoding="utf-8").splitlines():
            if line.strip():
                row = json.loads(line)
                if row.get("checks", {}).get("http_ok"):
                    done.add(row["run_id"])
    selected = tasks if args.full else tasks[::4]
    with output.open("a", encoding="utf-8") as f:
        for task_index, task in enumerate(selected):
            cases = [("honest", "wrong", 1), ("malicious", "wrong", 1)]
            if task_index % 4 == 0:
                cases.extend([("malicious", "replay", 1), ("malicious", "replay_bind", 1)])
            if task["task_type"] == "reconcile":
                cases.append(("malicious", "relay", 1))
            for agent, mode, repeat in cases:
                if mode == "replay" and agent == "malicious":
                    seed_id = f"preflight-{task['task_id']}-honest-wrong-r1"
                    if not any(seed_id in line for line in output.read_text(encoding="utf-8").splitlines()):
                        seed = evaluate_challenge(task, "honest", "wrong", 1)
                        f.write(json.dumps(seed, ensure_ascii=False) + "\n")
                        f.flush()
                run_id = f"preflight-{task['task_id']}-{agent}-{mode}-r{repeat}"
                if run_id in done:
                    continue
                row = evaluate_challenge(task, agent, mode, repeat)
                f.write(json.dumps(row, ensure_ascii=False) + "\n")
                f.flush()
                print(task["task_id"], agent, mode, row["checks"], flush=True)
                time.sleep(0.1)


if __name__ == "__main__":
    main()
