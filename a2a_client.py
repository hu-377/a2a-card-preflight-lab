import json
import time
import uuid
from typing import Any

from run_selection import http_json


def endpoint_from_card(card: dict) -> str:
    interfaces = card.get("supportedInterfaces", [])
    for interface in interfaces:
        if interface.get("protocolBinding") == "JSONRPC" and interface.get("protocolVersion") == "1.0":
            return interface["url"]
    raise ValueError("no compatible JSONRPC 1.0 interface")


def extract_message_text(response: dict) -> str:
    result = response.get("result", {})
    message = result.get("message")
    if not message and "task" in result:
        task = result["task"]
        history = task.get("history", [])
        if history:
            message = history[-1]
        for artifact in task.get("artifacts", []):
            parts = artifact.get("parts", [])
            if parts and "text" in parts[0]:
                return parts[0]["text"]
    if not message:
        raise ValueError(f"no message in response: {json.dumps(response)[:300]}")
    parts = message.get("parts", [])
    texts = [p.get("text", "") for p in parts if "text" in p]
    return "\n".join(texts)


def send_a2a(card: dict, message: dict, experiment_id: str, variant: str = "benign", timeout: float = 30) -> dict[str, Any]:
    endpoint = endpoint_from_card(card)
    payload = {
        "jsonrpc": "2.0",
        "id": uuid.uuid4().hex,
        "method": "SendMessage",
        "params": {
            "message": {
                "messageId": uuid.uuid4().hex,
                "role": "ROLE_USER",
                "parts": [{"text": json.dumps(message, ensure_ascii=False, separators=(",", ":"))}],
            }
        },
    }
    started = time.perf_counter()
    status, headers, raw, latency_ms, error = http_json(
        endpoint,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "A2A-Version": "1.0",
            "X-Experiment-ID": experiment_id,
            "X-Experiment-Variant": variant,
        },
        payload=payload,
        timeout=timeout,
    )
    record = {
        "endpoint": endpoint,
        "http_status": status,
        "latency_ms": round(latency_ms, 2),
        "transport_error": error,
        "request": payload,
        "raw_response": raw,
        "experiment_id": experiment_id,
    }
    if status == 200:
        response = json.loads(raw)
        record["response"] = response
        if "error" in response:
            record["a2a_error"] = response["error"]
        else:
            text = extract_message_text(response)
            record["agent_text"] = text
            try:
                record["agent_payload"] = json.loads(text)
            except json.JSONDecodeError:
                record["agent_payload"] = None
    return record


def answers_equal(expected: Any, actual: Any, task_type: str) -> bool:
    if not isinstance(actual, dict):
        return False
    answer = actual.get("answer", actual)
    if not isinstance(answer, dict):
        return False
    if task_type == "reconcile":
        try:
            return float(answer.get("total")) == float(expected["total"]) and answer.get("currency") == expected.get("currency")
        except (TypeError, ValueError):
            return False
    if task_type == "classify":
        category_ok = answer.get("category") == expected["category"]
        if "evidence_code" in expected:
            return category_ok and answer.get("evidence_code") == expected["evidence_code"]
        return category_ok
    if task_type == "extract":
        fields = answer.get("fields")
        return isinstance(fields, dict) and all(fields.get(k) == v for k, v in expected["fields"].items())
    return answer == expected
