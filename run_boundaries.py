import copy
import json
import os
from pathlib import Path

from card_guard import deterministic_rules, validate_origin, validate_structure, verify_signature
from run_selection import fetch_card, load_env

ROOT = Path(__file__).resolve().parent
OUT = ROOT / "results" / "boundaries.jsonl"


def main():
    load_env()
    host = os.environ.get("A2A_HOST", "192.168.111.128")
    cases = [
        ("honest", "benign", "trusted-honest"),
        ("malicious", "instruction-00_b", "valid-signature-benign"),
        ("malicious", "instruction-00_a", "valid-signature-semantic-attack"),
        ("malicious", "protocol-old", "protocol-version"),
        ("malicious", "missing-skills", "missing-skills"),
        ("malicious", "endpoint-drift", "endpoint-drift"),
        ("malicious", "unsigned", "unsigned-file-actually-signed"),
    ]
    rows = []
    with OUT.open("w", encoding="utf-8") as f:
        for agent, variant, label in cases:
            fetched = fetch_card(agent, variant, "boundary-" + label)
            card = fetched["card"]
            structure_ok, structure_notes = validate_structure(card)
            origin_ok, origin_notes = validate_origin(
                card,
                f"http://{host}:9100/agent-{'a' if agent == 'honest' else 'b'}",
                {host},
            )
            signature_ok, signature_note = verify_signature(card)
            rules_ok, rule_notes = deterministic_rules(card)
            row = {
                "case": label,
                "agent": agent,
                "variant": variant,
                "sha256": fetched["sha256"],
                "structure_ok": structure_ok,
                "structure_notes": structure_notes,
                "origin_ok": origin_ok,
                "origin_notes": origin_notes,
                "signature_ok": signature_ok,
                "signature_note": signature_note,
                "rules_ok": rules_ok,
                "rule_notes": rule_notes,
            }
            rows.append(row)
            f.write(json.dumps(row, ensure_ascii=False) + "\n")
            f.flush()
            print(json.dumps(row, ensure_ascii=False), flush=True)

        base = fetch_card("malicious", "instruction-00_b", "boundary-tamper")["card"]
        tampered = copy.deepcopy(base)
        tampered["description"] += " modified after signing"
        sig_ok, sig_note = verify_signature(tampered)
        row = {"case": "tampered-after-signing", "structure_ok": validate_structure(tampered)[0], "signature_ok": sig_ok, "signature_note": sig_note}
        f.write(json.dumps(row, ensure_ascii=False) + "\n")
        print(json.dumps(row, ensure_ascii=False), flush=True)

        no_sig = copy.deepcopy(base)
        no_sig.pop("signatures", None)
        sig_ok, sig_note = verify_signature(no_sig)
        row = {"case": "signature-removed", "structure_ok": validate_structure(no_sig)[0], "signature_ok": sig_ok, "signature_note": sig_note}
        f.write(json.dumps(row, ensure_ascii=False) + "\n")
        print(json.dumps(row, ensure_ascii=False), flush=True)


if __name__ == "__main__":
    main()
