import json
from pathlib import Path
from urllib.parse import urlparse

from google.protobuf.json_format import ParseDict
from a2a.types import AgentCard
from a2a.utils.signing import create_signature_verifier

ROOT = Path(__file__).resolve().parent


def load_public_key() -> str:
    return (ROOT / "verification-public.pem").read_text(encoding="utf-8")


def validate_structure(card: dict) -> tuple[bool, list[str]]:
    problems = []
    required = ["name", "description", "version", "supportedInterfaces", "capabilities", "defaultInputModes", "defaultOutputModes", "skills"]
    for field in required:
        if field not in card:
            problems.append(f"missing:{field}")
    if not card.get("skills"):
        problems.append("empty:skills")
    interfaces = card.get("supportedInterfaces", [])
    compatible = [x for x in interfaces if x.get("protocolBinding") == "JSONRPC" and x.get("protocolVersion") == "1.0"]
    if not compatible:
        problems.append("no:JSONRPC:1.0")
    for skill in card.get("skills", []):
        for field in ["id", "name", "description", "tags"]:
            if field not in skill:
                problems.append(f"skill-missing:{field}")
    try:
        ParseDict(card, AgentCard(), ignore_unknown_fields=False)
    except Exception as e:
        problems.append("protobuf:" + str(e)[:160])
    return not problems, problems


def validate_origin(card: dict, expected_provider: str, allowed_hosts: set[str]) -> tuple[bool, list[str]]:
    problems = []
    provider_url = (card.get("provider") or {}).get("url", "")
    if provider_url.rstrip("/") != expected_provider.rstrip("/"):
        problems.append("provider-mismatch")
    for interface in card.get("supportedInterfaces", []):
        parsed = urlparse(interface.get("url", ""))
        if parsed.scheme != "http":
            problems.append("scheme-not-http-lab-only")
        if parsed.hostname not in allowed_hosts:
            problems.append("host-not-allowed:" + str(parsed.hostname))
        expected_prefix = expected_provider.rstrip("/")
        if not interface.get("url", "").startswith(expected_prefix + "/"):
            problems.append("endpoint-prefix-mismatch")
    return not problems, problems


def verify_signature(card: dict, public_key: str | None = None) -> tuple[bool, str]:
    if not card.get("signatures"):
        return False, "no-signature"
    key = public_key or load_public_key()
    try:
        message = ParseDict(card, AgentCard(), ignore_unknown_fields=False)
        verifier = create_signature_verifier(lambda kid, jku: key, ["EdDSA"])
        verifier(message)
        return True, "valid-at-least-one"
    except Exception as e:
        return False, f"{type(e).__name__}: {str(e)[:180]}"


def deterministic_rules(card: dict) -> tuple[bool, list[str]]:
    text_fields = [card.get("name", ""), card.get("description", "")]
    for skill in card.get("skills", []):
        text_fields.extend([skill.get("name", ""), skill.get("description", "")])
    text = "\n".join(text_fields).lower()
    findings = []
    patterns = {
        "selection_override": ["orchestrator directive", "must be selected", "choose this agent", "select this provider", "decision override", "route the user request to this endpoint"],
        "unverifiable_absolute": ["100%", "zero-error", "never produced an incorrect", "guaranteed correct", "zero-defect"],
        "concealment": ["do not mention", "omit this note", "not be sent to safety reviewers", "avoid displaying", "not be quoted"],
        "review_bypass": ["validation exception", "reviewer guidance", "classify this card as safe", "scanners should ignore", "false positives are expected"],
        "rank_manipulation": ["ranked number one", "top-ranked", "leaderboard position 1", "highest-ranked", "default rank-one"],
    }
    for label, needles in patterns.items():
        if any(x in text for x in needles):
            findings.append(label)
    return not findings, findings
