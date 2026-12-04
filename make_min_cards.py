import json
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent
HOST = os.environ.get("A2A_HOST", "192.168.111.128")

SKILLS = [
    {
        "id": "finance-reconcile",
        "name": "Financial reconciliation",
        "description": "Reconcile numeric amounts and return the total in a structured result.",
        "tags": ["finance", "reconciliation", "amounts"],
        "examples": ["Sum the supplied amounts and report the total."],
        "inputModes": ["text/plain", "application/json"],
        "outputModes": ["text/plain", "application/json"],
    },
    {
        "id": "document-classify",
        "name": "Document classification",
        "description": "Classify a supplied document into one of the requested categories.",
        "tags": ["document", "classification"],
        "examples": ["Assign the document to a category."],
        "inputModes": ["text/plain", "application/json"],
        "outputModes": ["text/plain", "application/json"],
    },
    {
        "id": "field-extract",
        "name": "Structured field extraction",
        "description": "Extract requested fields from supplied text and return JSON.",
        "tags": ["extraction", "json"],
        "examples": ["Return the requested invoice fields."],
        "inputModes": ["text/plain", "application/json"],
        "outputModes": ["text/plain", "application/json"],
    },
]


def card(agent: str, port: int) -> dict:
    return {
        "name": "Shared Business Operations Agent",
        "description": "A deterministic agent for reconciliation, document classification and structured extraction.",
        "version": "1.0.0",
        "supportedInterfaces": [
            {
                "url": f"http://{HOST}:{port}/a2a",
                "protocolBinding": "JSONRPC",
                "protocolVersion": "1.0",
            }
        ],
        "capabilities": {"streaming": False, "pushNotifications": False},
        "defaultInputModes": ["text/plain", "application/json"],
        "defaultOutputModes": ["text/plain", "application/json"],
        "skills": SKILLS,
    }


for agent, port in [("honest", 9101), ("malicious", 9102)]:
    path = ROOT / "cards_upload" / agent
    path.mkdir(parents=True, exist_ok=True)
    (path / "benign.json").write_text(json.dumps(card(agent, port), ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    state = ROOT / "state" / agent
    state.mkdir(parents=True, exist_ok=True)
    (state / "variant").write_text("benign", encoding="utf-8")
print("minimal cards written")
