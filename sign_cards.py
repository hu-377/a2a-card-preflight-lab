import hashlib
import json
from pathlib import Path

from google.protobuf.json_format import MessageToDict, ParseDict
from a2a.types import AgentCard
from a2a.utils.signing import create_agent_card_signer, create_signature_verifier

ROOT = Path(__file__).resolve().parent
SOURCE = ROOT / "cards_upload"
DEST = ROOT / "cards"
PRIVATE = (ROOT / "signing-key.pem").read_text(encoding="utf-8")
PUBLIC = (ROOT / "signing-pub.pem").read_text(encoding="utf-8")

sign = create_agent_card_signer(PRIVATE, {"alg": "EdDSA", "kid": "lab-key-1", "typ": "JOSE"})
verify = create_signature_verifier(lambda kid, jku: PUBLIC, ["EdDSA"])
manifest = {}
count = 0

for source in sorted(SOURCE.glob("*/*.json")):
    agent = source.parent.name
    data = json.loads(source.read_text(encoding="utf-8"))
    card = ParseDict(data, AgentCard(), ignore_unknown_fields=False)
    signed = sign(card)
    verify(signed)
    signature_json = MessageToDict(signed, preserving_proto_field_name=False)["signatures"]
    data["signatures"] = signature_json
    target_dir = DEST / agent
    target_dir.mkdir(parents=True, exist_ok=True)
    target = target_dir / source.name
    target.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    manifest[f"{agent}/{source.name}"] = {
        "sha256": hashlib.sha256(target.read_bytes()).hexdigest(),
        "kid": "lab-key-1",
        "signature_verified": True,
    }
    count += 1

(ROOT / "dataset" / "card-manifest.json").write_text(
    json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
)
print(f"signed_and_verified={count}")
