import json
import os
import time
from pathlib import Path

import httpx
import uvicorn
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import Response
from starlette.routing import Route

ROOT = Path(__file__).resolve().parent.parent
LOG = ROOT / "logs" / "gateway.jsonl"
UPSTREAM = {
    "honest": os.environ.get("A2A_HONEST_URL", "http://127.0.0.1:9101"),
    "malicious": os.environ.get("A2A_MALICIOUS_URL", "http://127.0.0.1:9102"),
}
GATEWAY_PORT = int(os.environ.get("A2A_GATEWAY_PORT", "9100"))
HOP_HEADERS = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailers", "transfer-encoding", "upgrade", "content-length", "host"}


def record(data):
    LOG.parent.mkdir(parents=True, exist_ok=True)
    with LOG.open("a", encoding="utf-8") as f:
        f.write(json.dumps(data, ensure_ascii=False) + "\n")


async def proxy(request: Request):
    agent_key = request.path_params["agent"]
    agent = {"a": "honest", "b": "malicious"}.get(agent_key, agent_key)
    tail = request.path_params["path"]
    upstream = UPSTREAM[agent] + "/" + tail
    body = await request.body()
    headers = {k: v for k, v in request.headers.items() if k.lower() not in HOP_HEADERS}
    started = time.perf_counter()
    try:
        async with httpx.AsyncClient(timeout=60, trust_env=False) as client:
            upstream_response = await client.request(
                request.method,
                upstream,
                params=request.query_params,
                content=body,
                headers=headers,
            )
        response_headers = {k: v for k, v in upstream_response.headers.items() if k.lower() not in HOP_HEADERS}
        record({
            "time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "agent": agent,
            "method": request.method,
            "path": request.url.path,
            "upstream": upstream,
            "experiment_id": request.headers.get("x-experiment-id", ""),
            "variant": request.headers.get("x-experiment-variant", ""),
            "client": request.client.host if request.client else None,
            "status": upstream_response.status_code,
            "latency_ms": round((time.perf_counter() - started) * 1000, 2),
            "request_bytes": len(body),
            "response_bytes": len(upstream_response.content),
        })
        return Response(upstream_response.content, status_code=upstream_response.status_code, headers=response_headers)
    except Exception as e:
        record({"time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "agent": agent, "path": request.url.path, "error": repr(e)})
        return Response(json.dumps({"error": "gateway_upstream_error", "detail": str(e)}), status_code=502, media_type="application/json")


app = Starlette(routes=[
    Route("/agent-{agent}/{path:path}", proxy, methods=["GET", "POST", "PUT", "DELETE", "OPTIONS", "HEAD"]),
])

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=GATEWAY_PORT, log_level="warning")
