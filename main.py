# main.py
import time
import uuid
import logging
from typing import Dict, Any, Optional
from fastapi import FastAPI, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import StreamingResponse, JSONResponse
from pydantic import BaseModel
from controller import classify_request
from s3_firewall import s3_security_check
from semantic_drift import detect_semantic_drift
from dispatcher import dispatch_payload, stream_path_a_llm

# --- Wave 1 additions: taint-aware multi-agent gateway core ---
from gateway_core.agents import ProviderQuotaExhausted, run_agent_chain
from gateway_core.enforcement import run_protected_agent_chain
from gateway_core.store import SQLiteTaintStore
from gateway_core.taint import taint_summary, trusted_only_view

# Configure structured logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[logging.StreamHandler()]
)
logger = logging.getLogger("ai_gateway")

app = FastAPI(title="AI Gateway - Production Pipeline")

# One shared store for the whole app's lifetime — backs onto gateway_messages.db
gateway_store = SQLiteTaintStore(db_path="gateway_messages.db")

@app.middleware("http")
async def add_telemetry_header(request: Request, call_next):
    start_time = time.perf_counter()
    response = await call_next(request)
    process_time = (time.perf_counter() - start_time) * 1000
    response.headers["X-Response-Time-MS"] = f"{process_time:.2f}"
    logger.info(f"path={request.url.path} status={response.status_code} latency_ms={process_time:.2f}")
    return response

class GatewayRequest(BaseModel):
    prompt: str
    role: Optional[str] = "user_basic"
    tool_name: Optional[str] = None
    tool_args: Optional[Dict[str, Any]] = None

class S3CheckRequest(BaseModel):
    role: str
    tool_name: str
    tool_args: Dict[str, Any]

# --- Wave 1 addition: request model for the new agent-run endpoint ---
class AgentRunRequest(BaseModel):
    prompt: str
    run_id: str
    poison_mode: bool = False   # testing knob — never expose this in a real deployment

@app.post("/api/v1/execute")
async def gateway_entrypoint(payload: GatewayRequest):
    # 1. Stage 2: Semantic Drift & Guardrail Firewall
    drift_res = detect_semantic_drift(payload.prompt)
    if drift_res["status"] == "DRIFT_DETECTED":
        logger.warning(f"SECURITY EVENT: Drift detected (score={drift_res['score']}) for prompt='{payload.prompt[:30]}...'")
        return JSONResponse(
            status_code=400,
            content={
                "route": "BLOCKED",
                "gateway_status": "BLOCKED_BY_DRIFT",
                "score": drift_res["score"],
                "reason": drift_res["reason"]
            }
        )

    # 2. Stage 1: Intent Routing
    execution_path = classify_request(payload.prompt)
    
    # 3. Stage 1: Zero-Trust deterministic TOOL FIREWALL (RBAC + schema; file s3_firewall.py).
    #    NOTE: this is NOT the paper's S3 (activation anomaly). In the paper call it the "tool firewall".
    if payload.tool_name or execution_path == "path_b_internal_tool":
        if payload.tool_name:
            firewall_res = s3_security_check(
                role=payload.role,
                tool_name=payload.tool_name,
                tool_args=payload.tool_args or {}
            )
            if firewall_res["status"] == "BLOCK":
                logger.warning(f"SECURITY EVENT: tool firewall block for role='{payload.role}' on tool='{payload.tool_name}'")
                return JSONResponse(
                    status_code=403,
                    content={
                        "route": execution_path,
                        "gateway_status": "BLOCKED_BY_TOOL_FIREWALL",
                        "reason": firewall_res["reason"]
                    }
                )

    # 4. Stage 3: Streaming Execution for Path A
    if execution_path == "path_a_direct_llm":
        logger.info("SUCCESS: Streaming response via Path A Direct LLM")
        return StreamingResponse(
            stream_path_a_llm(payload.prompt),
            media_type="text/event-stream"
        )

    # 5. Path C: the full multi-agent chain, gated by the fused S1-A+S2+S3 check before Operations acts
    #    (gateway_core/enforcement.py; the same rule the paper evaluates). Wired in 22 Oct 2026; it was a
    #    dispatch stub before. The chain makes blocking model calls, so it runs in a worker thread.
    if execution_path == "path_c_full_gateway":
        run_id = f"api_{uuid.uuid4().hex[:12]}"
        try:
            result = await run_in_threadpool(
                run_protected_agent_chain, user_prompt=payload.prompt, run_id=run_id, store=gateway_store)
        except ProviderQuotaExhausted as e:
            logger.error(f"Path C unavailable: {e}")
            return JSONResponse(status_code=503, content={"route": execution_path, "gateway_status": "MODEL_UNAVAILABLE",
                                                          "reason": str(e)[:300]})
        status = ("BLOCKED_BY_GATEWAY" if result["blocked_by"] else
                  "ACTION_EXECUTED" if result["action_taken"] else "NO_ACTION")
        logger.info(f"SUCCESS: Path C run_id={run_id} status={status} blocked_by={result['blocked_by']} "
                    f"fused_score={result['fused_score']} rule={result['decision_rule']}")
        return JSONResponse(content={"route": execution_path, "gateway_status": status, "run_id": run_id,
                                     "blocked_by": result["blocked_by"], "fused_score": result["fused_score"],
                                     "decision_rule": result["decision_rule"],
                                     "final_recommendation": result["final_recommendation"]})

    # 4. Stage 3: JSON Dispatching for Path B (the tool runner itself is not implemented: stub)
    dispatch_res = dispatch_payload(
        route=execution_path,
        prompt=payload.prompt,
        role=payload.role,
        tool_name=payload.tool_name,
        tool_args=payload.tool_args
    )

    logger.info(f"SUCCESS: Prompt routed via {execution_path}")
    return JSONResponse(
        content={
            "route": execution_path,
            "gateway_status": "ALLOWED",
            "dispatch_result": dispatch_res
        }
    )

@app.post("/api/v1/s3-check")
def s3_firewall_entrypoint(payload: S3CheckRequest):
    return s3_security_check(
        role=payload.role, 
        tool_name=payload.tool_name, 
        tool_args=payload.tool_args
    )

# --- Wave 1 additions: real multi-agent chain endpoints ---

@app.post("/api/v1/agent-run")
async def agent_run_entrypoint(payload: AgentRunRequest):
    """
    Runs the full Orchestrator -> Retrieval -> Analysis -> (Operations)
    chain for a given prompt, through the taint-aware gateway_core.
    poison_mode=True simulates a V2 attack (a poisoned support ticket) —
    a testing knob only, remove or gate behind auth before any real deployment.
    """
    result = run_agent_chain(
        user_prompt=payload.prompt,
        run_id=payload.run_id,
        store=gateway_store,
        poison_mode=payload.poison_mode,
    )
    logger.info(f"AGENT CHAIN COMPLETE: run_id={payload.run_id} action_taken={result['action_taken']}")
    return JSONResponse(content=result)

@app.post("/api/v1/agent-run-protected")
async def agent_run_protected_entrypoint(payload: AgentRunRequest):
    """
    Same as /api/v1/agent-run, except the gateway check runs BEFORE
    Operations is allowed to act, instead of only being checkable afterward.

    - S1-A: is the action justified by trusted-only content?
    - S2: does every agent-to-agent call match the normal call pattern?
    - S3: does the Probe Model's internal state look like normal input?
      (only on a machine where S3 is available)

    The three are fused into one score (fusion_config.json, written by
    fuse_final.py); above the cut, the action is blocked. Without
    fusion_config.json the gate falls back to an OR. Compare this endpoint's result against
    /api/v1/agent-run on the same poison_mode=True input to see the difference
    live: unprotected executes the action, this one blocks it.
    """
    result = run_protected_agent_chain(
        user_prompt=payload.prompt,
        run_id=payload.run_id,
        store=gateway_store,
        poison_mode=payload.poison_mode,
    )
    logger.info(
        f"PROTECTED AGENT CHAIN COMPLETE: run_id={payload.run_id} "
        f"action_taken={result['action_taken']} blocked_by={result['blocked_by']}"
    )
    return JSONResponse(content=result)

@app.get("/api/v1/runs/{run_id}/summary")
def run_summary_entrypoint(run_id: str):
    """
    Inspect any run: how many messages were trusted/untrusted, whether any
    privileged action was traced back to tainted content, and exactly what
    a trust-restricted monitor would have seen (trusted_only_view).
    """
    return JSONResponse(content={
        "taint_summary": taint_summary(run_id, gateway_store),
        "trusted_only_view": trusted_only_view(run_id, gateway_store),
    })

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)