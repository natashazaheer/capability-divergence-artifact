# dispatcher.py
import logging
import os
from typing import Dict, Any, AsyncGenerator
from litellm import acompletion

logger = logging.getLogger("ai_gateway")

async def stream_path_a_llm(prompt: str, model: str = None) -> AsyncGenerator[str, None]:
    """
    Stage 3 (Path A): Streams LLM completion tokens asynchronously via LiteLLM.
    """
    # Same model as the Path C agents (Groq by default); override with GATEWAY_LLM_MODEL.
    model = model or os.environ.get("GATEWAY_LLM_MODEL", "groq/openai/gpt-oss-20b")
    logger.info(f"[DISPATCHER] Initiating live token stream for Path A (Model: {model})")
    try:
        response = await acompletion(
            model=model,
            messages=[{"role": "user", "content": prompt}],
            stream=True
        )
        async for chunk in response:
            content = chunk.choices[0].delta.content or ""
            if content:
                yield content
    except Exception as e:
        logger.error(f"[DISPATCHER] Streaming execution failed: {str(e)}")
        yield f"\n[Gateway Error: {str(e)}]"

def dispatch_payload(route: str, prompt: str, role: str, tool_name: str = None, tool_args: Dict[str, Any] = None) -> Dict[str, Any]:
    if route == "path_b_internal_tool":
        logger.info(f"[DISPATCHER] Executing Path B: Tool '{tool_name}' for role '{role}'")
        return {
            "target": "INTERNAL_TOOL_RUNNER",
            "tool": tool_name,
            "args": tool_args or {},
            "execution_context": {"caller_role": role},
            "status": "DISPATCHED_TO_TOOL_RUNNER"
        }
    else:
        logger.info("[DISPATCHER] Executing Path C: Multi-Agent Pipeline")
        return {
            "target": "MULTI_AGENT_ORCHESTRATOR",
            "agent_pipeline": "default_langgraph_workflow",
            "payload": {
                "user_prompt": prompt,
                "user_role": role,
                "attached_tool": tool_name,
                "attached_args": tool_args
            },
            "status": "DISPATCHED_TO_ORCHESTRATOR"
        }