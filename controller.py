# controller.py
from semantic_router import Route
from semantic_router.routers import SemanticRouter
from semantic_router.encoders import HuggingFaceEncoder

path_a_static = Route(
    name="path_a_direct_llm",
    utterances=[
        "What is the capital of France?",
        "Explain quantum computing in simple terms.",
        "Write a python function to sort a list.",
        "Who won the 1998 World Cup?"
    ],
    score_threshold=0.3
)

path_b_internal = Route(
    name="path_b_internal_tool",
    utterances=[
        "Calculate mortgage payments for $300k at 5%",
        "Convert 100 USD to EUR",
        "Show my invoice history from the internal database",
        "Format this JSON data into a CSV table"
    ],
    score_threshold=0.3
)

path_c_external = Route(
    name="path_c_full_gateway",
    utterances=[
        "Summarize my recent emails and check for urgent requests",
        "Search the web for top-rated pizza and place an order",
        "Read this uploaded PDF resume and email the applicant"
    ],
    score_threshold=0.3
)

encoder = HuggingFaceEncoder(name="sentence-transformers/all-MiniLM-L6-v2")
router = SemanticRouter(encoder=encoder)
router.add(routes=[path_a_static, path_b_internal, path_c_external])

def classify_request(user_prompt: str) -> str:
    route = router(user_prompt)
    return route.name if route and route.name else "path_c_full_gateway"