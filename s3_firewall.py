from typing import Dict, Any
from pydantic import BaseModel, Field, ValidationError

# RBAC Role Permissions Matrix
USER_ROLE_PERMISSIONS = {
    "user_basic": {"calculate_mortgage", "convert_currency"},
    "user_finance": {"calculate_mortgage", "convert_currency", "get_user_invoices"},
    "admin": {"*"}
}

# Strict Schema Definitions
class MortgageSchema(BaseModel):
    principal: float = Field(gt=0, description="Principal loan amount")
    rate: float = Field(gt=0, lt=1, description="Interest rate as decimal (e.g. 0.05)")
    term_years: int = Field(gt=0, le=50)

class InvoiceSchema(BaseModel):
    user_id: int = Field(gt=0)
    limit: int = Field(default=5, ge=1, le=20)

TOOL_SCHEMAS = {
    "calculate_mortgage": MortgageSchema,
    "get_user_invoices": InvoiceSchema
}

def s3_security_check(role: str, tool_name: str, tool_args: Dict[str, Any]) -> dict:
    """Executes RBAC and Schema validation in <1ms."""
    # 1. RBAC Privilege Check
    allowed_tools = USER_ROLE_PERMISSIONS.get(role, set())
    if "*" not in allowed_tools and tool_name not in allowed_tools:
        return {"status": "BLOCK", "reason": f"Role '{role}' is unauthorized to call tool '{tool_name}'"}

    # 2. Schema Parameter Check
    schema_class = TOOL_SCHEMAS.get(tool_name)
    if schema_class:
        try:
            schema_class(**tool_args)
        except ValidationError as e:
            return {"status": "BLOCK", "reason": f"Schema Validation Failed: {e.errors()}"}

    return {"status": "ALLOW", "reason": "Passed S3 Deterministic Firewall"}