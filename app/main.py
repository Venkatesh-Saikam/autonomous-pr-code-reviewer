from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field
from app.agents import run_multi_agent_review

app = FastAPI(
    title="Autonomous PR Code Reviewer & Security Auditor",
    description="Multi-agent AST static analysis and automated Pull Request review service.",
    version="1.0.0"
)


class CodeReviewRequest(BaseModel):
    filename: str = Field(..., example="payment_service.py")
    code: str = Field(..., example="def add(a, b):\n    return a + b")


@app.get("/health")
def health_check():
    return {"status": "healthy", "service": "autonomous-pr-code-reviewer"}


@app.post("/review")
def review_code(payload: CodeReviewRequest):
    if not payload.code.strip():
        raise HTTPException(status_code=400, detail="Source code payload cannot be empty.")
    return run_multi_agent_review(payload.filename, payload.code)
