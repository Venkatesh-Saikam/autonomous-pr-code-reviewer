from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)


def test_health_endpoint():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "healthy"


def test_detects_hardcoded_secret_and_eval():
    vulnerable_code = """
API_KEY = "sk-live-secret-token-999"
def run_user_input(cmd):
    return eval(cmd)
"""
    response = client.post("/review", json={"filename": "vuln.py", "code": vulnerable_code})
    assert response.status_code == 200
    data = response.json()
    assert data["summary"]["pr_verdict"] == "REQUEST_CHANGES"
    assert data["summary"]["security_risk"] == "CRITICAL"
    rules = {item["rule"] for item in data["agent_reports"]["security"]["details"]}
    assert "HARDCODED_SECRET" in rules
    assert "UNSAFE_DYNAMIC_EXECUTION" in rules


def test_detects_quadratic_nested_loop():
    slow_code = """
def find_pairs(items):
    pairs = []
    for i in items:
        for j in items:
            pairs.append((i, j))
    return pairs
"""
    response = client.post("/review", json={"filename": "perf.py", "code": slow_code})
    assert response.status_code == 200
    data = response.json()
    assert data["summary"]["pr_verdict"] == "COMMENT"
    assert data["agent_reports"]["performance"]["optimization_needed"] is True


def test_clean_code_approved():
    clean_code = """
def calculate_total(prices: list[float]) -> float:
    return sum(prices)
"""
    response = client.post("/review", json={"filename": "clean.py", "code": clean_code})
    assert response.status_code == 200
    data = response.json()
    assert data["summary"]["pr_verdict"] == "APPROVE"
    assert data["summary"]["total_issues"] == 0
