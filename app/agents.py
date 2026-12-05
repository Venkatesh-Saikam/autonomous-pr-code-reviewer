from typing import Dict, Any, List
from app.ast_analyzer import analyze_source_code


class SecurityAuditorAgent:
    """Evaluates security vulnerabilities and assigns risk severity."""

    def review(self, findings: List[Dict[str, Any]]) -> Dict[str, Any]:
        sec_issues = [f for f in findings if f["category"] == "SECURITY"]
        critical_count = sum(1 for f in sec_issues if f["severity"] == "CRITICAL")
        risk_level = "CRITICAL" if critical_count > 0 else ("HIGH" if sec_issues else "LOW")
        return {
            "agent": "SecurityAuditorAgent",
            "risk_level": risk_level,
            "issues_found": len(sec_issues),
            "details": sec_issues
        }


class PerformanceOptimizationAgent:
    """Identifies Big-O algorithmic bottlenecks and memory/runtime inefficiencies."""

    def review(self, findings: List[Dict[str, Any]]) -> Dict[str, Any]:
        perf_issues = [f for f in findings if f["category"] == "PERFORMANCE"]
        return {
            "agent": "PerformanceOptimizationAgent",
            "optimization_needed": len(perf_issues) > 0,
            "issues_found": len(perf_issues),
            "details": perf_issues
        }


class AutoPatchSynthesizer:
    """Generates actionable remediation patches and PR approval verdicts."""

    def synthesize(self, filename: str, sec_report: Dict[str, Any], perf_report: Dict[str, Any]) -> Dict[str, Any]:
        all_issues = sec_report["details"] + perf_report["details"]
        verdict = "REQUEST_CHANGES" if sec_report["risk_level"] in {"CRITICAL", "HIGH"} else (
            "COMMENT" if perf_report["optimization_needed"] else "APPROVE"
        )
        patches = [
            f"Line {item['line']} [{item['rule']}]: {item['suggestion']}"
            for item in all_issues
        ]
        return {
            "agent": "AutoPatchSynthesizer",
            "filename": filename,
            "pr_verdict": verdict,
            "recommended_patches": patches
        }


def run_multi_agent_review(filename: str, source_code: str) -> Dict[str, Any]:
    """Coordinates AST static analysis across specialized review agents."""
    ast_result = analyze_source_code(source_code)
    if not ast_result.get("valid_syntax", False):
        return {
            "status": "FAILED_SYNTAX",
            "filename": filename,
            "error": ast_result.get("error")
        }

    findings = ast_result["findings"]
    sec_report = SecurityAuditorAgent().review(findings)
    perf_report = PerformanceOptimizationAgent().review(findings)
    patch_report = AutoPatchSynthesizer().synthesize(filename, sec_report, perf_report)

    return {
        "status": "COMPLETED",
        "filename": filename,
        "summary": {
            "total_issues": len(findings),
            "pr_verdict": patch_report["pr_verdict"],
            "security_risk": sec_report["risk_level"]
        },
        "agent_reports": {
            "security": sec_report,
            "performance": perf_report,
            "auto_patch": patch_report
        }
    }
