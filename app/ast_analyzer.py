import ast
import re
from typing import List, Dict, Any

SECRET_PATTERNS = re.compile(r"(api_key|secret|password|token|private_key|auth)", re.IGNORECASE)
DANGEROUS_CALLS = {"eval", "exec", "compile", "__import__"}


class ASTCodeAnalyzer(ast.NodeVisitor):
    """Parses Python AST to detect security flaws and time-complexity bottlenecks."""

    def __init__(self) -> None:
        self.findings: List[Dict[str, Any]] = []
        self._loop_depth = 0

    def visit_Assign(self, node: ast.Assign) -> None:
        for target in node.targets:
            if isinstance(target, ast.Name) and SECRET_PATTERNS.search(target.id):
                if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                    if len(node.value.value) >= 6:
                        self.findings.append({
                            "line": node.lineno,
                            "category": "SECURITY",
                            "severity": "HIGH",
                            "rule": "HARDCODED_SECRET",
                            "message": f"Hardcoded credential detected in variable '{target.id}'.",
                            "suggestion": f"Load '{target.id}' from environment variables using os.getenv('{target.id.upper()}')."
                        })
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        func_name = None
        if isinstance(node.func, ast.Name):
            func_name = node.func.id
        elif isinstance(node.func, ast.Attribute):
            func_name = node.func.attr

        if func_name in DANGEROUS_CALLS:
            self.findings.append({
                "line": node.lineno,
                "category": "SECURITY",
                "severity": "CRITICAL",
                "rule": "UNSAFE_DYNAMIC_EXECUTION",
                "message": f"Use of '{func_name}()' exposes the application to arbitrary code execution.",
                "suggestion": "Replace dynamic execution with ast.literal_eval() or explicit dispatch mapping."
            })

        if func_name == "execute" and node.args:
            arg = node.args[0]
            if isinstance(arg, (ast.JoinedStr, ast.BinOp)):
                self.findings.append({
                    "line": node.lineno,
                    "category": "SECURITY",
                    "severity": "CRITICAL",
                    "rule": "SQL_INJECTION_RISK",
                    "message": "Potential SQL injection via string formatting inside database execute().",
                    "suggestion": "Use parameterized queries (e.g., cursor.execute('SELECT * FROM users WHERE id = ?', (user_id,)))."
                })

        self.generic_visit(node)

    def visit_For(self, node: ast.For) -> None:
        self._loop_depth += 1
        if self._loop_depth >= 2:
            self.findings.append({
                "line": node.lineno,
                "category": "PERFORMANCE",
                "severity": "MEDIUM",
                "rule": "QUADRATIC_TIME_COMPLEXITY",
                "message": f"Nested loop detected (depth={self._loop_depth}), risking O(N^{self._loop_depth}) time complexity.",
                "suggestion": "Refactor inner lookup using a hash map (dict) or set to achieve O(N) linear time."
            })
        self.generic_visit(node)
        self._loop_depth -= 1

    def visit_While(self, node: ast.While) -> None:
        self._loop_depth += 1
        if self._loop_depth >= 2:
            self.findings.append({
                "line": node.lineno,
                "category": "PERFORMANCE",
                "severity": "MEDIUM",
                "rule": "NESTED_WHILE_COMPLEXITY",
                "message": f"Nested while-loop detected (depth={self._loop_depth}).",
                "suggestion": "Evaluate loop termination bounds and consider pre-indexing data structures."
            })
        self.generic_visit(node)
        self._loop_depth -= 1


def analyze_source_code(source_code: str) -> Dict[str, Any]:
    """Runs AST static analysis and returns structured findings."""
    try:
        tree = ast.parse(source_code)
    except SyntaxError as exc:
        return {
            "valid_syntax": False,
            "error": f"SyntaxError at line {exc.lineno}: {exc.msg}",
            "findings": []
        }

    analyzer = ASTCodeAnalyzer()
    analyzer.visit(tree)
    return {
        "valid_syntax": True,
        "total_issues": len(analyzer.findings),
        "findings": analyzer.findings
    }
