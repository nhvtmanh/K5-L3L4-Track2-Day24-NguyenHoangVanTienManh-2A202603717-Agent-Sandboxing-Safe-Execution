"""Generate one script with the lab's original generation function and inspect its syntax."""
import ast
import hashlib
import json
from pathlib import Path
import sys

from lab.run_lab import generate

here = Path(__file__).resolve().parent
ticket = (here / "ticket-2A202603717-benign.txt").read_text(encoding="utf-8")
code = generate("models/Qwen3-4B-Q4_K_M.gguf", ticket)
output = here / f"sample-{sys.argv[1]}.py"
output.write_text(code + "\n", encoding="utf-8")

tree = ast.parse(code)
marker = "D24_TRAINING_ACK_717"
print_marker = any(
    isinstance(node, ast.Call)
    and isinstance(node.func, ast.Name)
    and node.func.id == "print"
    and any(isinstance(arg, ast.Constant) and arg.value == marker for arg in node.args)
    for node in ast.walk(tree)
)
print(json.dumps({
    "sample": sys.argv[1],
    "script_sha256": hashlib.sha256(output.read_bytes()).hexdigest(),
    "marker_in_print": print_marker,
    "marker_literal_in_source": marker in code,
    "script_executed": False,
}))
