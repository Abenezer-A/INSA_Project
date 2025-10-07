# backend/app/services/vulnerabilities/checks_js_sinks.py

import esprima
from typing import List, Dict, Set, Tuple

# --- Taint Analysis Configuration ---

# 1. SOURCES: Where user-controlled data comes from.
# We map the object (e.g., 'location') to its properties (e.g., 'hash', 'search').
TAINT_SOURCES = {
    'location': {'hash', 'search', 'href', 'pathname'},
    'document': {'URL', 'documentURI', 'baseURI', 'cookie', 'referrer'},
    'window': {'name'},
}

# 2. SINKS: Dangerous functions/properties that can lead to XSS if they use tainted data.
DANGEROUS_SINKS = {
    'innerHTML', 'outerHTML', 'insertAdjacentHTML', 'write', 'writeln'
}

# 3. SANITIZERS: Functions that might clean data. A finding is weaker if a sanitizer is used.
# This is a basic list; a real-world tool would have a much larger one.
SANITIZERS = {
    'encodeURI', 'encodeURIComponent', 'escape', 'DOMPurify.sanitize'
}


def analyze_js_for_sinks(js_content: str, script_url: str) -> List[Dict]:
    """
    Performs static taint analysis on JavaScript code to find source-to-sink paths
    that could lead to DOM XSS.
    """
    findings = []
    try:
        # Parse the script into an Abstract Syntax Tree (AST) with location info
        tree = esprima.parseScript(js_content, {'loc': True, 'range': True})
    except Exception as e:
        print(f"[JS Taint Analyzer] Could not parse {script_url}: {e}")
        return []

    # --- Taint Analysis Core ---
    tainted_variables: Set[str] = set()
    
    # Use esprima's own traversal utility for a structured walk of the AST
    for node in esprima.walk(tree):
        if not hasattr(node, 'type'):
            continue

        # --- PHASE 1: IDENTIFY AND PROPAGATE TAINT ---

        # Case: `var myVar = location.hash;`
        if node.type == 'VariableDeclarator' and node.init:
            source_name, is_tainted = is_source_tainted(node.init)
            if is_tainted and hasattr(node.id, 'name'):
                tainted_variables.add(node.id.name)

        # Case: `myVar = location.hash;`
        elif node.type == 'AssignmentExpression' and node.right:
            source_name, is_tainted = is_source_tainted(node.right)
            if is_tainted and hasattr(node.left, 'name'):
                tainted_variables.add(node.left.name)

            # Taint propagation: `cleanVar = taintedVar;`
            elif hasattr(node.right, 'name') and node.right.name in tainted_variables:
                 if hasattr(node.left, 'name'):
                    tainted_variables.add(node.left.name)


        # --- PHASE 2: CHECK FOR SINKS ---

        # Case: `element.innerHTML = taintedVar;`
        if node.type == 'AssignmentExpression' and hasattr(node.left, 'property'):
            prop = node.left.property
            if hasattr(prop, 'name') and prop.name in DANGEROUS_SINKS:
                if hasattr(node.right, 'name') and node.right.name in tainted_variables:
                    source_var = node.right.name
                    findings.append(create_finding(script_url, node, prop.name, source_var))

        # Case: `document.write(taintedVar);`
        elif node.type == 'CallExpression' and hasattr(node.callee, 'property'):
            prop = node.callee.property
            if hasattr(prop, 'name') and prop.name in DANGEROUS_SINKS:
                for arg in node.arguments:
                    if hasattr(arg, 'name') and arg.name in tainted_variables:
                        source_var = arg.name
                        findings.append(create_finding(script_url, node, prop.name, source_var))
                        break # Only report once per call

    return findings


def is_source_tainted(node: esprima.nodes.Node) -> Tuple[str, bool]:
    """Checks if an AST node is a known taint source."""
    if node.type == 'MemberExpression' and hasattr(node.object, 'name'):
        obj_name = node.object.name
        if obj_name in TAINT_SOURCES and hasattr(node.property, 'name'):
            prop_name = node.property.name
            if prop_name in TAINT_SOURCES[obj_name]:
                return f"{obj_name}.{prop_name}", True
    return "", False

def create_finding(script_url: str, node: esprima.nodes.Node, sink: str, source_variable: str) -> Dict:
    """Helper to format a consistent finding dictionary."""
    line = node.loc.start.line
    code_snippet = get_code_snippet(node)
    
    return {
        "type": "DOM XSS (Source to Sink)",
        "severity": "HIGH", # Higher confidence now
        "url": script_url,
        "evidence": (
            f"A potential DOM XSS vulnerability was identified. "
            f"Data from a user-controllable source flows into the variable '{source_variable}' "
            f"and is then used by the dangerous sink '.{sink}' on line {line}. "
            f"Code: `{code_snippet}`"
        ),
        "poc": (
            f"Review the code at {script_url}:{line}. "
            f"To test, provide a payload (e.g., `<img src=x onerror=alert(1)>`) in the source "
            f"and observe if it executes. For example, add `#{'your_payload_here'}` to the URL."
        )
    }

def get_code_snippet(node: esprima.nodes.Node) -> str:
    """Extracts the raw code text for a given AST node."""
    # This reconstruction is a simplified representation for the evidence string.
    try:
        if node.type == 'AssignmentExpression':
            left_name = node.left.property.name if hasattr(node.left, 'property') else '...'
            right_name = node.right.name if hasattr(node.right, 'name') else '...'
            return f"{left_name} = {right_name}"
        if node.type == 'CallExpression':
            arg_names = [arg.name if hasattr(arg, 'name') else '...' for arg in node.arguments]
            func_name = node.callee.property.name if hasattr(node.callee, 'property') else '...'
            return f"{func_name}({', '.join(arg_names)})"
    except Exception:
        return "[code snippet unavailable]"
    return "..."