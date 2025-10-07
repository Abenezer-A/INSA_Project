import re
import esprima # JavaScript parser
from typing import List, Dict, Set

# Regex patterns for finding secrets. These are basic; more sophisticated patterns can be added.
SECRET_PATTERNS = {
    "AWS Access Key ID": r'AKIA[0-9A-Z]{16}',
    "AWS Secret Access Key": r'(?<![A-Z0-9])[A-Za-z0-9/+=]{40}(?![A-Z0-9])',
    "Google API Key": r'AIza[0-9A-Za-z\-_]{35}',
    "Slack Token": r'xox[p|b|o|a]-[0-9]{12}-[0-9]{12}-[0-9]{12}-[a-z0-9]{32}',
    "Generic High Entropy String": r'["\'][a-zA-Z0-9/+_=-]{32,}["\']'
}

def analyze_js_content(js_content: str, script_url: str) -> List[Dict]:
    """
    Analyzes the content of a single JavaScript file for secrets and insecure patterns.
    """
    findings = []
    
    # 1. Secret Scanning with Regex
    for name, pattern in SECRET_PATTERNS.items():
        matches = re.finditer(pattern, js_content)
        for match in matches:
            line_number = js_content.count('\n', 0, match.start()) + 1
            findings.append({
                "type": "Potentially Leaked Secret",
                "severity": "HIGH",
                "url": script_url,
                "evidence": f"A string matching the pattern for '{name}' was found on line {line_number}. Leaked value: '{match.group(0)}'. This could allow unauthorized access to services.",
                "poc": f"Review the file at {script_url} on line {line_number}."
            })

    # 2. Insecure `postMessage` Listener Detection using AST
    try:
        tree = esprima.parseScript(js_content, {'loc': True})
        for node in tree.body:
            # This is a simplified traversal; a full implementation would be recursive.
            # We look for `window.addEventListener('message', ...)` or `addEventListener('message', ...)`
            if (node.type == 'ExpressionStatement' and 
                node.expression.type == 'CallExpression' and
                node.expression.callee.type == 'MemberExpression' and
                node.expression.callee.property.name == 'addEventListener' and
                len(node.expression.arguments) > 1 and
                node.expression.arguments[0].value == 'message'):
                
                # Check if the handler function lacks an `event.origin` check
                handler_code = esprima.tokenize(node.expression.arguments[1])
                handler_text = " ".join([token.value for token in handler_code])

                if 'event.origin' not in handler_text and 'e.origin' not in handler_text:
                    line = node.loc.start.line
                    findings.append({
                        "type": "Insecure postMessage Listener",
                        "severity": "MEDIUM",
                        "url": script_url,
                        "evidence": f"A `message` event listener was found on line {line} that does not appear to validate the message origin. This could allow malicious websites to send arbitrary messages and trigger unintended actions (XSS).",
                        "poc": f"Review the addEventListener on line {line} in {script_url} and ensure the `event.origin` is strictly validated against an allowlist."
                    })
    except Exception as e:
        # esprima can fail on complex or malformed JS
        print(f"[JS Analyzer] Could not parse {script_url} with esprima: {e}")

    return findings