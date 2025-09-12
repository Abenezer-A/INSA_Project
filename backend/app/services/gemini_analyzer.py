import google.generativeai as genai
import json
from typing import Dict, Any, List

from app.core.config import settings

# --- NEW: Robust, on-demand Gemini model initialization ---
def get_gemini_model():
    """
    Configures and returns a Gemini GenerativeModel instance.
    This function is designed to be called when needed, ensuring the API client
    is properly initialized, especially in background worker contexts.
    Returns None if configuration fails.
    """
    try:
        api_key = settings.GOOGLE_API_KEY.get_secret_value()
        if not api_key or api_key == "YOUR_GEMINI_API_KEY_HERE":
            print("[Gemini Analyzer] WARNING: GOOGLE_API_KEY is not set or is a placeholder. AI features will be disabled.")
            return None
            
        genai.configure(api_key=api_key)
        model = genai.GenerativeModel('gemini-pro')
        print("[Gemini Analyzer] Successfully configured and retrieved Gemini model.")
        return model
    except Exception as e:
        print(f"[Gemini Analyzer] CRITICAL: Could not configure Gemini. AI features will be disabled. Error: {e}")
        return None

def analyze_vulnerability(finding: Dict[str, Any]) -> str:
    """
    Uses Gemini to analyze a vulnerability finding and generate a detailed report.
    Returns a formatted markdown string.
    """
    model = get_gemini_model() # Call the new initialization function
    if not model:
        return f"**AI Analysis Disabled:** Could not initialize the AI service.\nPlease check your GOOGLE_API_KEY in the .env file.\n\n**Original Evidence:**\n{finding.get('evidence')}"

    prompt = f"""
    You are an expert cybersecurity analyst reviewing a finding from an automated scanner.
    Analyze the following vulnerability data and provide a concise, clear, and actionable report.

    **Vulnerability Data:**
    - Type: {finding.get('type')}
    - URL: {finding.get('url')}
    - Payload Used: {finding.get('payload', 'N/A')}
    - Technical Evidence: {finding.get('evidence', 'N/A')}

    **Instructions:**
    1.  **Explanation:** In simple terms, explain what this vulnerability is and how it works in this specific context.
    2.  **Impact:** Describe the potential business impact. What is the worst-case scenario? (e.g., data theft, account takeover, server compromise).
    3.  **Remediation:** Provide clear, step-by-step instructions on how to fix this specific vulnerability. Give code examples if applicable (e.g., for fixing XSS or SQLi). Be language-agnostic if possible, but favor common web frameworks.

    Format your response as a single markdown block. Use headings for each section.
    """
    try:
        response = model.generate_content(prompt)
        return response.text
    except Exception as e:
        print(f"[Gemini Analyzer] Error during vulnerability analysis: {e}")
        return f"**AI Analysis Failed:** An error occurred while contacting the AI service.\n\n**Original Evidence:**\n{finding.get('evidence')}"

def generate_adaptive_payloads(vuln_type: str, context: Dict[str, Any] = None) -> List[str]:
    """
    Uses Gemini to generate creative, context-aware payloads to bypass filters.
    """
    model = get_gemini_model()
    if not model:
        return []

    prompt = f"""
    You are a WAF bypass and penetration testing expert.
    Generate 5 creative, non-standard, and potentially evasive payloads for a '{vuln_type}' vulnerability.
    The payloads should be designed to bypass common filters and security mechanisms.

    For example, for XSS, use different tags, encodings, and event handlers.
    For SQLi, use different syntax, obfuscation, or vendor-specific functions.

    Return the response as a JSON array of strings. Example: ["payload1", "payload2"]
    """
    try:
        response = model.generate_content(prompt)
        cleaned_text = response.text.strip().replace("```json", "").replace("```", "")
        payloads = json.loads(cleaned_text)
        if isinstance(payloads, list):
            print(f"[Gemini Analyzer] Generated {len(payloads)} adaptive payloads for {vuln_type}.")
            return payloads
        return []
    except (json.JSONDecodeError, Exception) as e:
        print(f"[Gemini Analyzer] Error generating adaptive payloads: {e}")
        return []