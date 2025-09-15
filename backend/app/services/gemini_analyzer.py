import google.generativeai as genai
import json
from typing import Dict, Any, List

from app.core.config import settings

def get_gemini_model():
    """
    Configures and returns a Gemini GenerativeModel instance.
    """
    try:
        api_key = "your_gemini_api_key_here"  # Replace with actual key or fetch from secure location
        if not api_key or "AIzaSy" in api_key: # Check for placeholder
            print("[Gemini Analyzer] WARNING: GOOGLE_API_KEY is not set. AI features disabled.")
            return None
            
        genai.configure(api_key=api_key)
        # --- THIS IS FIXED ---
        # Changed 'gemini-1.0-pro' to the more stable 'gemini-pro' model name
        # to resolve the 404 API version error.
        model = genai.GenerativeModel('gemini-pro')
        print("[Gemini Analyzer] Successfully configured Gemini model.")
        return model
    except Exception as e:
        print(f"[Gemini Analyzer] CRITICAL: Could not configure Gemini. Error: {e}")
        return None

def analyze_vulnerability(finding: Dict[str, Any]) -> str:
    model = get_gemini_model()
    if not model:
        return f"**AI Analysis Disabled.**\n\n**Original Evidence:**\n{finding.get('evidence')}"

    prompt = f"""
    You are an expert cybersecurity analyst. Analyze the following vulnerability data and provide a concise, actionable report in markdown format.

    **Vulnerability Data:**
    - Type: {finding.get('type')}
    - URL: {finding.get('url')}
    - Payload Used: {finding.get('payload', 'N/A')}
    - Technical Evidence: {finding.get('evidence', 'N/A')}

    **Instructions:**
    1.  **Explanation:** Explain the vulnerability in this context.
    2.  **Impact:** Describe the potential business impact.
    3.  **Remediation:** Provide clear, step-by-step instructions to fix it. Give code examples if applicable.
    """
    try:
        response = model.generate_content(prompt)
        return response.text
    except Exception as e:
        print(f"[Gemini Analyzer] Error during analysis: {e}")
        return f"**AI Analysis Failed:** An error occurred.\n\n**Original Evidence:**\n{finding.get('evidence')}"

def generate_adaptive_payloads(vuln_type: str, context: Dict[str, Any] = None) -> List[str]:
    model = get_gemini_model()
    if not model:
        return []

    prompt = f"""
    You are a WAF bypass expert. Generate 5 creative, non-standard payloads for a '{vuln_type}' vulnerability.
    Return the response as a JSON array of strings only. Example: ["payload1", "payload2"]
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