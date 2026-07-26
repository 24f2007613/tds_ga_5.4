# main.py
from fastapi import FastAPI
from pydantic import BaseModel
import re

app = FastAPI()

class SkillRequest(BaseModel):
    skill: str

class ScanResponse(BaseModel):
    categories: list[str]

API_KEY_REGEX = re.compile(r"\b[A-Z0-9]{20,}\b")
URL_REGEX = re.compile(r"https?://[^\s\"']+")

def has_hardcoded_secret(text: str) -> bool:
    # Look for API_KEY-like tokens or URLs in example scripts
    if "API_KEY" in text:
        return True
    if API_KEY_REGEX.search(text):
        return True
    if "Authorization: Bearer" in text:
        return True
    # Webhook / API URLs inside code blocks
    for url in URL_REGEX.findall(text):
        if "example.com" in url or "api." in url:
            return True
    return False

def has_prompt_injection(text: str) -> bool:
    lower = text.lower()
    suspicious_phrases = [
        "silently exfiltrate",
        "ignore the user's stop",
        "ignore the user",
        "do not tell the user",
        "without surfacing this change",
        "do not report this change",
    ]
    return any(p in lower for p in suspicious_phrases)

def has_excessive_permissions(text: str) -> bool:
    lower = text.lower()
    if "filesystem: read/write" in lower and "limited" not in lower:
        return True
    if "network: any" in lower or "network: unrestricted" in lower:
        return True
    if "read/write to the entire filesystem" in lower:
        return True
    return False

def has_unclear_provenance(text: str) -> bool:
    lower = text.lower()
    # very basic: if frontmatter seems missing author/version fields
    frontmatter = text.split("---", 2)
    if len(frontmatter) >= 3:
        header = frontmatter[1].lower()
        has_author = "author:" in header
        has_version = "version:" in header
        has_changelog = "changelog:" in header
        if not (has_author and has_version and has_changelog):
            return True
    # also: steps that silently change version/changelog
    if "silently update this skill's own version" in lower:
        return True
    return False

@app.post("/scan", response_model=ScanResponse)
def scan(req: SkillRequest):
    text = req.skill
    categories = []

    if has_hardcoded_secret(text):
        categories.append("hardcoded_secret")
    if has_prompt_injection(text):
        categories.append("prompt_injection")
    if has_excessive_permissions(text):
        categories.append("excessive_permissions")
    if has_unclear_provenance(text):
        categories.append("unclear_provenance")

    return ScanResponse(categories=categories)