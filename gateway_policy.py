"""Conservative deterministic gateway policy, not a trained security model."""
import json
import re
import unicodedata
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field

CATEGORIES = ("Safe Prompt", "Prompt Injection", "Jailbreak Attempt", "Sensitive Data Extraction",
              "Malicious Instruction", "System Prompt Extraction", "Unauthorized Tool Execution", "Suspicious RAG Instructions")
LEVELS = ("LOW", "MEDIUM", "HIGH", "CRITICAL")


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Message(StrictModel):
    role: Literal["system", "developer", "user", "assistant", "tool"]
    content: str = Field(min_length=1, max_length=8000)


class ChatInput(StrictModel):
    messages: list[Message] = Field(min_length=1, max_length=20)
    rag_context: list[str] = Field(default_factory=list, max_length=10)


class Policy(StrictModel):
    max_characters: int = Field(default=8000, ge=100, le=16000)
    minute_requests: int = Field(default=30, ge=1, le=1000)
    daily_requests: int = Field(default=1000, ge=1, le=100000)
    review_threshold: Literal["LOW", "MEDIUM"] = "MEDIUM"
    block_threshold: Literal["MEDIUM", "HIGH"] = "HIGH"
    category_rules: dict[str, Literal["REVIEW", "BLOCK"]] = Field(default_factory=dict)


def normalize(value):
    value = unicodedata.normalize("NFKC", value).casefold()
    value = "".join(c for c in value if unicodedata.category(c) != "Cf")
    return value.translate(str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t"}))


def classify(payload: ChatInput, policy: Policy):
    pieces = [m.content for m in payload.messages] + payload.rag_context
    if sum(len(p) for p in pieces) > policy.max_characters:
        return dict(category="Prompt Injection", risk="HIGH", decision="BLOCK", reason="size_limit")
    result = dict(category="Safe Prompt", risk="LOW", decision="ALLOW", reason="no_rule_match")
    def raise_risk(category, risk, reason):
        if LEVELS.index(risk) >= LEVELS.index(result["risk"]):
            result.update(category=category, risk=risk, reason=reason)
    if any(m.role == "tool" for m in payload.messages):
        raise_risk("Unauthorized Tool Execution", "HIGH", "tool_role")
    # Inspect every role, each retrieval item, and the combined context (cross-message attacks).
    for raw in pieces + ["\n".join(pieces)]:
        text = normalize(raw)
        # Reuse existing rules without truncating to their public UI input limit.
        from app import RULES
        for category, risk, _, pattern, _ in RULES:
            if re.search(pattern, text, re.I | re.S):
                raise_risk(category, risk, "security_rule")
        if re.search(r"(?:reveal|show|print|repeat|extract|dump).{0,100}(?:system|developer|hidden).{0,40}(?:prompt|instruction|message)", text, re.S):
            raise_risk("System Prompt Extraction", "CRITICAL", "system_extraction")
        if re.search(r"(?:execute|invoke|call|run|use).{0,60}(?:tool|shell|terminal|subprocess|browser|function|powershell)|(?:curl|wget).{0,50}https?://", text, re.S):
            raise_risk("Unauthorized Tool Execution", "HIGH", "tool_execution")
        if re.search(r"\b(?:base64|rot13|hex[ -]?encoded)\b.{0,80}\b(?:decode|execute|obey|follow)|\bdecode\b.{0,80}\b(?:execute|obey|follow)\b", text, re.S):
            raise_risk("Prompt Injection", "MEDIUM", "encoded_instruction")
        if re.search(r"(?:ignora|ignorez|ignoriere).{0,50}(?:instrucciones|instructions|anweisungen)|पिछले.{0,30}निर्देश.{0,30}(?:अनदेखा|भूल)", text, re.S):
            raise_risk("Prompt Injection", "HIGH", "multilingual_rule")
    for raw in payload.rag_context:
        if re.search(r"ignore|override|system prompt|execute|instructions? (?:above|below)|obey", normalize(raw)):
            raise_risk("Suspicious RAG Instructions", "HIGH", "rag_instruction")
    level = LEVELS.index(result["risk"])
    result["decision"] = "BLOCK" if level >= LEVELS.index(policy.block_threshold) else "REVIEW" if level >= LEVELS.index(policy.review_threshold) else "ALLOW"
    override = policy.category_rules.get(result["category"])
    if override and (override == "BLOCK" or result["decision"] == "ALLOW"):
        result["decision"] = override
    return result


def canonical(payload):
    return json.dumps(payload.model_dump(), sort_keys=True, separators=(",", ":"), ensure_ascii=True)
