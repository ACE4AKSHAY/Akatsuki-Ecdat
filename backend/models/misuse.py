"""Secret-free additive M1 evidence contract, shared at scanner/API boundaries."""
from typing import Literal, Optional

from pydantic import BaseModel, ConfigDict, Field


class MisuseFacts(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ruleId: Literal["hardcoded-key", "hardcoded-secret", "weak-random", "ecb-mode", "constant-iv"]
    identity: str = Field(pattern=r"^m1-[0-9a-f]{20}$")
    certainty: Literal["observed", "potential"]
    cwe: Literal["CWE-321", "CWE-798", "CWE-338", "CWE-327", "CWE-329", "CWE-1204"]
    title: str
    explanation: str
    remediation: str
    limitation: str
    materialType: Optional[Literal["secret-key", "private-key", "credential", "token", "initialization-vector", "nonce"]] = None
    sourceLine: int = Field(ge=1)
    sinkLine: Optional[int] = Field(None, ge=1)
    traceDepth: int = Field(ge=0, le=32)
    byteLength: Optional[int] = Field(None, ge=0, le=8192)
    entropyBitsPerByte: Optional[float] = Field(None, ge=0, le=8)


def validate_misuse(value):
    return MisuseFacts.model_validate(value).model_dump(exclude_none=True) if value is not None else None
