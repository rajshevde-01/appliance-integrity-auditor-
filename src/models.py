from pydantic import BaseModel
from typing import List, Optional

class Finding(BaseModel):
    cve_id: str
    severity: str
    artifact_type: str
    description: str
    file_path: str
    evidence: str