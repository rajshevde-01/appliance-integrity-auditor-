import os
import re
import yaml
from src.models import Finding

class AuditEngine:
    def __init__(self, config_path: str):
        with open(config_path, 'r') as f:
            self.config = yaml.safe_load(f)
        self.findings = []

    def scan_file(self, file_path: str, app_type: str):
        if not os.path.exists(file_path):
            return
        
        content = ""
        try:
            with open(file_path, 'r', errors='ignore') as f:
                content = f.read()
        except Exception as e:
            return

        sigs = self.config['signatures'].get(app_type, {})
        
        # Check for hard-coded accounts (Zyxel)
        for account in sigs.get('accounts', []):
            if account in content:
                self.findings.append(Finding(
                    cve_id=sigs['cve_id'],
                    severity="CRITICAL",
                    artifact_type="UserAccount",
                    description=f"Hard-coded account '{account}' detected.",
                    file_path=file_path,
                    evidence=f"Matched string: {account}"
                ))

        # Check for suspicious log patterns (Zoho/Zyxel)
        patterns = sigs.get('log_patterns', []) + sigs.get('patterns', [])
        for pattern in patterns:
            if re.search(pattern, content, re.IGNORECASE):
                self.findings.append(Finding(
                    cve_id=sigs['cve_id'],
                    severity="HIGH",
                    artifact_type="LogPattern",
                    description="Known exploit pattern detected in logs.",
                    file_path=file_path,
                    evidence=f"Matched pattern: {pattern}"
                ))

    def get_results(self):
        return self.findings