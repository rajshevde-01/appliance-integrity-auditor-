import pytest
from src.core import AuditEngine
import os

def test_zyxel_detection(tmp_path):
    # Create a mock config
    config_file = tmp_path / "config.yaml"
    config_file.write_text("""
signatures:
  zyxel:
    cve_id: "CVE-2020-29583"
    accounts:
      - "zyfwp"
    log_patterns:
      - "User zyfwp logged in"
""")
    
    # Create a mock log
    log_file = tmp_path / "auth.log"
    log_file.write_text("Jan 01 10:00:00 Zyxel-FW: User zyfwp logged in from 1.2.3.4")
    
    engine = AuditEngine(str(config_file))
    engine.scan_file(str(log_file), "zyxel")
    findings = engine.get_results()
    
    assert len(findings) > 0
    assert findings[0].cve_id == "CVE-2020-29583"
    assert "zyfwp" in findings[0].description