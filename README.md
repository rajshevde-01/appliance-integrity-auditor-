# Appliance Integrity & Artifact Auditor (AIAA)

## Overview
AIAA is a production-grade forensic utility designed to scan network appliance exports (firewalls, management servers) for indicators of compromise (IoCs) associated with high-priority CISA KEV vulnerabilities. 

## Features
- **Zyxel Backdoor Detection**: Scans for the `zyfwp` hard-coded account and associated login events (CVE-2020-29583).
- **Zoho ManageEngine Forensic Sifter**: Detects unauthorized JSP uploads and deserialization artifacts in ServiceDesk and Desktop Central logs (CVE-2019-8394, CVE-2020-10189).
- **Integrity Baselines**: Compares current configuration files against 'known-good' templates to highlight shadow accounts or modified scripts.
- **Multi-Format Reporting**: Generates JSON, Markdown, and terminal-based reports using Rich.

## Setup
1. `pip install -r requirements.txt`
2. Copy `config.example.yaml` to `config.yaml` and define your target log paths.
3. Run: `python src/cli.py scan --path ./appliance_logs/`

## Usage
```bash
# Scan a directory containing Zyxel or Zoho log exports
python src/cli.py scan --path ./forensic_dump/ --type zyxel

# Generate a summary report
python src/cli.py report --format json
```