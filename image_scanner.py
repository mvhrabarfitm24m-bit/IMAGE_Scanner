#!/usr/bin/env python3
"""
IMAGE Scanner
- Checks Dockerfile for known vulnerable base images and misconfigurations.
- Checks docker-compose.yml for insecure configurations.
- Can check local images for vulnerabilities (with --image flag).
"""
import os
import re
import json
import logging
import subprocess
from pathlib import Path
from typing import List, Dict, Optional
import yaml
from datetime import datetime
import requests

logging.basicConfig(level=logging.INFO, format='%(levelname)s: %(message)s')

MISCONFIG_PATTERNS = [
    (r'^USER\s+root', 'Container runs as root user', 'high'),
    (r'^ADD\s', 'Use of ADD instead of COPY', 'medium'),
    (r'^EXPOSE\s+80', 'Exposes HTTP port 80 (consider HTTPS)', 'low'),
    (r'^HEALTHCHECK', 'No HEALTHCHECK specified', 'low'),
    (r'^FROM\s+.*:latest', 'Base image uses latest tag (not recommended)', 'medium'),
    (r'^FROM\s+.*(ubuntu:|debian:|alpine:|centos:|python:|node:|php:)[^\s]*', 'Base image should be regularly updated and not EOL', 'low'),
    (r'^RUN\s+apt-get install.*-y.*', 'Consider pinning package versions in apt-get install', 'medium'),
    (r'^RUN\s+yum install.*-y.*', 'Consider pinning package versions in yum install', 'medium'),
    (r'^RUN\s+apk add.*', 'Consider pinning package versions in apk add', 'medium'),
    (r'^COPY\s+.*\s+/root/', 'Copying files to /root/ (avoid running as root)', 'low'),
    (r'^WORKDIR\s+/root', 'Working directory is /root (avoid running as root)', 'low'),
]
COMPOSE_MISCONFIGS = [
    ('privileged: true', 'Service runs in privileged mode', 'high'),
    ('restart: always', 'Service always restarts (may hide crash loops)', 'low'),
    ('image: .*:latest', 'Uses latest tag (not recommended)', 'medium'),
]

def check_base_image_vuln(base_image: str, findings: List[Dict]):
    """Query OSV API for Docker base image vulnerabilities."""
    # Split base image into name and version/tag
    if ':' in base_image:
        name, version = base_image.split(':', 1)
    else:
        name, version = base_image, 'latest'
    # Try OSV Docker ecosystem
    payload = {
        "package": {"name": name, "ecosystem": "Docker"},
        "version": version
    }
    try:
        resp = requests.post("https://api.osv.dev/v1/query", json=payload, timeout=10)
        if resp.status_code == 200:
            data = resp.json()
            vulns = data.get("vulns", [])
            for v in vulns:
                findings.append({
                    'type': 'base_image_vulnerability',
                    'severity': 'high' if 'HIGH' in v.get('severity', '') else 'medium',
                    'message': v.get('summary', 'Vulnerability found in base image'),
                    'base_image': base_image,
                    'source': 'osv'
                })
    except Exception as e:
        findings.append({'type': 'error', 'severity': 'high', 'message': f'OSV API error for base image: {e}', 'source': 'osv'})


def scan_dockerfile(dockerfile_path: Path) -> List[Dict]:
    findings = []
    if not dockerfile_path.exists():
        return findings
    with open(dockerfile_path, 'r', encoding='utf-8') as f:
        lines = f.readlines()
    # Extract and check base image for vulnerabilities
    for i, line in enumerate(lines):
        if line.strip().startswith('FROM'):
            base = line.strip().split()[1]
            check_base_image_vuln(base, findings)
    # Check for misconfigurations
    for i, line in enumerate(lines):
        for pattern, desc, severity in MISCONFIG_PATTERNS:
            if re.search(pattern, line):
                findings.append({
                    'type': 'misconfiguration',
                    'severity': severity,
                    'line': i+1,
                    'message': desc,
                    'source': 'custom_rule'
                })
    # Check for missing HEALTHCHECK
    if not any('HEALTHCHECK' in l for l in lines):
        findings.append({
            'type': 'misconfiguration',
            'severity': 'low',
            'line': None,
            'message': 'No HEALTHCHECK specified',
            'source': 'custom_rule'
        })
    return findings

def scan_compose(compose_path: Path) -> List[Dict]:
    findings = []
    if not compose_path.exists():
        return findings
    with open(compose_path, 'r', encoding='utf-8') as f:
        try:
            data = yaml.safe_load(f)
        except Exception as e:
            findings.append({'type': 'error', 'severity': 'high', 'message': f'YAML parse error: {e}', 'source': 'parser'})
            return findings
    services = data.get('services', {})
    for svc, cfg in services.items():
        # Misconfiguration checks
        if cfg.get('privileged', False) is True:
            findings.append({
                'type': 'compose_misconfiguration',
                'severity': 'high',
                'service': svc,
                'message': 'Service runs in privileged mode',
                'source': 'custom_rule'
            })
        if cfg.get('restart', '') == 'always':
            findings.append({
                'type': 'compose_misconfiguration',
                'severity': 'low',
                'service': svc,
                'message': 'Service always restarts (may hide crash loops)',
                'source': 'custom_rule'
            })
        image = cfg.get('image', '')
        if image:
            if image.endswith(':latest'):
                findings.append({
                    'type': 'compose_misconfiguration',
                    'severity': 'medium',
                    'service': svc,
                    'message': 'Uses latest tag (not recommended)',
                    'source': 'custom_rule'
                })
            # Vulnerability check for image
            check_base_image_vuln(image, findings)
    return findings

def query_osv_package(pkg_name: str, version: str, ecosystem: str) -> Optional[Dict]:
    """Query OSV for a single package/version/ecosystem."""
    payload = {
        "package": {"name": pkg_name, "ecosystem": ecosystem},
        "version": version
    }
    try:
        resp = requests.post("https://api.osv.dev/v1/query", json=payload, timeout=10)
        if resp.status_code == 200:
            data = resp.json()
            vulns = data.get("vulns", [])
            if vulns:
                v = vulns[0]
                return {
                    'type': 'package_vulnerability',
                    'severity': 'high' if 'HIGH' in v.get('severity', '') else 'medium',
                    'package': pkg_name,
                    'version': version,
                    'ecosystem': ecosystem,
                    'message': v.get('summary', 'Vulnerability found'),
                    'source': 'osv'
                }
    except Exception as e:
        return {'type': 'error', 'severity': 'high', 'message': f'OSV API error for {pkg_name}: {e}', 'source': 'osv'}
    return None


def scan_local_image(image_name: str) -> List[Dict]:
    findings = []
    # Try to detect OS and extract installed packages
    os_commands = [
        ("Debian", ["dpkg-query", "-W", "-f=${Package} ${Version}\n"]),
        ("Alpine", ["apk", "info", "-v"]),
        ("RedHat", ["rpm", "-qa", "--qf", "%{NAME} %{VERSION}\n"]),
    ]
    found_pkgs = []
    detected_ecosystem = None
    for eco, cmd in os_commands:
        try:
            result = subprocess.run(["docker", "run", "--rm", image_name] + cmd, capture_output=True, text=True, timeout=60)
            if result.returncode == 0 and result.stdout:
                detected_ecosystem = eco
                for line in result.stdout.splitlines():
                    parts = line.strip().split()
                    if len(parts) >= 2:
                        pkg, ver = parts[0], parts[1]
                        found_pkgs.append((pkg, ver))
                break
        except Exception as e:
            findings.append({'type': 'error', 'severity': 'high', 'message': f'Error running {eco} package extraction: {e}', 'source': 'docker'})
    if not found_pkgs:
        findings.append({'type': 'error', 'severity': 'high', 'message': 'Could not extract packages from image', 'source': 'docker'})
        return findings
    # Query OSV for each package
    if detected_ecosystem is None:
        findings.append({'type': 'error', 'severity': 'high', 'message': 'Could not detect package ecosystem for image', 'source': 'docker'})
        return findings
    for pkg, ver in found_pkgs:
        vuln = query_osv_package(pkg, ver, detected_ecosystem)
        if vuln:
            findings.append(vuln)
    return findings

def main():
    import argparse
    parser = argparse.ArgumentParser(description="IMAGE Scanner: Dockerfile, docker-compose.yml, and local image scanner")
    parser.add_argument('--dockerfile', type=str, help='Path to Dockerfile to scan')
    parser.add_argument('--compose', type=str, help='Path to docker-compose.yml to scan')
    parser.add_argument('--image', type=str, help='Name of local Docker image to scan')
    parser.add_argument('--output', type=str, default='', help='Output file for results (default: image_scan_results.json). Specify with --output <filename>')
    parser.add_argument('--output-dir', type=str, default='', help='Directory to save the results file in')
    args = parser.parse_args()

    results = {
        'scan_timestamp': datetime.now().isoformat(),
        'findings': [],
        'summary': {},
        'scan_methods': []
    }
    if args.dockerfile:
        findings = scan_dockerfile(Path(args.dockerfile))
        results['findings'].extend(findings)
        results['scan_methods'].append('dockerfile')
    if args.compose:
        findings = scan_compose(Path(args.compose))
        results['findings'].extend(findings)
        results['scan_methods'].append('compose')
    if args.image:
        findings = scan_local_image(args.image)
        results['findings'].extend(findings)
        results['scan_methods'].append('image')
    # Summary
    total = len(results['findings'])
    high = len([f for f in results['findings'] if f['severity'] == 'high'])
    medium = len([f for f in results['findings'] if f['severity'] == 'medium'])
    low = len([f for f in results['findings'] if f['severity'] == 'low'])
    results['summary'] = {
        'total_findings': total,
        'high': high,
        'medium': medium,
        'low': low,
        'scan_methods': results['scan_methods']
    }
    # Output
    output_file = args.output or 'image_scan_results.json'
    if args.output_dir:
        output_dir = Path(args.output_dir)
        output_dir.mkdir(parents=True, exist_ok=True)
        output_file = output_dir / Path(output_file).name
    with open(output_file, 'w', encoding='utf-8') as f:
        json.dump(results, f, indent=2)
    print(f'💾 Results saved to: {output_file}')

if __name__ == '__main__':
    main() 