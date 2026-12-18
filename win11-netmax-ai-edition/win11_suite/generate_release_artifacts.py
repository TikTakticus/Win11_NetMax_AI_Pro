#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tiktakticus
"""
Stdlib-only Release-Artefakt-Generator fuer Win11 NetMax AI Edition // WireGuard & Event Horizon:
- Berechnet SHA-256 Pruefsummen (SHA256SUMS.txt)
- Erzeugt maschinenlesbare SBOM im CycloneDX-1.5-Format (sbom.cdx.json)
- Erzeugt maschinenlesbare SBOM im SPDX-2.3-Format (sbom.spdx.json)
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import re
import uuid
from pathlib import Path
from typing import Dict, List, Tuple

APP_NAME = "Win11 NetMax AI Edition // WireGuard & Event Horizon"
APP_VERSION = "2.4.0"
APP_SUPPLIER = "Tiktakticus"
APP_LICENSE = "MIT"
APP_REPO = "https://github.com/Tiktakticus/win11-netmax-ai-edition"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_requirements(req_path: Path) -> List[Tuple[str, str]]:
    deps: List[Tuple[str, str]] = []
    if not req_path.exists():
        return deps
    for raw in req_path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        m = re.match(r"^([A-Za-z0-9_.-]+)\s*([><=~!]+.+)?$", line)
        if m:
            deps.append((m.group(1), (m.group(2) or "").strip() or "unspecified"))
    return deps


def generate_release_artifacts(
    suite_dir: Path,
    out_dir: Path,
    target_files: List[Path],
    version: str = APP_VERSION,
) -> Dict[str, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    now_iso = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    checksum_lines: List[str] = []
    file_hashes: List[Tuple[Path, str]] = []
    for fp in target_files:
        if fp.exists() and fp.is_file():
            digest = sha256_file(fp)
            file_hashes.append((fp, digest))
            checksum_lines.append(f"{digest}  {fp.name}")

    sums_path = out_dir / "SHA256SUMS.txt"
    sums_path.write_text("\n".join(checksum_lines) + ("\n" if checksum_lines else ""), encoding="utf-8")

    deps = parse_requirements(suite_dir / "requirements.txt")

    cdx_components = []
    for name, ver in deps:
        cdx_components.append(
            {
                "type": "library",
                "name": name,
                "version": ver,
                "purl": f"pkg:pypi/{name.lower()}",
            }
        )
    for fp, digest in file_hashes:
        cdx_components.append(
            {
                "type": "file",
                "name": fp.name,
                "version": version,
                "hashes": [{"alg": "SHA-256", "content": digest}],
            }
        )

    cdx_doc = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": now_iso,
            "component": {
                "type": "application",
                "name": APP_NAME,
                "version": version,
                "supplier": {"name": APP_SUPPLIER},
                "licenses": [{"license": {"id": APP_LICENSE}}],
            },
        },
        "components": cdx_components,
    }
    cdx_path = out_dir / "sbom.cdx.json"
    cdx_path.write_text(json.dumps(cdx_doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    spdx_packages = [
        {
            "SPDXID": "SPDXRef-Application",
            "name": APP_NAME,
            "versionInfo": version,
            "downloadLocation": APP_REPO,
            "filesAnalyzed": False,
            "licenseConcluded": APP_LICENSE,
            "licenseDeclared": APP_LICENSE,
            "copyrightText": f"Copyright (c) 2026 {APP_SUPPLIER}",
        }
    ]
    for idx, (name, ver) in enumerate(deps, start=1):
        spdx_packages.append(
            {
                "SPDXID": f"SPDXRef-Dep-{idx}",
                "name": name,
                "versionInfo": ver,
                "downloadLocation": f"https://pypi.org/project/{name}/",
                "filesAnalyzed": False,
                "licenseConcluded": "NOASSERTION",
                "licenseDeclared": "NOASSERTION",
                "copyrightText": "NOASSERTION",
            }
        )

    spdx_files = []
    for idx, (fp, digest) in enumerate(file_hashes, start=1):
        spdx_files.append(
            {
                "SPDXID": f"SPDXRef-File-{idx}",
                "fileName": fp.name,
                "checksums": [{"algorithm": "SHA256", "checksumValue": digest}],
                "licenseConcluded": APP_LICENSE,
                "copyrightText": f"Copyright (c) 2026 {APP_SUPPLIER}",
            }
        )

    spdx_doc = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"Win11-NetMax-AI-Edition-v{version}",
        "documentNamespace": f"https://github.com/Tiktakticus/spdx/win11-netmax-ai-edition-{version}-{uuid.uuid4()}",
        "creationInfo": {
            "created": now_iso,
            "creators": [f"Organization: {APP_SUPPLIER}", "Tool: generate_release_artifacts.py"],
        },
        "packages": spdx_packages,
        "files": spdx_files,
    }
    spdx_path = out_dir / "sbom.spdx.json"
    spdx_path.write_text(json.dumps(spdx_doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    return {"sha256sums": sums_path, "cyclonedx": cdx_path, "spdx": spdx_path}


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate SHA256SUMS + CycloneDX & SPDX SBOM.")
    parser.add_argument("--suite-dir", type=Path, default=Path(__file__).resolve().parent)
    parser.add_argument("--out-dir", "--dist-dir", dest="out_dir", type=Path, default=Path(__file__).resolve().parent)
    parser.add_argument("--version", type=str, default=APP_VERSION)
    parser.add_argument("files", nargs="*", type=Path)
    args = parser.parse_args()

    targets = list(args.files)
    if not targets:
        for exe in sorted(args.out_dir.glob("*.exe")):
            targets.append(exe)
        for candidate in (
            args.suite_dir / "Win11_NetMax_AI_Pro.exe",
            args.suite_dir / "netmax_wireguard_app.py",
            args.suite_dir / "event_horizon_dns.py",
        ):
            if candidate.exists() and candidate not in targets:
                targets.append(candidate)

    result = generate_release_artifacts(args.suite_dir, args.out_dir, targets, version=args.version)
    for key, path in result.items():
        print(f"[OK] {key}: {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
