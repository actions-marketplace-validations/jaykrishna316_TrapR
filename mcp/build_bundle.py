#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 Jayakrishna Ichapurapu
# build-id: 8113f5bb-42225169
"""
Build the TrapR MCP bundle (trapr-mcp.mcpb) and the MCP Registry entry (server.json) for one release.

    python3 mcp/build_bundle.py [OUT_DIR]  -> OUT_DIR/trapr-mcp.mcpb and OUT_DIR/server.json (default: dist/)

The version comes from trapr.py. The bundle is a deterministic zip (fixed timestamps and order), so the same
source always produces the same SHA-256, which server.json records for clients to check before installing.
Standard library only, like the rest of TrapR.
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OWNER, REPO = "jaykrishna316", "TrapR"
ASSET = "trapr-mcp.mcpb"


def version() -> str:
    m = re.search(r'^VERSION = "([^"]+)"', (ROOT / "trapr.py").read_text(), re.M)
    if not m:
        sys.exit("VERSION not found in trapr.py")
    return m.group(1)


def build(out_dir: Path) -> tuple[Path, Path]:
    v = version()
    out_dir.mkdir(parents=True, exist_ok=True)
    manifest = json.loads((ROOT / "mcp" / "manifest.json").read_text())
    manifest["version"] = v
    files = {
        "manifest.json": (json.dumps(manifest, indent=2) + "\n").encode(),
        "icon.png": (ROOT / "mcp" / "icon.png").read_bytes(),
        "server/trapr.py": (ROOT / "trapr.py").read_bytes(),
        "LICENSE": (ROOT / "LICENSE").read_bytes(),
    }
    bundle = out_dir / ASSET
    with zipfile.ZipFile(bundle, "w", zipfile.ZIP_DEFLATED) as z:
        for name in sorted(files):
            info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            info.external_attr = 0o644 << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(info, files[name])
    sha = hashlib.sha256(bundle.read_bytes()).hexdigest()

    server = json.loads((ROOT / "mcp" / "server.json").read_text())
    server["version"] = v
    pkg = server["packages"][0]
    pkg.update(version=v, fileSha256=sha,
               identifier=f"https://github.com/{OWNER}/{REPO}/releases/download/v{v}/{ASSET}")
    out_server = out_dir / "server.json"
    out_server.write_text(json.dumps(server, indent=2) + "\n")
    return bundle, out_server


if __name__ == "__main__":
    b, s = build(Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else ROOT / "dist")
    print(f"{b} ({b.stat().st_size:,} bytes)\n{s}")
    print("sha256", json.loads(s.read_text())["packages"][0]["fileSha256"])
