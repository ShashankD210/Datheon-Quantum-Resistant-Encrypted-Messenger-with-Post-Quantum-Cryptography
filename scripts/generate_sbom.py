#!/usr/bin/env python3
"""Create a CycloneDX 1.5 inventory from the active Python env and Cargo.lock."""
import argparse
import datetime as dt
import json
import pathlib
import subprocess
import tomllib
import uuid


def ref(kind, name, version):
    return f"pkg:{kind}/{name}@{version}"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--cargo-lock", default="Week1/Cargo.lock")
    parser.add_argument("--output", default="sbom.cdx.json")
    args = parser.parse_args()

    pip = json.loads(subprocess.check_output(
        ["python", "-m", "pip", "list", "--format=json"], text=True))
    components = []
    dependencies = []
    root_ref = "urn:datheon:sbom:source-tree"
    components.append({
        "type": "application", "name": "Datheon",
        "version": "source-tree", "bom-ref": root_ref,
        "description": "Learning/research messenger repository dependency inventory"
    })
    for item in pip:
        name, version = item["name"], item["version"]
        components.append({
            "type": "library", "name": name, "version": version,
            "purl": ref("pypi", name.lower().replace("_", "-"), version),
            "bom-ref": ref("pypi", name.lower().replace("_", "-"), version)
        })

    lock = tomllib.loads(pathlib.Path(args.cargo_lock).read_text(encoding="utf-8"))
    cargo_refs = []
    cargo_by_name = {}
    for package in lock.get("package", []):
        cargo_by_name.setdefault(package["name"], []).append(package["version"])
    for package in lock.get("package", []):
        name, version = package["name"], package["version"]
        bom_ref = ref("cargo", name, version)
        cargo_refs.append(bom_ref)
        components.append({
            "type": "library", "name": name, "version": version,
            "purl": bom_ref, "bom-ref": bom_ref,
            "licenses": [{"license": {"id": "NOASSERTION"}}]
        })
    dependencies.append({"ref": root_ref, "dependsOn": cargo_refs})
    for package in lock.get("package", []):
        source_ref = ref("cargo", package["name"], package["version"])
        targets = []
        for dependency in package.get("dependencies", []):
            parts = dependency.split()
            if parts:
                dep_name = parts[0]
                dep_version = parts[1] if len(parts) >= 2 else (
                    cargo_by_name[dep_name][0] if len(cargo_by_name.get(dep_name, [])) == 1 else None)
                if dep_version:
                    target = ref("cargo", dep_name, dep_version)
                    if target in cargo_refs:
                        targets.append(target)
        dependencies.append({"ref": source_ref, "dependsOn": sorted(set(targets))})

    for component in components:
        if component["type"] == "library" and component.get("purl", "").startswith("pkg:pypi/"):
            dependencies.append({"ref": component["bom-ref"], "dependsOn": []})

    sbom = {
        "bomFormat": "CycloneDX", "specVersion": "1.5",
        "serialNumber": "urn:uuid:" + str(uuid.uuid4()), "version": 1,
        "metadata": {
            "timestamp": dt.datetime.now(dt.timezone.utc).isoformat(),
            "tools": {"components": [{"type": "application", "publisher": "Datheon project",
                                      "name": "generate_sbom.py", "version": "1"}]},
            "component": {"type": "application", "name": "Datheon", "version": "source-tree",
                          "bom-ref": root_ref}
        },
        "components": components, "dependencies": dependencies
    }
    pathlib.Path(args.output).write_text(json.dumps(sbom, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {len(components) - 1} dependency components to {args.output}")


if __name__ == "__main__":
    main()
