"""CLI entrypoint for WASM Capability Manifest Guard."""
import argparse
import json
import sys
from typing import List, Optional

from .core import ManifestError, SandboxPolicy, audit_manifest, manifest_from_dict


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="wasm-capability-manifest-guard",
        description="Audit WASI Preview 2 capability manifests against sandbox policies.",
    )
    parser.add_argument("--manifest", required=True, help="Manifest JSON path or '-'")
    parser.add_argument("--policy", help="Optional SandboxPolicy JSON path")
    args = parser.parse_args(argv)

    try:
        if args.manifest == "-":
            raw = json.load(sys.stdin)
        else:
            with open(args.manifest, "r", encoding="utf-8") as fh:
                raw = json.load(fh)
        manifest = manifest_from_dict(raw)

        policy = SandboxPolicy()
        if args.policy:
            with open(args.policy, "r", encoding="utf-8") as fh:
                pdata = json.load(fh)
            policy = SandboxPolicy(
                allowed_host_prefixes=tuple(pdata.get("allowed_host_prefixes", policy.allowed_host_prefixes)),
                allow_writable_mounts=bool(pdata.get("allow_writable_mounts", policy.allow_writable_mounts)),
                allowed_hosts=tuple(pdata.get("allowed_hosts", policy.allowed_hosts)),
                allowed_ports=tuple(pdata.get("allowed_ports", policy.allowed_ports)),
                allow_network=bool(pdata.get("allow_network", policy.allow_network)),
                max_fuel_limit=int(pdata.get("max_fuel_limit", policy.max_fuel_limit)),
                max_memory_pages=int(pdata.get("max_memory_pages", policy.max_memory_pages)),
                forbidden_interfaces=tuple(pdata.get("forbidden_interfaces", policy.forbidden_interfaces)),
            )

        verdict = audit_manifest(manifest, policy)
        print(json.dumps(verdict.to_dict(), indent=2))
        return 0 if verdict.compliant else 2
    except (ManifestError, KeyError, OSError, TypeError, ValueError) as exc:
        print(json.dumps({"status": "error", "error": str(exc)}, indent=2), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
