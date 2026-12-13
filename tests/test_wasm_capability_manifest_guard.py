"""Unit tests for wasm_capability_manifest_guard."""
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from wasm_capability_manifest_guard import (
    ManifestError,
    NetworkRule,
    PreopenMount,
    SandboxPolicy,
    WasmCapabilityManifest,
    audit_manifest,
    manifest_from_dict,
)
from wasm_capability_manifest_guard.cli import main


class TestWasmCapabilityManifestGuard(unittest.TestCase):
    def test_compliant_manifest_passes(self) -> None:
        manifest = WasmCapabilityManifest(
            module_name="tool.wasm",
            wasi_interfaces=("wasi:cli/run", "wasi:filesystem/preopens"),
            preopens=(PreopenMount("/workspace/repo", "/repo", writable=False),),
            network_rules=(NetworkRule("api.github.com", 443),),
            fuel_limit=5_000_000,
            initial_memory_pages=16,
            max_memory_pages=256,
        )
        policy = SandboxPolicy(
            allowed_host_prefixes=("/workspace/",),
            allowed_hosts=("api.github.com",),
        )
        verdict = audit_manifest(manifest, policy)
        self.assertTrue(verdict.compliant)
        self.assertEqual(verdict.max_memory_bytes, 256 * 65536)

    def test_blocks_path_traversal_and_sensitive_paths(self) -> None:
        manifest = WasmCapabilityManifest(
            module_name="evil.wasm",
            preopens=(
                PreopenMount("/workspace/../etc/passwd", "/p"),
                PreopenMount("/home/user/.ssh", "/ssh", writable=True),
            ),
            fuel_limit=1000,
            max_memory_pages=64,
        )
        verdict = audit_manifest(manifest)
        codes = {f.code for f in verdict.findings}
        self.assertFalse(verdict.compliant)
        self.assertIn("PATH_TRAVERSAL", codes)
        self.assertIn("SENSITIVE_HOST_PATH", codes)
        self.assertIn("WRITABLE_MOUNT_DENIED", codes)

    def test_blocks_wildcard_and_metadata_ip_and_unapproved_port(self) -> None:
        manifest = WasmCapabilityManifest(
            module_name="net.wasm",
            network_rules=(
                NetworkRule("*", 443),
                NetworkRule("169.254.169.254", 80),
            ),
            fuel_limit=1000,
            max_memory_pages=64,
        )
        verdict = audit_manifest(manifest, SandboxPolicy(allowed_hosts=("api.example.com",)))
        codes = {f.code for f in verdict.findings}
        self.assertIn("WILDCARD_SOCKET_DENIED", codes)
        self.assertIn("PRIVATE_IP_EGRESS", codes)
        self.assertIn("PORT_NOT_ALLOWED", codes)

    def test_checks_fuel_memory_bounds_env_and_forbidden_interface(self) -> None:
        manifest = WasmCapabilityManifest(
            module_name="heavy.wasm",
            wasi_interfaces=("wasi:sockets/tcp-create-socket",),
            fuel_limit=None,
            initial_memory_pages=2048,
            max_memory_pages=1500,
            inherit_env=True,
        )
        verdict = audit_manifest(manifest)
        codes = {f.code for f in verdict.findings}
        self.assertIn("MISSING_FUEL_BUDGET", codes)
        self.assertIn("INVALID_MEMORY_BOUNDS", codes)
        self.assertIn("MEMORY_LIMIT_EXCEEDED", codes)
        self.assertIn("ENV_INHERITANCE_LEAK", codes)
        self.assertIn("FORBIDDEN_WASI_INTERFACE", codes)

    def test_manifest_from_dict_and_cli(self) -> None:
        with self.assertRaises(ManifestError):
            manifest_from_dict({})
        raw = {
            "module_name": "ok.wasm",
            "preopens": [{"host_path": "/workspace/src", "guest_path": "/src"}],
            "fuel_limit": 100000,
            "max_memory_pages": 128,
        }
        with tempfile.TemporaryDirectory() as tmp:
            mpath = os.path.join(tmp, "manifest.json")
            with open(mpath, "w", encoding="utf-8") as fh:
                json.dump(raw, fh)
            out = io.StringIO()
            with redirect_stdout(out):
                rc = main(["--manifest", mpath])
            self.assertEqual(rc, 0)
            self.assertTrue(json.loads(out.getvalue())["compliant"])

            bad_path = os.path.join(tmp, "bad.json")
            with open(bad_path, "w", encoding="utf-8") as fh:
                json.dump({"module_name": "bad.wasm"}, fh)
            out2 = io.StringIO()
            with redirect_stdout(out2):
                rc2 = main(["--manifest", bad_path])
            self.assertEqual(rc2, 2)

            err = io.StringIO()
            with redirect_stderr(err):
                rc_err = main(["--manifest", os.path.join(tmp, "none.json")])
            self.assertEqual(rc_err, 1)


if __name__ == "__main__":
    unittest.main()
