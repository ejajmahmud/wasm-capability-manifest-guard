"""WASM Capability Manifest Guard: WASI Preview 2 sandbox capability auditor."""
from .core import (
    SENSITIVE_HOST_PATHS,
    WASI_PAGE_BYTES,
    AuditVerdict,
    CapabilityFinding,
    ManifestError,
    NetworkRule,
    PreopenMount,
    SandboxPolicy,
    Severity,
    WasmCapabilityManifest,
    audit_manifest,
    canonicalize_posix_path,
    manifest_from_dict,
)

__version__ = "0.1.0"
__all__ = [
    "SENSITIVE_HOST_PATHS",
    "WASI_PAGE_BYTES",
    "AuditVerdict",
    "CapabilityFinding",
    "ManifestError",
    "NetworkRule",
    "PreopenMount",
    "SandboxPolicy",
    "Severity",
    "WasmCapabilityManifest",
    "audit_manifest",
    "canonicalize_posix_path",
    "manifest_from_dict",
]
