"""Core WASI Preview 2 capability manifest auditing logic."""
import ipaddress
import posixpath
from dataclasses import dataclass
from enum import Enum
from typing import Any, Dict, List, Optional, Sequence, Tuple


WASI_PAGE_BYTES = 65_536

SENSITIVE_HOST_PATHS: Tuple[str, ...] = (
    "/",
    "/etc",
    "/proc",
    "/sys",
    "/dev",
    "/root",
    "/var/run/docker.sock",
    "/.ssh",
    "/.aws",
    "/home",
)


class ManifestError(ValueError):
    """Raised when a manifest payload is structurally malformed."""


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass(frozen=True)
class PreopenMount:
    """WASI preopened directory mapping."""

    host_path: str
    guest_path: str
    writable: bool = False


@dataclass(frozen=True)
class NetworkRule:
    """Outbound socket rule in WASI sockets/http capabilities."""

    host: str
    port: int
    protocol: str = "tcp"


@dataclass(frozen=True)
class WasmCapabilityManifest:
    """Declarative WASI Preview 2 capability manifest."""

    module_name: str
    wasi_interfaces: Tuple[str, ...] = ()
    preopens: Tuple[PreopenMount, ...] = ()
    network_rules: Tuple[NetworkRule, ...] = ()
    fuel_limit: Optional[int] = None
    initial_memory_pages: Optional[int] = None
    max_memory_pages: Optional[int] = None
    inherit_env: bool = False
    allow_clock_monotonic: bool = True


@dataclass(frozen=True)
class SandboxPolicy:
    """Security policy constraints enforced on WASI manifests."""

    allowed_host_prefixes: Tuple[str, ...] = ("/workspace/", "/sandbox/")
    allow_writable_mounts: bool = False
    allowed_hosts: Tuple[str, ...] = ()
    allowed_ports: Tuple[int, ...] = (443,)
    allow_network: bool = True
    max_fuel_limit: int = 50_000_000
    max_memory_pages: int = 1024  # 64 MiB
    forbidden_interfaces: Tuple[str, ...] = (
        "wasi:sockets/tcp-create-socket",
        "wasi:sockets/udp-create-socket",
    )


@dataclass(frozen=True)
class CapabilityFinding:
    """Single policy violation discovered during manifest audit."""

    code: str
    severity: Severity
    message: str
    target: str

    def to_dict(self) -> Dict[str, str]:
        return {
            "code": self.code,
            "severity": self.severity.value,
            "message": self.message,
            "target": self.target,
        }


@dataclass(frozen=True)
class AuditVerdict:
    """Result of auditing a WasmCapabilityManifest."""

    module_name: str
    compliant: bool
    max_memory_bytes: Optional[int]
    findings: Tuple[CapabilityFinding, ...]

    def to_dict(self) -> Dict[str, object]:
        return {
            "module_name": self.module_name,
            "compliant": self.compliant,
            "max_memory_bytes": self.max_memory_bytes,
            "finding_count": len(self.findings),
            "findings": [f.to_dict() for f in self.findings],
        }


def canonicalize_posix_path(raw_path: str) -> str:
    """Normalize a POSIX path and detect traversal segments."""
    if not raw_path or "\x00" in raw_path:
        raise ManifestError("Invalid empty or NUL-containing path")
    normalized = posixpath.normpath(raw_path.replace("\\", "/"))
    return normalized


def _is_under_prefix(path: str, prefix: str) -> bool:
    norm_prefix = canonicalize_posix_path(prefix)
    if norm_prefix == "/":
        return path.startswith("/")
    return path == norm_prefix or path.startswith(norm_prefix.rstrip("/") + "/")


def _check_preopens(
    manifest: WasmCapabilityManifest, policy: SandboxPolicy
) -> List[CapabilityFinding]:
    findings: List[CapabilityFinding] = []
    for mount in manifest.preopens:
        raw_parts = mount.host_path.replace("\\", "/").split("/")
        if ".." in raw_parts:
            findings.append(
                CapabilityFinding(
                    "PATH_TRAVERSAL",
                    Severity.CRITICAL,
                    "Host preopen path contains '..' traversal segment",
                    mount.host_path,
                )
            )
            continue
        try:
            canon = canonicalize_posix_path(mount.host_path)
        except ManifestError as exc:
            findings.append(
                CapabilityFinding("INVALID_PATH", Severity.HIGH, str(exc), mount.host_path)
            )
            continue

        if not canon.startswith("/"):
            findings.append(
                CapabilityFinding(
                    "RELATIVE_HOST_PATH",
                    Severity.HIGH,
                    "Preopen host_path must be absolute",
                    mount.host_path,
                )
            )

        for sens in SENSITIVE_HOST_PATHS:
            if canon == sens or (sens != "/" and _is_under_prefix(canon, sens)) or "/.ssh" in canon or "/.aws" in canon:
                findings.append(
                    CapabilityFinding(
                        "SENSITIVE_HOST_PATH",
                        Severity.CRITICAL,
                        f"Preopen exposes sensitive host path ({sens})",
                        canon,
                    )
                )
                break

        if policy.allowed_host_prefixes and not any(
            _is_under_prefix(canon, p) for p in policy.allowed_host_prefixes
        ):
            findings.append(
                CapabilityFinding(
                    "UNAPPROVED_HOST_PREFIX",
                    Severity.HIGH,
                    "Preopen host_path is outside approved workspace prefixes",
                    canon,
                )
            )

        if mount.writable and not policy.allow_writable_mounts:
            findings.append(
                CapabilityFinding(
                    "WRITABLE_MOUNT_DENIED",
                    Severity.MEDIUM,
                    "Writable host mount is disallowed by policy",
                    canon,
                )
            )
    return findings


def _is_disallowed_ip(host: str) -> bool:
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_unspecified
        or ip.is_multicast
    )


def _host_matches_allowlist(host: str, allowlist: Sequence[str]) -> bool:
    h = host.lower().rstrip(".")
    for pat in allowlist:
        p = pat.lower().rstrip(".")
        if p.startswith("*."):
            suffix = p[1:]  # ".example.com"
            if h.endswith(suffix) and h != p[2:]:
                return True
        elif h == p:
            return True
    return False


def _check_network(
    manifest: WasmCapabilityManifest, policy: SandboxPolicy
) -> List[CapabilityFinding]:
    findings: List[CapabilityFinding] = []
    if manifest.network_rules and not policy.allow_network:
        findings.append(
            CapabilityFinding(
                "NETWORK_DISABLED",
                Severity.HIGH,
                "Network rules declared while network capability is disabled",
                "network_rules",
            )
        )
        return findings

    for rule in manifest.network_rules:
        host = rule.host.strip().lower()
        if not host or "*" == host or host in {"0.0.0.0", "::"}:
            findings.append(
                CapabilityFinding(
                    "WILDCARD_SOCKET_DENIED",
                    Severity.CRITICAL,
                    "Wildcard or unspecified socket bind/connect host is forbidden",
                    rule.host,
                )
            )
            continue
        if _is_disallowed_ip(host):
            findings.append(
                CapabilityFinding(
                    "PRIVATE_IP_EGRESS",
                    Severity.CRITICAL,
                    "Socket rule targets private, loopback, or metadata IP",
                    rule.host,
                )
            )
        if policy.allowed_hosts and not _host_matches_allowlist(host, policy.allowed_hosts):
            findings.append(
                CapabilityFinding(
                    "HOST_NOT_ALLOWLISTED",
                    Severity.HIGH,
                    f"Host '{rule.host}' is not in policy allowed_hosts",
                    rule.host,
                )
            )
        if rule.port not in policy.allowed_ports:
            findings.append(
                CapabilityFinding(
                    "PORT_NOT_ALLOWED",
                    Severity.MEDIUM,
                    f"Port {rule.port} is outside allowed_ports {policy.allowed_ports}",
                    f"{rule.host}:{rule.port}",
                )
            )
    return findings


def _check_resources_and_interfaces(
    manifest: WasmCapabilityManifest, policy: SandboxPolicy
) -> List[CapabilityFinding]:
    findings: List[CapabilityFinding] = []
    if manifest.inherit_env:
        findings.append(
            CapabilityFinding(
                "ENV_INHERITANCE_LEAK",
                Severity.HIGH,
                "inherit_env=True can leak host secrets into WASM sandbox",
                "inherit_env",
            )
        )

    for iface in manifest.wasi_interfaces:
        if iface in policy.forbidden_interfaces:
            findings.append(
                CapabilityFinding(
                    "FORBIDDEN_WASI_INTERFACE",
                    Severity.HIGH,
                    f"WASI interface '{iface}' is prohibited by policy",
                    iface,
                )
            )

    if manifest.fuel_limit is None or manifest.fuel_limit <= 0:
        findings.append(
            CapabilityFinding(
                "MISSING_FUEL_BUDGET",
                Severity.HIGH,
                "Positive instruction fuel_limit is required to prevent infinite loops",
                "fuel_limit",
            )
        )
    elif manifest.fuel_limit > policy.max_fuel_limit:
        findings.append(
            CapabilityFinding(
                "FUEL_LIMIT_EXCEEDED",
                Severity.MEDIUM,
                f"fuel_limit {manifest.fuel_limit} exceeds max {policy.max_fuel_limit}",
                "fuel_limit",
            )
        )

    if manifest.max_memory_pages is None or manifest.max_memory_pages <= 0:
        findings.append(
            CapabilityFinding(
                "MISSING_MEMORY_CAP",
                Severity.HIGH,
                "Positive max_memory_pages is required",
                "max_memory_pages",
            )
        )
    else:
        if (
            manifest.initial_memory_pages is not None
            and manifest.initial_memory_pages > manifest.max_memory_pages
        ):
            findings.append(
                CapabilityFinding(
                    "INVALID_MEMORY_BOUNDS",
                    Severity.HIGH,
                    "initial_memory_pages exceeds max_memory_pages",
                    "initial_memory_pages",
                )
            )
        if manifest.max_memory_pages > policy.max_memory_pages:
            findings.append(
                CapabilityFinding(
                    "MEMORY_LIMIT_EXCEEDED",
                    Severity.HIGH,
                    f"max_memory_pages {manifest.max_memory_pages} exceeds cap {policy.max_memory_pages}",
                    "max_memory_pages",
                )
            )
    return findings


def audit_manifest(
    manifest: WasmCapabilityManifest,
    policy: Optional[SandboxPolicy] = None,
) -> AuditVerdict:
    """Audit a WASI Preview 2 manifest against a SandboxPolicy."""
    active_policy = policy or SandboxPolicy()
    findings: List[CapabilityFinding] = []
    findings.extend(_check_preopens(manifest, active_policy))
    findings.extend(_check_network(manifest, active_policy))
    findings.extend(_check_resources_and_interfaces(manifest, active_policy))
    max_bytes = (
        manifest.max_memory_pages * WASI_PAGE_BYTES
        if manifest.max_memory_pages is not None and manifest.max_memory_pages > 0
        else None
    )
    return AuditVerdict(
        module_name=manifest.module_name,
        compliant=len(findings) == 0,
        max_memory_bytes=max_bytes,
        findings=tuple(findings),
    )


def manifest_from_dict(data: Dict[str, Any]) -> WasmCapabilityManifest:
    """Construct WasmCapabilityManifest from parsed JSON dict."""
    if not isinstance(data, dict) or not data.get("module_name"):
        raise ManifestError("Manifest dict must contain 'module_name'")
    preopens = tuple(
        PreopenMount(
            host_path=str(p["host_path"]),
            guest_path=str(p.get("guest_path", "/")),
            writable=bool(p.get("writable", False)),
        )
        for p in data.get("preopens", [])
    )
    net_rules = tuple(
        NetworkRule(
            host=str(n["host"]),
            port=int(n["port"]),
            protocol=str(n.get("protocol", "tcp")),
        )
        for n in data.get("network_rules", [])
    )
    return WasmCapabilityManifest(
        module_name=str(data["module_name"]),
        wasi_interfaces=tuple(str(x) for x in data.get("wasi_interfaces", [])),
        preopens=preopens,
        network_rules=net_rules,
        fuel_limit=data.get("fuel_limit"),
        initial_memory_pages=data.get("initial_memory_pages"),
        max_memory_pages=data.get("max_memory_pages"),
        inherit_env=bool(data.get("inherit_env", False)),
        allow_clock_monotonic=bool(data.get("allow_clock_monotonic", True)),
    )
