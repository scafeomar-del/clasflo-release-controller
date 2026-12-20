"""Fail-closed checks for the synthetic schema-reader PostgreSQL container."""

import json


DATA_DIRECTORY = "/var/lib/postgresql/data"
DATA_TMPFS_OPTIONS = "rw,size=1g"


def validate_container_isolation(info):
    """Require network-none plus only the explicitly bounded data tmpfs."""
    if not isinstance(info, dict):
        raise RuntimeError("Isolated disposable container inspection is malformed")
    host = info.get("HostConfig")
    if not isinstance(host, dict):
        raise RuntimeError("Isolated disposable container host configuration is missing")
    mounts = info.get("Mounts")
    expected_tmpfs = host.get("Tmpfs")
    inspected_tmpfs = (
        isinstance(mounts, list)
        and not mounts
        and expected_tmpfs == {DATA_DIRECTORY: DATA_TMPFS_OPTIONS}
    )
    if not (
        info.get("State", {}).get("Running") is True
        and host.get("NetworkMode") == "none"
        and not host.get("PortBindings")
        and not host.get("Binds")
        and not host.get("Mounts")
        and expected_tmpfs == {DATA_DIRECTORY: DATA_TMPFS_OPTIONS}
        and inspected_tmpfs
    ):
        summary = {
            "running": info.get("State", {}).get("Running"),
            "network_mode": host.get("NetworkMode"),
            "port_bindings_present": bool(host.get("PortBindings")),
            "host_binds_count": len(host.get("Binds") or []),
            "host_mounts_count": len(host.get("Mounts") or []),
            "configured_tmpfs": expected_tmpfs,
            "reported_mount_count": len(mounts) if isinstance(mounts, list) else None,
        }
        raise RuntimeError(
            "Isolated disposable container required: "
            + json.dumps(summary, sort_keys=True, separators=(",", ":"))
        )
    return True
