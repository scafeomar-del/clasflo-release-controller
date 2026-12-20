"""Fail-closed checks for the synthetic schema-reader PostgreSQL container."""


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
        and len(mounts) == 1
        and isinstance(mounts[0], dict)
        and mounts[0].get("Type") == "tmpfs"
        and mounts[0].get("Destination") == DATA_DIRECTORY
        and mounts[0].get("Source", "") == ""
        and mounts[0].get("RW") is True
        and mounts[0].get("Mode") == DATA_TMPFS_OPTIONS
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
        raise RuntimeError("Isolated disposable container required")
    return True
