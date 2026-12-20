"""Fail-closed checks for the synthetic schema-reader PostgreSQL container."""


DATA_DIRECTORY = "/var/lib/postgresql/data"
DATA_TMPFS_OPTIONS = "rw,size=1g"
DOCKER_SHM_DIRECTORY = "/dev/shm"


def validate_container_isolation(info):
    """Require network-none plus only the explicitly bounded data tmpfs."""
    if not isinstance(info, dict):
        raise RuntimeError("Isolated disposable container inspection is malformed")
    host = info.get("HostConfig")
    if not isinstance(host, dict):
        raise RuntimeError("Isolated disposable container host configuration is missing")
    mounts = info.get("Mounts")
    expected_tmpfs = host.get("Tmpfs")
    inspected_tmpfs = False
    if isinstance(mounts, list) and len(mounts) == 2:
        by_destination = {
            mount.get("Destination"): mount
            for mount in mounts
            if isinstance(mount, dict)
        }
        data_mount = by_destination.get(DATA_DIRECTORY)
        shm_mount = by_destination.get(DOCKER_SHM_DIRECTORY)
        inspected_tmpfs = (
            set(by_destination) == {DATA_DIRECTORY, DOCKER_SHM_DIRECTORY}
            and isinstance(data_mount, dict)
            and data_mount.get("Type") == "tmpfs"
            and data_mount.get("Source", "") == ""
            and data_mount.get("RW") is True
            and data_mount.get("Mode") == DATA_TMPFS_OPTIONS
            and isinstance(shm_mount, dict)
            and shm_mount.get("Type") == "tmpfs"
            and shm_mount.get("Source", "") in ("", "shm")
            and shm_mount.get("RW") is True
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
