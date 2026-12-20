import copy
import unittest

from schema_reader_container_safety import (
    DATA_DIRECTORY,
    DATA_TMPFS_OPTIONS,
    validate_container_isolation,
)


def inspect_record():
    return {
        "State": {"Running": True},
        "HostConfig": {
            "NetworkMode": "none",
            "PortBindings": {},
            "Binds": [],
            "Mounts": [],
            "Tmpfs": {DATA_DIRECTORY: DATA_TMPFS_OPTIONS},
        },
        "Mounts": [{
            "Type": "tmpfs",
            "Source": "",
            "Destination": DATA_DIRECTORY,
            "Mode": DATA_TMPFS_OPTIONS,
            "RW": True,
        }, {
            "Type": "tmpfs",
            "Source": "shm",
            "Destination": "/dev/shm",
            "Mode": "rw,nosuid,nodev,noexec,relatime,size=65536k",
            "RW": True,
        }],
    }


class IsolatedContainerTests(unittest.TestCase):
    def test_accepts_only_the_declared_ephemeral_tmpfs(self):
        self.assertTrue(validate_container_isolation(inspect_record()))

    def test_rejects_bind_mount(self):
        record = inspect_record()
        record["Mounts"][0].update(
            {"Type": "bind", "Source": "/host/data"}
        )
        record["HostConfig"]["Binds"] = [
            f"/host/data:{DATA_DIRECTORY}:rw"
        ]
        with self.assertRaisesRegex(RuntimeError, "Isolated disposable"):
            validate_container_isolation(record)

    def test_rejects_volume_mount(self):
        record = inspect_record()
        record["Mounts"][0].update(
            {"Type": "volume", "Name": "unapproved"}
        )
        record["HostConfig"]["Mounts"] = [{"Type": "volume"}]
        with self.assertRaisesRegex(RuntimeError, "Isolated disposable"):
            validate_container_isolation(record)

    def test_rejects_unbounded_or_mismatched_tmpfs(self):
        record = inspect_record()
        record["HostConfig"]["Tmpfs"][DATA_DIRECTORY] = "rw"
        with self.assertRaisesRegex(RuntimeError, "Isolated disposable"):
            validate_container_isolation(record)

    def test_rejects_external_network_and_port_bindings(self):
        for key, value in (
            ("NetworkMode", "bridge"),
            ("PortBindings", {"5432/tcp": [{"HostIp": "0.0.0.0"}]}),
        ):
            record = copy.deepcopy(inspect_record())
            record["HostConfig"][key] = value
            with self.subTest(key=key):
                with self.assertRaisesRegex(RuntimeError, "Isolated disposable"):
                    validate_container_isolation(record)


if __name__ == "__main__":
    unittest.main()
