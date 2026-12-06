"""NFS-only staggered upgrade used by rolling-upgrade suites."""

from tests.nfs.lib.staggered_upgrade import run_nfs_staggered_upgrade


def run(ceph_cluster, **kw):
    """Start an NFS one-daemon-at-a-time upgrade and monitor it to completion."""
    config = kw.get("config") or {}
    config["overrides"] = kw.get("test_data", {}).get("custom_config_dict")
    return run_nfs_staggered_upgrade(ceph_cluster, config)
