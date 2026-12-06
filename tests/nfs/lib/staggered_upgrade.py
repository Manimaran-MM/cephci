"""NFS-specific staggered upgrade helpers.

This module intentionally keeps rolling-upgrade behavior used by the NFS suites
out of the shared cephadm test module. Shared cephadm workflows retain their
existing semantics, while NFS coverage can enforce one-daemon-at-a-time NFS
upgrades and execute from the installer node.
"""

from ceph.ceph_admin.orch import Orch
from cli.cephadm.cephadm import CephAdm
from cli.exceptions import ConfigError
from cli.utilities.operations import wait_for_cluster_health
from utility.log import Log
from utility.utils import resolve_registry_host, resolve_registry_login

log = Log(__name__)


class NfsStaggeredUpgradeError(Exception):
    """Raised when an NFS staggered upgrade cannot be completed."""


def _login_upgrade_registry(orch, ceph_cluster, config):
    """Authenticate nodes against the registry hosting the target NFS image."""
    overrides = config.get("overrides") or {}
    registry_host = resolve_registry_host(
        overrides=overrides,
        image=config.get("container_image"),
        key="upgrade-registry",
    )
    if not registry_host:
        log.warning("No upgrade registry host resolved; skipping registry login")
        return

    reg_args = resolve_registry_login(registry_host)
    log.info(
        "Logging into upgrade registry %s (image=%s)",
        registry_host,
        config.get("container_image"),
    )
    for node in ceph_cluster.get_nodes(ignore="client"):
        orch.registry_login(node=node, args=reg_args)


def _execution_node(ceph_cluster):
    """Prefer the installer node; fall back to a monitor for old topologies."""
    installer_nodes = ceph_cluster.get_nodes(role="installer")
    if installer_nodes:
        return installer_nodes[0]
    mon_nodes = ceph_cluster.get_nodes(role="mon")
    if not mon_nodes:
        raise ConfigError("NFS staggered upgrade needs an installer or mon node")
    return mon_nodes[0]


def _set_osd_flags(node, osd_flags, set_flag):
    for flag in osd_flags:
        if set_flag:
            result = CephAdm(node).ceph.osd.set(flag)
        else:
            result = CephAdm(node).ceph.osd.unset(flag)
        if result:
            action = "set" if set_flag else "unset"
            raise NfsStaggeredUpgradeError(f"Unable to {action} osd flag {flag}")


def run_nfs_staggered_upgrade(ceph_cluster, config):
    """Run an NFS-only, one-daemon-at-a-time upgrade to ``container_image``."""
    config["overrides"] = config.get("overrides") or {}
    action = config.get("action")
    daemon_types = config.get("daemon_types")
    limit = config.get("limit")
    target_image = config.get("container_image")
    osd_flags = config.get("osd_flags") or []

    if action != "daemon_types":
        raise ConfigError("NFS staggered upgrade requires action=daemon_types")
    if daemon_types != "nfs":
        raise ConfigError("NFS staggered upgrade requires daemon_types=nfs")
    try:
        limit = int(limit)
    except (TypeError, ValueError) as exc:
        raise ConfigError("NFS staggered upgrade requires a numeric limit") from exc
    if limit != 1:
        raise ConfigError("NFS rolling upgrade requires limit=1")
    if not target_image:
        raise ConfigError("NFS staggered upgrade requires container_image")

    node = _execution_node(ceph_cluster)
    clients = ceph_cluster.get_nodes(role="client")
    if not clients:
        raise ConfigError("NFS staggered upgrade needs at least one client node")

    orch = Orch(cluster=ceph_cluster, **config)

    health = wait_for_cluster_health(clients, "HEALTH_OK", 300, 10)
    if health == "HEALTH_ERR":
        raise NfsStaggeredUpgradeError("Cluster is in HEALTH_ERR before upgrade")

    _set_osd_flags(node, osd_flags, True)
    try:
        _login_upgrade_registry(orch, ceph_cluster, config)
        if CephAdm(node).ceph.orch.upgrade.check(image=target_image):
            raise NfsStaggeredUpgradeError("Upgrade image check failed")

        log.info(
            "Starting NFS staggered upgrade to %s with daemon_types=%s limit=%s",
            target_image,
            daemon_types,
            limit,
        )
        if CephAdm(node).ceph.orch.upgrade.start(
            image=target_image, daemon_types=daemon_types, limit=limit
        ):
            raise NfsStaggeredUpgradeError("Unable to start NFS staggered upgrade")

        orch.monitor_upgrade_status()
    finally:
        _set_osd_flags(node, osd_flags, False)

    health = wait_for_cluster_health(clients, "HEALTH_OK", 300, 10)
    if health == "HEALTH_ERR":
        raise NfsStaggeredUpgradeError("Cluster is in HEALTH_ERR after upgrade")
    return 0
