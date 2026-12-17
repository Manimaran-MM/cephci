"""AZ loss / restore helpers for combo stack on 3AZ or synthetic AZ groups."""

from threading import Thread

from ceph.waiter import WaitUntil
from cli.exceptions import OperationFailedError
from cli.utilities.utils import get_ip_from_node, reboot_node
from tests.nfs.lib.combo.hosts import find_node_by_hostname, hosts_in_az
from tests.nfs.lib.combo.constants import log_section
from utility.log import Log

log = Log(__name__)


def _power_off_node(node):
    vm_node = getattr(node, "vm_node", None)
    if vm_node is None or not hasattr(vm_node, "shutdown"):
        raise OperationFailedError(
            f"poweroff requires vm_node.shutdown on {node.hostname}"
        )
    log.info("Powering off %s (vm_node.shutdown)", node.hostname)
    th = Thread(target=vm_node.shutdown, kwargs={"wait": True})
    th.start()
    return th


def _power_on_node(node):
    vm_node = getattr(node, "vm_node", None)
    if vm_node is None:
        raise OperationFailedError(
            f"power_on requires vm_node on {node.hostname}"
        )
    for attr in ("power_on", "start", "on"):
        if hasattr(vm_node, attr):
            log.info("Powering on %s via vm_node.%s", node.hostname, attr)
            getattr(vm_node, attr)()
            try:
                node.reconnect()
            except Exception as exc:
                log.warning("reconnect after power_on on %s: %s", node.hostname, exc)
            return
    raise OperationFailedError(
        f"power_on requires vm_node power API on {node.hostname}"
    )


def power_off_hosts(nodes, hostnames):
    """Power off listed hosts; return started threads."""
    threads = []
    for hostname in hostnames:
        node = find_node_by_hostname(nodes, hostname)
        if node is None:
            raise OperationFailedError(f"Unknown host for poweroff: {hostname}")
        threads.append(_power_off_node(node))
    for th in threads:
        th.join(timeout=300)
    return threads


def power_on_hosts(nodes, hostnames):
    for hostname in hostnames:
        node = find_node_by_hostname(nodes, hostname)
        if node is None:
            raise OperationFailedError(f"Unknown host for power_on: {hostname}")
        _power_on_node(node)


def power_off_az(nodes, az_groups, az_name):
    """Power off every host in ``az_name``. Returns hostnames powered off."""
    hostnames = hosts_in_az(az_groups, az_name)
    if not hostnames:
        raise OperationFailedError(f"No hosts in AZ {az_name!r}")
    log_section(log, f"POWER OFF AZ {az_name}")
    log.info("Powering off AZ %s hosts: %s", az_name, hostnames)
    power_off_hosts(nodes, hostnames)
    return hostnames


def power_on_az(nodes, az_groups, az_name, hostnames=None):
    hostnames = hostnames or hosts_in_az(az_groups, az_name)
    log_section(log, f"POWER ON AZ {az_name}")
    log.info("Powering on AZ %s hosts: %s", az_name, hostnames)
    power_on_hosts(nodes, hostnames)


def wait_vip_on_survivors(nodes, vip, exclude_hostnames, timeout=180):
    """Wait until VIP appears on a node not in ``exclude_hostnames``."""
    vip_addr = vip.split("/")[0]
    exclude = set(exclude_hostnames or [])
    for _ in WaitUntil(timeout=timeout, interval=5):
        for node in nodes:
            if node.hostname in exclude:
                continue
            try:
                assigned = get_ip_from_node(node)
            except Exception as exc:
                log.debug("get_ip_from_node %s: %s", node.hostname, exc)
                continue
            if vip_addr in (assigned or []):
                log.info("VIP %s present on survivor %s", vip_addr, node.hostname)
                return node.hostname
    raise OperationFailedError(
        f"VIP {vip_addr} not observed on survivors within {timeout}s "
        f"(excluded={sorted(exclude)})"
    )


def az_of_hostname(az_groups, hostname):
    for az, nodes in (az_groups or {}).items():
        for node in nodes:
            if node.hostname == hostname:
                return az
    return None


def reboot_hosts(nodes, hostnames):
    for hostname in hostnames:
        node = find_node_by_hostname(nodes, hostname)
        if node is None:
            raise OperationFailedError(f"Unknown host for reboot: {hostname}")
        log.info("Rebooting %s", hostname)
        reboot_node(node)
