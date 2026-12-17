"""Host / AZ resolution for combo stack — one NFS backend per datacenter."""

import json

from cli.exceptions import ConfigError
from tests.nfs.lib.combo.constants import (
    COMBO_LABELS,
    DC_NAMES,
    DC_ROLES,
    MIN_NFS_NODES,
)
from tests.nfs.lib.multi_active.placement import hostnames, unique_nodes
from utility.log import Log

log = Log(__name__)

# Networks used by conf/tentacle/nfs/3AZ-NFS-cluster-rhos-d.yaml
_NETWORK_TO_DC = {
    "provider_net_cci_15": "DC1",
    "provider_net_cci_13": "DC2",
    "provider_net_cci_16": "DC3",
}


def resolve_nfs_capable_nodes(ceph_cluster):
    """Return NFS-capable nodes: role ``nfs`` or ``nfs-DC*`` (3AZ), hostname-sorted."""
    nodes = list(ceph_cluster.get_nodes("nfs") or [])
    if nodes:
        return sorted(nodes, key=lambda n: n.hostname)

    by_host = {}
    for role in DC_ROLES:
        for node in ceph_cluster.get_nodes(role) or []:
            by_host[node.hostname] = node
    if not by_host:
        raise ConfigError(
            "No NFS-capable nodes found (role 'nfs' or nfs-DC1/DC2/DC3)"
        )
    nodes = sorted(by_host.values(), key=lambda n: n.hostname)
    log.info("Resolved %d NFS-capable nodes via nfs-DC* roles", len(nodes))
    return nodes


def _orch_host_locations(client):
    """Return {hostname: datacenter} from ``ceph orch host ls`` when available."""
    mapping = {}
    try:
        raw, _ = client.exec_command(
            sudo=True,
            cmd="ceph orch host ls --format json",
            check_ec=False,
            timeout=60,
        )
        text = (raw or "").strip() if isinstance(raw, str) else ""
        if not text:
            return mapping
        data = json.loads(text)
        for entry in data if isinstance(data, list) else []:
            hostname = entry.get("hostname") or entry.get("addr")
            loc = entry.get("location") or {}
            if isinstance(loc, dict):
                dc = loc.get("datacenter") or loc.get("root")
            else:
                dc = None
            if hostname and dc:
                mapping[str(hostname)] = str(dc)
    except Exception as exc:
        log.debug("orch host ls location lookup failed: %s", exc)
    return mapping


def _normalize_dc(loc):
    if not loc:
        return None
    loc = str(loc)
    for dc in DC_NAMES:
        if dc.lower() == loc.lower() or loc.upper() == dc:
            return dc
        if loc.upper().endswith(dc) or dc in loc.upper():
            return dc
    return loc


def _dc_from_node_id(node):
    """Map 3AZ conf node ids: node1-3→DC1, node4-6→DC2, node7-9→DC3."""
    import re

    candidates = [
        str(getattr(node, "id", "") or ""),
        str(getattr(node, "ceph_nodename", "") or ""),
        str(getattr(node, "hostname", "") or ""),
    ]
    for text in candidates:
        match = re.search(r"(?:^|[^0-9])node(\d+)(?:[^0-9]|$)", text, re.I)
        if not match:
            match = re.fullmatch(r"(\d+)", text.strip())
        if not match:
            continue
        num = int(match.group(1))
        if 1 <= num <= 3:
            return "DC1"
        if 4 <= num <= 6:
            return "DC2"
        if 7 <= num <= 9:
            return "DC3"
    return None


def node_datacenter(node, orch_locations=None, config=None):
    """
    Resolve physical datacenter for a node.

    Order: suite ``az_map`` → orch host location → vm_node.location →
    networks → node id layout (3AZ conf) — never ``nfs-DC*`` service roles
    (those service groups already span AZs).
    """
    config = config or {}
    az_map = config.get("az_map") or {}
    if node.hostname in az_map:
        return _normalize_dc(az_map[node.hostname])
    # Allow mapping by conf node id as well
    node_id = str(getattr(node, "id", "") or "")
    if node_id and node_id in az_map:
        return _normalize_dc(az_map[node_id])

    orch_locations = orch_locations or {}
    if node.hostname in orch_locations:
        return _normalize_dc(orch_locations[node.hostname])

    vm = getattr(node, "vm_node", None)
    loc = getattr(vm, "location", None) if vm else None
    if isinstance(loc, dict):
        loc = loc.get("datacenter") or loc.get("openstack") or loc.get("ibmc")
    loc = _normalize_dc(loc)
    if loc in DC_NAMES:
        return loc

    networks = []
    for attr in ("networks", "network"):
        val = getattr(node, attr, None)
        if val:
            if isinstance(val, dict):
                networks.extend(val.keys())
            elif isinstance(val, (list, tuple)):
                networks.extend(val)
            else:
                networks.append(val)
    if vm is not None:
        for attr in ("networks", "network_name", "network"):
            val = getattr(vm, attr, None)
            if val:
                if isinstance(val, (list, tuple)):
                    networks.extend(val)
                else:
                    networks.append(val)
    for net in networks:
        net_name = net if isinstance(net, str) else str(net)
        if net_name in _NETWORK_TO_DC:
            return _NETWORK_TO_DC[net_name]
        for key, dc in _NETWORK_TO_DC.items():
            if key in net_name:
                return dc

    return _dc_from_node_id(node)


def group_nodes_by_az(nodes, orch_locations=None, config=None):
    """Group nodes by physical DC (DC1/DC2/DC3 preferred)."""
    groups = {dc: [] for dc in DC_NAMES}
    unknown = []
    for node in nodes:
        dc = node_datacenter(node, orch_locations=orch_locations, config=config)
        if dc in groups:
            groups[dc].append(node)
        elif dc:
            groups.setdefault(dc, []).append(node)
        else:
            unknown.append(node)
    result = {k: v for k, v in groups.items() if v}
    if unknown and not result:
        # Last resort: synthesize 3 buckets for baremetal without location
        n = len(unknown)
        chunk = max(1, (n + 2) // 3)
        for i, name in enumerate(DC_NAMES):
            slice_nodes = unknown[i * chunk : (i + 1) * chunk]
            if slice_nodes:
                result[name] = slice_nodes
        leftover = unknown[3 * chunk :]
        if leftover and result:
            result[DC_NAMES[0]].extend(leftover)
        elif leftover:
            result["AZ0"] = leftover
        log.warning(
            "No DC location on nodes; synthesized AZ buckets: %s",
            {k: [n.hostname for n in v] for k, v in result.items()},
        )
    elif unknown:
        log.warning(
            "Nodes without DC location (excluded from AZ placement): %s",
            [n.hostname for n in unknown],
        )
    return result


def pick_one_host_per_datacenter(az_groups, required_dcs=None):
    """
    Pick exactly one NFS host from each required datacenter.

    Raises ConfigError unless every required DC has ≥1 host.
    """
    required_dcs = tuple(required_dcs or DC_NAMES)
    missing = [dc for dc in required_dcs if not az_groups.get(dc)]
    if missing:
        have = {k: [n.hostname for n in v] for k, v in az_groups.items()}
        raise ConfigError(
            f"Need NFS-capable hosts in each of {list(required_dcs)}; "
            f"missing={missing}, have={have}"
        )
    picked = []
    for dc in required_dcs:
        node = az_groups[dc][0]
        picked.append(node)
        log.info("NFS placement: %s → datacenter %s", node.hostname, dc)
    return picked


def pick_ingress_hosts(az_groups, nfs_hosts, count=3):
    """Prefer one ingress host per DC (reuse NFS hosts when needed)."""
    required = list(DC_NAMES)[:count]
    picked = []
    seen = set()
    # Prefer hosts not already used as NFS first? For AA VIP, co-locating
    # ingress on the same 3 DC hosts is fine and common.
    nfs_set = {h.hostname if hasattr(h, "hostname") else h for h in nfs_hosts}
    # First pass: one per DC from az_groups (prefer non-NFS if available)
    for dc in required:
        bucket = az_groups.get(dc) or []
        alt = [n for n in bucket if n.hostname not in nfs_set]
        choice = alt[0] if alt else (bucket[0] if bucket else None)
        if choice and choice.hostname not in seen:
            picked.append(choice)
            seen.add(choice.hostname)
    # Fill from nfs_hosts if still short
    for host in nfs_hosts:
        node = host if hasattr(host, "hostname") else None
        if node is None:
            continue
        if len(picked) >= count:
            break
        if node.hostname not in seen:
            picked.append(node)
            seen.add(node.hostname)
    if len(picked) < min(2, count):
        raise ConfigError(
            f"Need ≥2 ingress hosts across DCs, found {len(picked)}"
        )
    return picked


def apply_labels_to_hosts(client, hosts, label):
    """Add orch host label to each hostname."""
    for host in hosts:
        hostname = host.hostname if hasattr(host, "hostname") else host
        client.exec_command(
            sudo=True,
            cmd=f"ceph orch host label add {hostname} {label}",
        )
    log.info("Applied label %r on %s", label, hosts if isinstance(hosts[0], str) else hostnames(hosts))


def resolve_combo_placement(ceph_cluster, config, placement=None):
    """
    Resolve placement with **one NFS daemon per datacenter** (DC1, DC2, DC3).

    Returns nfs_hosts (3 hostnames, one per DC), ingress_hosts spanning DCs,
    deploy_nodes, nfs_count=3, labels, spare_host, az_groups, nfs_host_nodes.
    """
    config = config or {}
    clients = ceph_cluster.get_nodes("client")
    client = clients[0] if clients else ceph_cluster.get_nodes("installer")[0]
    orch_locations = _orch_host_locations(client)

    nfs_nodes = resolve_nfs_capable_nodes(ceph_cluster)
    az_groups = group_nodes_by_az(
        nfs_nodes, orch_locations=orch_locations, config=config
    )

    require_three_dc = bool(config.get("cross_az", True))
    required_dcs = tuple(config.get("required_dcs") or DC_NAMES)

    if require_three_dc:
        if len([dc for dc in required_dcs if az_groups.get(dc)]) < 3:
            raise ConfigError(
                "Combo AA requires NFS hosts in 3 datacenters "
                f"({list(required_dcs)}); resolved az_groups="
                f"{ {k: [n.hostname for n in v] for k, v in az_groups.items()} }. "
                "Set suite config az_map: {hostname: DC1|DC2|DC3} if locations "
                "are not on the nodes."
            )
        nfs_host_nodes = pick_one_host_per_datacenter(az_groups, required_dcs)
        nfs_count = 3
    else:
        nfs_count = int(config.get("nfs_count", 2))
        nfs_host_nodes = pick_one_host_per_datacenter(
            az_groups, required_dcs[: max(nfs_count, 1)]
        )[:nfs_count]

    nfs_hosts = hostnames(nfs_host_nodes)
    # Assert distinct DCs
    dcs = [
        node_datacenter(n, orch_locations=orch_locations, config=config)
        for n in nfs_host_nodes
    ]
    if require_three_dc and len(set(dcs)) < 3:
        raise ConfigError(
            f"NFS hosts must span 3 datacenters; got {list(zip(nfs_hosts, dcs))}"
        )

    ingress_count = int(config.get("ingress_count", 3))
    ingress_nodes = pick_ingress_hosts(az_groups, nfs_host_nodes, count=ingress_count)
    # Prefer co-locating ingress on the same 3 DC NFS hosts for VIP HA across AZs
    if require_three_dc and len(nfs_host_nodes) == 3:
        ingress_nodes = list(nfs_host_nodes)
    ingress_hosts = hostnames(ingress_nodes)

    # Spare: first host not in nfs set (for scale-add)
    nfs_set = set(nfs_hosts)
    spare_host = None
    for node in nfs_nodes:
        if node.hostname not in nfs_set:
            spare_host = node.hostname
            break

    labels = (placement or {}).get("labels") or dict(COMBO_LABELS)
    deploy_nodes = unique_nodes(nfs_host_nodes, ingress_nodes)
    if spare_host:
        spare_node = find_node_by_hostname(nfs_nodes, spare_host)
        if spare_node:
            deploy_nodes = unique_nodes(deploy_nodes, [spare_node])

    log.info(
        "Combo 3-DC placement: nfs=%s (dcs=%s) ingress=%s spare=%s",
        nfs_hosts,
        dcs,
        ingress_hosts,
        spare_host,
    )
    if len(nfs_nodes) < MIN_NFS_NODES:
        raise ConfigError(
            f"Need {MIN_NFS_NODES} NFS-capable nodes, found {len(nfs_nodes)}"
        )

    return {
        "nfs_nodes": nfs_nodes,
        "nfs_host_nodes": nfs_host_nodes,
        "nfs_hosts": nfs_hosts,
        "ingress_hosts": ingress_hosts,
        "ingress_nodes": ingress_nodes,
        "deploy_nodes": deploy_nodes,
        "nfs_count": nfs_count,
        "labels": labels,
        "spare_host": spare_host,
        "az_groups": az_groups,
        "nfs_dcs": dcs,
    }


def hosts_in_az(az_groups, az_name):
    """Return hostname list for one AZ."""
    return hostnames(az_groups.get(az_name) or [])


def find_node_by_hostname(nodes, hostname):
    for node in nodes:
        if node.hostname == hostname:
            return node
    return None


__all__ = [
    "apply_labels_to_hosts",
    "find_node_by_hostname",
    "group_nodes_by_az",
    "hosts_in_az",
    "hostnames",
    "node_datacenter",
    "pick_ingress_hosts",
    "pick_one_host_per_datacenter",
    "resolve_combo_placement",
    "resolve_nfs_capable_nodes",
    "unique_nodes",
]
