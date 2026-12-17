"""Full-stack session: Active-Active + TLS + IP ACL on stretch-ready topology."""

from datetime import datetime

from cli.ceph.ceph import Ceph
from cli.exceptions import ConfigError, OperationFailedError
from tests.nfs.lib.combo.constants import (
    COMBO_3AZ_PLACEMENT,
    COMBO_PLACEMENT,
    DEFAULT_PORTS,
    DEPLOY_TIMEOUT,
    EXPORT_NAME,
    FS_NAME,
    HEALTH_CHECK_INTERVAL,
    NFS_EXPORT_FS_TYPE,
    NFS_MOUNT,
    NFS_MOUNT_DENY,
    NFS_VERSION,
    POLL_INTERVAL_SEC,
    SERVICE_ID_PREFIX,
    log_section,
)
from tests.nfs.lib.combo.hosts import apply_labels_to_hosts, resolve_combo_placement
from tests.nfs.lib.combo import tls as combo_tls
from tests.nfs.lib.multi_active import (
    NfsMultiActiveCleanup,
    NfsMultiActiveClient,
    NfsMultiActiveConfig,
    NfsMultiActiveDeploy,
    NfsMultiActiveFailover,
    NfsMultiActiveHaproxy,
)
from utility.log import Log

log = Log(__name__)


class ComboStack:
    """Bring up / tear down AA + TLS + client-addr export; hold shared context."""

    def __init__(self, ceph_cluster, config=None):
        self.ceph_cluster = ceph_cluster
        self.config = config or {}
        self.ctx = {}
        # Background IO sessions registered by workflows; cleared on stop/teardown.
        self.bg_io_sessions = None

    def _clients(self):
        clients = self.ceph_cluster.get_nodes("client")
        need = int(self.config.get("clients", 2))
        if len(clients) < need:
            raise ConfigError(f"Need {need} clients, found {len(clients)}")
        return clients[: max(need, 2)]

    def _ports(self):
        ports = self.config.get("ports") or DEFAULT_PORTS
        if len(ports) != 3:
            raise ConfigError("ports must be [backend, frontend, monitor]")
        return tuple(int(p) for p in ports)

    def _placement(self):
        if self.config.get("placement"):
            return self.config["placement"]
        if self.config.get("cross_az", True):
            return dict(COMBO_3AZ_PLACEMENT)
        return dict(COMBO_PLACEMENT)

    def _fs_name(self):
        return self.config.get("fs_name") or self.config.get("fs") or FS_NAME

    def _export_name(self):
        return self.config.get("export_name", EXPORT_NAME)

    def _nfs_mount(self):
        return self.config.get("nfs_mount", NFS_MOUNT)

    def _update_ctx(self, **kwargs):
        """Merge into ctx so teardown can clean up after a partial bring_up."""
        if not self.ctx:
            self.ctx = {}
        self.ctx.update(kwargs)

    def bring_up(self, *, mount=True, client_addrs=None, deny_client=None):
        """
        Deploy AA+TLS+ingress, create ACL export, optionally TLS-mount clients.

        ``client_addrs``: list/str for ``--client-addr`` (default: allow-listed
        client IPs). Pass empty list to skip ACL restriction.

        Ctx is updated progressively so ``teardown()`` can clean partial deploys.
        """
        log_section(log, "COMBO STACK BRING-UP")
        clients = self._clients()
        client1 = clients[0]
        placement = self._placement()
        host_info = resolve_combo_placement(
            self.ceph_cluster, self.config, placement
        )
        nfs_nodes = host_info["nfs_nodes"]
        nfs_hosts = host_info["nfs_hosts"]
        ingress_hosts = host_info["ingress_hosts"]
        deploy_nodes = host_info["deploy_nodes"]
        nfs_count = host_info["nfs_count"]
        labels = host_info["labels"]
        spare_host = host_info["spare_host"]
        az_groups = host_info["az_groups"]
        nfs_dcs = host_info.get("nfs_dcs") or []

        backend_port, frontend_port, monitor_port = self._ports()
        vip = NfsMultiActiveConfig.get_vips(self.config)[0]
        nfs_name = (
            f"{self.config.get('service_id_prefix', SERVICE_ID_PREFIX)}-"
            f"{datetime.now().strftime('%Y%m%d%H%M%S')}"
        )
        fs_name = self._fs_name()
        export_name = self._export_name()
        nfs_mount = self._nfs_mount()

        if len(nfs_hosts) < 3 or len(set(nfs_dcs)) < 3:
            raise ConfigError(
                "Combo AA requires one NFS host in each of DC1/DC2/DC3; "
                f"got hosts={nfs_hosts} dcs={nfs_dcs}"
            )
        log.info(
            "Deploying NFS AA across 3 datacenters: %s",
            list(zip(nfs_hosts, nfs_dcs)),
        )

        self._update_ctx(
            ceph_cluster=self.ceph_cluster,
            config=self.config,
            clients=clients,
            client1=client1,
            deny_client=deny_client,
            nfs_nodes=nfs_nodes,
            nfs_hosts=nfs_hosts,
            ingress_hosts=ingress_hosts,
            deploy_nodes=deploy_nodes,
            nfs_count=nfs_count,
            labels=labels,
            spare_host=spare_host,
            az_groups=az_groups,
            nfs_dcs=nfs_dcs,
            placement=placement,
            nfs_name=nfs_name,
            vip=vip,
            backend_port=backend_port,
            frontend_port=frontend_port,
            monitor_port=monitor_port,
            nfs_mount=nfs_mount,
            export_name=export_name,
            fs_name=fs_name,
            mounted_clients=[],
            labels_applied=False,
            export_created=False,
            cluster_deployed=False,
        )

        # Label only the chosen per-DC hosts (explicit hosts also set on specs)
        apply_labels_to_hosts(client1, nfs_hosts, labels["nfs"])
        apply_labels_to_hosts(client1, ingress_hosts, labels["ingress"])
        self._update_ctx(labels_applied=True)

        cert_key, cert, ca_cert, cert_source = combo_tls.build_tls_material(
            vip, nfs_nodes, self.config
        )
        tls_kwargs = combo_tls.tls_spec_kwargs(
            self.config, cert_key, cert, ca_cert, cert_source
        )
        self._update_ctx(
            ca_cert=ca_cert,
            cert_key=cert_key,
            cert=cert,
            certificate_source=cert_source,
        )

        # Explicit hosts= (not label-only) so orch places exactly one daemon per DC
        nfs_spec = NfsMultiActiveConfig.build_nfs_spec(
            nfs_hosts,
            nfs_count,
            nfs_name,
            backend_port,
            label=None,
            **tls_kwargs,
        )
        ingress_spec = NfsMultiActiveConfig.build_ingress_spec(
            vip,
            nfs_name,
            frontend_port,
            monitor_port,
            self.config.get("health_check_interval", HEALTH_CHECK_INTERVAL),
            ingress_hostnames=ingress_hosts,
            haproxy_peer_communication_port=self.config.get(
                "haproxy_peer_communication_port"
            ),
        )

        deploy = NfsMultiActiveDeploy(self.ceph_cluster, nfs_name, vip, client=client1)
        haproxy = NfsMultiActiveHaproxy(
            self.ceph_cluster, nfs_name, info_client=client1
        )
        failover = NfsMultiActiveFailover()
        stick_kwargs = {
            "stick_table_interval": int(
                self.config.get("poll_interval_sec", POLL_INTERVAL_SEC)
            )
        }
        self._update_ctx(
            nfs_spec=nfs_spec,
            ingress_spec=ingress_spec,
            deploy=deploy,
            haproxy=haproxy,
            failover=failover,
            stick_kwargs=stick_kwargs,
        )

        # Mark deployed before wait — orch apply may succeed even if VIP wait fails
        self._update_ctx(cluster_deployed=True)
        deploy.deploy(
            [nfs_spec, ingress_spec],
            deploy_nodes,
            deploy_timeout=int(self.config.get("deploy_timeout", DEPLOY_TIMEOUT)),
            expected_ingress_hosts=ingress_hosts,
            ingress_poll_interval=stick_kwargs["stick_table_interval"],
        )
        haproxy.validate_entries(**stick_kwargs)

        # Resolve allow-list: default = all selected clients
        if client_addrs is None:
            client_addrs = [
                NfsMultiActiveClient.client_mount_ip(c) for c in clients
            ]
        if isinstance(client_addrs, str):
            client_addrs = [client_addrs]
        self._update_ctx(client_addrs=client_addrs)

        export_kwargs = {"xprtsec": "tls"}
        if client_addrs:
            export_kwargs["client_addr"] = ",".join(client_addrs)

        Ceph(client1).nfs.export.create(
            fs_name=NFS_EXPORT_FS_TYPE,
            nfs_name=nfs_name,
            nfs_export=export_name,
            fs=fs_name,
            **export_kwargs,
        )
        self._update_ctx(export_created=True)
        NfsMultiActiveConfig.wait_until_export_visible(
            client1,
            nfs_name,
            export_name,
            interval=stick_kwargs["stick_table_interval"],
        )

        if ca_cert:
            combo_tls.prepare_tls_clients(clients, ca_cert)

        mounted = []
        if mount:
            allow_set = set(client_addrs or [])
            for client in clients:
                cip = NfsMultiActiveClient.client_mount_ip(client)
                if allow_set and cip not in allow_set and f"{cip}/32" not in allow_set:
                    if not any(
                        cip == a.split("/")[0] for a in allow_set if a
                    ):
                        log.info(
                            "Skipping mount for non-allow-listed client %s (%s)",
                            client.hostname,
                            cip,
                        )
                        continue
                combo_tls.mount_tls_via_vip(
                    client,
                    vip,
                    nfs_mount,
                    export_name,
                    frontend_port,
                    self.config.get("nfs_version", NFS_VERSION),
                )
                mounted.append(client)
                self._update_ctx(mounted_clients=list(mounted))
                haproxy.validate_entries(
                    mounted_clients=mounted, **stick_kwargs
                )

        deny = deny_client
        if deny is None and len(self.ceph_cluster.get_nodes("client")) > len(clients):
            deny = self.ceph_cluster.get_nodes("client")[len(clients)]

        self._update_ctx(
            deny_client=deny,
            mounted_clients=mounted,
            labels_applied=True,
            export_created=True,
            cluster_deployed=True,
        )
        log.info(
            "Combo stack up: nfs=%s vip=%s tls=%s clients=%s az=%s",
            nfs_name,
            vip,
            cert_source,
            [c.hostname for c in mounted],
            list(az_groups),
        )
        return self.ctx

    def teardown(self):
        """Unmount, delete export, remove cluster, clear labels (best-effort)."""
        log_section(log, "COMBO STACK TEARDOWN")
        ctx = self.ctx or {}
        if not ctx:
            log.info("No combo stack ctx; nothing to tear down")
            return
        client1 = ctx.get("client1")
        nfs_name = ctx.get("nfs_name")
        mounted = list(ctx.get("mounted_clients") or [])
        nfs_mount = ctx.get("nfs_mount", NFS_MOUNT)
        export_name = ctx.get("export_name", EXPORT_NAME)

        # Unmount all known clients first (even if export delete follows)
        for client in mounted:
            try:
                NfsMultiActiveClient._umount_lazy_then_force(client, nfs_mount)
                client.exec_command(
                    sudo=True, cmd=f"rm -rf {nfs_mount}", check_ec=False
                )
            except Exception as exc:
                log.warning("Umount cleanup on %s failed: %s", client.hostname, exc)
        deny = ctx.get("deny_client")
        if deny:
            for path in (NFS_MOUNT_DENY, f"{NFS_MOUNT_DENY}_plain"):
                try:
                    NfsMultiActiveClient._umount_lazy_then_force(deny, path)
                    deny.exec_command(
                        sudo=True, cmd=f"rm -rf {path}", check_ec=False
                    )
                except Exception as exc:
                    log.warning("Deny mount cleanup failed: %s", exc)

        if ctx.get("export_created") and client1 and nfs_name:
            try:
                Ceph(client1).nfs.export.delete(nfs_name, export_name)
            except Exception as exc:
                log.warning("Export delete failed: %s", exc)

        # Always attempt cluster rm when we have a name (partial deploy safe)
        if nfs_name and (ctx.get("cluster_deployed") or ctx.get("labels_applied")):
            try:
                NfsMultiActiveCleanup(self.ceph_cluster).remove_cluster(nfs_name)
            except Exception as exc:
                log.warning("NFS cluster cleanup failed: %s", exc)

        if ctx.get("labels_applied") and client1:
            try:
                NfsMultiActiveConfig.clear_placement_labels(
                    client1, ctx.get("nfs_nodes") or [], ctx.get("labels") or {}
                )
            except Exception as exc:
                log.warning("Label cleanup failed: %s", exc)
        self.ctx = {}

    def assert_deny_mount(self, client=None):
        """Denied client must fail TLS mount (ACL), distinct from stack health."""
        ctx = self.ctx
        client = client or ctx.get("deny_client")
        if client is None:
            raise ConfigError("No deny_client available for ACL negative check")
        # Ensure deny client IP is not in allow list
        deny_ip = NfsMultiActiveClient.client_mount_ip(client)
        if deny_ip in (ctx.get("client_addrs") or []):
            raise ConfigError(
                f"deny_client {client.hostname} IP {deny_ip} is allow-listed"
            )
        combo_tls.assert_tls_mount_fails(
            client,
            ctx["vip"],
            ctx["export_name"],
            ctx["frontend_port"],
            NFS_MOUNT_DENY,
            ctx["config"].get("nfs_version", NFS_VERSION),
            context="ACL deny via TLS VIP",
        )

    def assert_allow_mount_and_io(self):
        ctx = self.ctx
        clients = ctx["mounted_clients"]
        if len(clients) < 2:
            raise OperationFailedError("Need ≥2 mounted clients for multi-client IO")
        NfsMultiActiveClient.run_basic_io(
            clients[0],
            clients[1],
            ctx["nfs_mount"],
            file_count=int(self.config.get("io_file_count", 2)),
            io_subdir="combo_rw",
        )
        ctx["haproxy"].validate_entries(
            mounted_clients=clients, **ctx["stick_kwargs"]
        )

    def update_client_addr(self, client_addrs):
        """Live ACL update: recreate export policy via export create/rm + recreate.

        Ganesha export client-addr is applied by deleting and recreating the
        export with the new allow list (keeps path/fs). Callers remount as needed.
        """
        ctx = self.ctx
        client1 = ctx["client1"]
        nfs_name = ctx["nfs_name"]
        export_name = ctx["export_name"]
        fs_name = ctx["fs_name"]
        if isinstance(client_addrs, str):
            client_addrs = [client_addrs]

        # Unmount before export swap
        for client in list(ctx.get("mounted_clients") or []):
            NfsMultiActiveClient._umount_lazy_then_force(client, ctx["nfs_mount"])
        ctx["mounted_clients"] = []

        Ceph(client1).nfs.export.delete(nfs_name, export_name)
        Ceph(client1).nfs.export.create(
            fs_name=NFS_EXPORT_FS_TYPE,
            nfs_name=nfs_name,
            nfs_export=export_name,
            fs=fs_name,
            xprtsec="tls",
            client_addr=",".join(client_addrs),
        )
        NfsMultiActiveConfig.wait_until_export_visible(client1, nfs_name, export_name)
        ctx["client_addrs"] = client_addrs
        for client in ctx["clients"]:
            ip = NfsMultiActiveClient.client_mount_ip(client)
            if ip not in client_addrs:
                continue
            combo_tls.mount_tls_via_vip(
                client,
                ctx["vip"],
                ctx["nfs_mount"],
                export_name,
                ctx["frontend_port"],
                ctx["config"].get("nfs_version", NFS_VERSION),
            )
            ctx["mounted_clients"].append(client)
        log.info("Live ACL updated to %s", client_addrs)

    def scale_add_nfs_host(self):
        """Add spare host into NFS placement (label swap grow)."""
        ctx = self.ctx
        spare = ctx.get("spare_host")
        if not spare:
            raise ConfigError("No spare_host for scale-add")
        client1 = ctx["client1"]
        labels = ctx["labels"]
        nfs_label = labels["nfs"]
        # Add spare to NFS label set; bump count via reapply
        client1.exec_command(
            sudo=True, cmd=f"ceph orch host label add {spare} {nfs_label}"
        )
        new_count = ctx["nfs_count"] + 1
        nfs_hosts = list(ctx["nfs_hosts"]) + [spare]
        tls_kwargs = combo_tls.tls_spec_kwargs(
            ctx["config"],
            ctx.get("cert_key"),
            ctx.get("cert"),
            ctx.get("ca_cert"),
            ctx.get("certificate_source"),
        )
        nfs_spec = NfsMultiActiveConfig.build_nfs_spec(
            nfs_hosts,
            new_count,
            ctx["nfs_name"],
            ctx["backend_port"],
            label=None,
            **tls_kwargs,
        )
        ctx["deploy"].reapply_specs(
            [nfs_spec, ctx["ingress_spec"]],
            ctx["deploy_nodes"],
            deploy_timeout=int(ctx["config"].get("deploy_timeout", DEPLOY_TIMEOUT)),
        )
        ctx["nfs_spec"] = nfs_spec
        ctx["nfs_count"] = new_count
        ctx["nfs_hosts"] = nfs_hosts
        ctx["failover"].wait_nfs_daemons(
            ctx["haproxy"].validator,
            ctx["nfs_name"],
            new_count,
            timeout=int(ctx["config"].get("deploy_timeout", DEPLOY_TIMEOUT)),
        )
        log.info("Scaled NFS count to %s including %s", new_count, spare)
        return spare


def bring_up_stack(ceph_cluster, config, **kwargs):
    stack = ComboStack(ceph_cluster, config)
    stack.bring_up(**kwargs)
    return stack
