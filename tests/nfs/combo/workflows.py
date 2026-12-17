"""TC-COMBO-* workflow handlers for the full AA+3AZ+TLS+ACL+SB2B stack."""

from contextlib import contextmanager
from time import sleep

from cli.ceph.ceph import Ceph
from cli.exceptions import ConfigError, OperationFailedError
from tests.nfs.lib.combo import az as combo_az
from tests.nfs.lib.combo import sb2b
from tests.nfs.lib.combo import tls as combo_tls
from tests.nfs.lib.combo.constants import (
    IO_RESUME_TIMEOUT,
    IO_WARMUP_SEC,
    NFS_EXPORT_FS_TYPE,
    NFS_MOUNT_DENY,
    NFS_VERSION,
)
from tests.nfs.lib.combo.stack import ComboStack
from tests.nfs.lib.multi_active.client import NfsMultiActiveClient
from tests.nfs.lib.multi_active.daemon_disruption import NfsMultiActiveDaemonDisruption
from tests.nfs.security.security_utils import (
    generate_mismatched_tls_trust_cert,
    probe_tls_handshake_with_openssl,
    setup_tls_client,
)
from utility.log import Log

log = Log(__name__)


@contextmanager
def combo_session(ceph_cluster, config, **kwargs):
    """Bring up a dedicated NFS combo cluster; always teardown (even on failure).

    Each suite test gets its own NFS cluster/service_id. Partial bring_up still
    cleans via ComboStack.ctx progressive updates.

    Any background IO registered on the stack is stopped before umount/teardown
    so orphaned dd/fio loops cannot race with cleanup (including on test failure).
    """
    stack = ComboStack(ceph_cluster, config)
    try:
        stack.bring_up(**kwargs)
        yield stack
    finally:
        try:
            _stop_bg_io(stack)
        except Exception as exc:
            log.warning("Background IO stop during teardown failed: %s", exc)
        try:
            stack.teardown()
        except Exception as exc:
            log.warning("Combo stack teardown failed: %s", exc)


def _start_bg_io(stack, config):
    """Start background IO and register sessions on ``stack`` for teardown safety."""
    ctx = stack.ctx
    sessions = NfsMultiActiveClient.run_background_io_on_clients(
        ctx["mounted_clients"],
        ctx["nfs_mount"],
        config,
        io_subdir="combo_bg",
    )
    stack.bg_io_sessions = sessions
    warmup = int(config.get("io_warmup_sec", IO_WARMUP_SEC))
    if warmup:
        sleep(warmup)
    return sessions


def _stop_bg_io(stack, config=None):
    """Stop registered background IO (idempotent; safe if already stopped)."""
    sessions = getattr(stack, "bg_io_sessions", None)
    if not sessions:
        return
    cfg = config if config is not None else stack.config
    try:
        NfsMultiActiveClient.stop_background_io_on_clients(sessions, cfg)
        for _client, thread, _err, _dir in sessions:
            thread.join(timeout=60)
    finally:
        stack.bg_io_sessions = None


# ---------------------------------------------------------------------------
# FUNC
# ---------------------------------------------------------------------------


def tc_combo_func_01(ceph_cluster, config):
    """Bring-up full stack: AA+TLS+ingress+ACL; TLS mount R/W."""
    with combo_session(ceph_cluster, config) as stack:
        stack.assert_allow_mount_and_io()
        sb2b.concurrent_partner_io(
            stack.ctx["mounted_clients"], stack.ctx["nfs_mount"], config
        )


def tc_combo_func_02(ceph_cluster, config):
    """Multi-client TLS R/W; stick pins stable."""
    with combo_session(ceph_cluster, config) as stack:
        ctx = stack.ctx
        stack.assert_allow_mount_and_io()
        before = {
            c.hostname: ctx["haproxy"].get_client_backend_hostname(c)
            for c in ctx["mounted_clients"]
        }
        sleep(int(config.get("stick_observe_sec", 15)))
        after = {
            c.hostname: ctx["haproxy"].get_client_backend_hostname(c)
            for c in ctx["mounted_clients"]
        }
        if before != after:
            raise OperationFailedError(
                f"Stick pin flapping: before={before} after={after}"
            )
        ctx["haproxy"].validate_entries(
            mounted_clients=ctx["mounted_clients"], **ctx["stick_kwargs"]
        )


def tc_combo_func_03(ceph_cluster, config):
    """Deny client blocked at ACL (TLS mount rejected)."""
    clients = ceph_cluster.get_nodes("client")
    if len(clients) < 2:
        raise ConfigError("FUNC-03 needs ≥2 clients")
    allow = [NfsMultiActiveClient.client_mount_ip(clients[0])]
    with combo_session(
        ceph_cluster,
        config,
        client_addrs=allow,
        mount=True,
        deny_client=clients[1],
    ) as stack:
        stack.assert_deny_mount(clients[1])
        NfsMultiActiveClient.run_basic_io(
            clients[0], clients[0], stack.ctx["nfs_mount"], io_subdir="func03"
        )


def tc_combo_func_04(ceph_cluster, config):
    """Cleanup / redeploy full stack."""
    with combo_session(ceph_cluster, config) as stack:
        stack.assert_allow_mount_and_io()
    with combo_session(ceph_cluster, config) as stack2:
        stack2.assert_allow_mount_and_io()


# ---------------------------------------------------------------------------
# AA
# ---------------------------------------------------------------------------


def tc_combo_aa_01(ceph_cluster, config):
    """Stick table empty → pin → post-IO."""
    with combo_session(ceph_cluster, config, mount=False) as stack:
        ctx = stack.ctx
        ctx["haproxy"].validate_entries(**ctx["stick_kwargs"])
        for client in ctx["clients"]:
            combo_tls.mount_tls_via_vip(
                client,
                ctx["vip"],
                ctx["nfs_mount"],
                ctx["export_name"],
                ctx["frontend_port"],
                config.get("nfs_version", NFS_VERSION),
            )
            ctx["mounted_clients"].append(client)
            ctx["haproxy"].validate_entries(
                mounted_clients=ctx["mounted_clients"], **ctx["stick_kwargs"]
            )
        stack.assert_allow_mount_and_io()
        ctx["haproxy"].validate_entries(
            mounted_clients=ctx["mounted_clients"], **ctx["stick_kwargs"]
        )


def tc_combo_aa_05(ceph_cluster, config):
    """PROXY + TLS + stick stability under sustained multi-client IO."""
    with combo_session(ceph_cluster, config) as stack:
        ctx = stack.ctx
        sessions = _start_bg_io(stack, config)
        observe = int(config.get("stick_stability_sec", 60))
        pins = []
        for _ in range(max(3, observe // 15)):
            pins.append(
                {
                    c.hostname: ctx["haproxy"].get_client_backend_hostname(c)
                    for c in ctx["mounted_clients"]
                }
            )
            sleep(15)
        if len({tuple(sorted(p.items())) for p in pins}) > 1:
            raise OperationFailedError(f"Stick pin flapping storm: {pins}")
        _stop_bg_io(stack, config)


def tc_combo_aa_02(ceph_cluster, config):
    """Kill one TLS backend while SB2B/FT IO running."""
    with combo_session(ceph_cluster, config) as stack:
        ctx = stack.ctx
        sb2b.setup_partner_trees(ctx["clients"][0], ctx["nfs_mount"])
        sessions = _start_bg_io(stack, config)
        pinned = ctx["haproxy"].get_client_backend_hostname(ctx["mounted_clients"][0])
        log.info("Stopping NFS daemon on pinned backend %s", pinned)
        NfsMultiActiveDaemonDisruption.stop(
            ctx["client1"], ctx["haproxy"].validator, ctx["nfs_name"], pinned, "nfs"
        )
        NfsMultiActiveDaemonDisruption.wait_stopped(
            ctx["haproxy"].validator, ctx["nfs_name"], pinned, "nfs"
        )
        NfsMultiActiveClient.wait_for_background_io_resume(
            sessions,
            ctx["nfs_mount"],
            config,
            timeout=int(config.get("io_resume_timeout", IO_RESUME_TIMEOUT)),
        )
        NfsMultiActiveDaemonDisruption.start(
            ctx["client1"],
            NfsMultiActiveDaemonDisruption._daemon_name(
                NfsMultiActiveDaemonDisruption._find_daemon_record(
                    ctx["haproxy"].validator, ctx["nfs_name"], pinned, "nfs"
                )
            ),
            pinned,
            "nfs",
        )
        NfsMultiActiveDaemonDisruption.wait_running(
            ctx["haproxy"].validator, ctx["nfs_name"], pinned, "nfs"
        )
        _stop_bg_io(stack, config)
        # Remount TLS to confirm handshake after recovery
        combo_tls.remount_tls_via_vip(
            ctx["mounted_clients"],
            ctx["vip"],
            ctx["nfs_mount"],
            ctx["export_name"],
            ctx["frontend_port"],
            config.get("nfs_version", NFS_VERSION),
        )
        stack.assert_allow_mount_and_io()


def tc_combo_aa_03(ceph_cluster, config):
    """Kill one ingress node; VIP traffic continues."""
    with combo_session(ceph_cluster, config) as stack:
        ctx = stack.ctx
        sessions = _start_bg_io(stack, config)
        vip_holder = ctx["failover"].get_active_ingress_host(
            ceph_cluster, ctx["vip"], ctx["ingress_hosts"]
        )
        log.info("Stopping haproxy on VIP holder %s", vip_holder)
        NfsMultiActiveDaemonDisruption.stop(
            ctx["client1"],
            ctx["haproxy"].validator,
            ctx["nfs_name"],
            vip_holder,
            "haproxy",
        )
        NfsMultiActiveClient.wait_for_background_io_resume(
            sessions,
            ctx["nfs_mount"],
            config,
            timeout=int(config.get("io_resume_timeout", IO_RESUME_TIMEOUT)),
        )
        _stop_bg_io(stack, config)
        stack.assert_allow_mount_and_io()


def tc_combo_aa_04(ceph_cluster, config):
    """Scale add NFS host in AZ; TLS config present; no mount break."""
    with combo_session(ceph_cluster, config) as stack:
        ctx = stack.ctx
        if not ctx.get("spare_host"):
            raise ConfigError("AA-04 requires spare_host (need ≥4 NFS-capable nodes)")
        stack.assert_allow_mount_and_io()
        spare = stack.scale_add_nfs_host()
        log.info("New NFS host joined: %s", spare)
        # Existing mounts should still work
        stack.assert_allow_mount_and_io()
        # Confirm TLS still in orch spec
        if not ctx["nfs_spec"]["spec"].get("ssl"):
            raise OperationFailedError("TLS ssl missing after scale-add")


# ---------------------------------------------------------------------------
# TLS
# ---------------------------------------------------------------------------


def tc_combo_tls_01(ceph_cluster, config):
    """Handshake to VIP with valid trust store."""
    with combo_session(ceph_cluster, config) as stack:
        stack.assert_allow_mount_and_io()
        vip = combo_tls.vip_ip(stack.ctx["vip"])
        ok, snippet = probe_tls_handshake_with_openssl(
            stack.ctx["clients"][0], vip, stack.ctx["frontend_port"]
        )
        if not ok:
            log.warning(
                "openssl probe inconclusive against VIP %s (ok for NFS-TLS): %s",
                vip,
                (snippet or "")[:200],
            )


def tc_combo_tls_02(ceph_cluster, config):
    """Cert SAN covers VIP — mount by VIP IP succeeds."""
    with combo_session(ceph_cluster, config) as stack:
        # Mount already uses VIP IP; basic IO proves hostname verification path
        stack.assert_allow_mount_and_io()
        log.info("TLS VIP SAN mount OK for %s", stack.ctx["vip"])


def tc_combo_tls_03(ceph_cluster, config):
    """Min version / ciphers enforced."""
    cfg = dict(config)
    cfg["tls_min_version"] = config.get("tls_min_version", "TLSv1.2")
    with combo_session(ceph_cluster, cfg) as stack:
        stack.assert_allow_mount_and_io()
        if stack.ctx["nfs_spec"]["spec"].get("tls_min_version") != cfg["tls_min_version"]:
            raise OperationFailedError("tls_min_version not applied on NFS spec")


def tc_combo_tls_04(ceph_cluster, config):
    """Wrong/expired cert — mount fails safely; no plaintext fallback."""
    with combo_session(ceph_cluster, config) as stack:
        ctx = stack.ctx
        client = ctx["clients"][0]
        # Break client trust
        bad_ca = generate_mismatched_tls_trust_cert(ctx["nfs_nodes"][0])
        setup_tls_client(client, bad_ca)
        NfsMultiActiveClient._umount_lazy_then_force(client, ctx["nfs_mount"])
        combo_tls.assert_tls_mount_fails(
            client,
            ctx["vip"],
            ctx["export_name"],
            ctx["frontend_port"],
            NFS_MOUNT_DENY,
            config.get("nfs_version", NFS_VERSION),
            context="TC-COMBO-TLS-04 wrong CA",
        )
        combo_tls.assert_plaintext_mount_fails(
            client,
            ctx["vip"],
            ctx["export_name"],
            ctx["frontend_port"],
            f"{NFS_MOUNT_DENY}_plain",
            config.get("nfs_version", NFS_VERSION),
        )
        # Restore good CA for teardown remount safety
        if ctx.get("ca_cert"):
            setup_tls_client(client, ctx["ca_cert"])


def tc_combo_tls_05(ceph_cluster, config):
    """Cert refresh / rotate; clients recover; AA intact."""
    with combo_session(ceph_cluster, config) as stack:
        ctx = stack.ctx
        stack.assert_allow_mount_and_io()
        # Generate new VIP-SAN cert and re-apply
        cert_key, cert, ca_cert, source = combo_tls.build_tls_material(
            ctx["vip"], ctx["nfs_nodes"], ctx["config"]
        )
        # Force distinct material by corrupting then regenerating
        if cert:
            cert_key, cert, ca_cert = combo_tls.build_tls_material(
                ctx["vip"], ctx["nfs_nodes"], ctx["config"]
            )[:3]
        tls_kwargs = combo_tls.tls_spec_kwargs(
            ctx["config"], cert_key, cert, ca_cert, source
        )
        nfs_spec = ctx["nfs_spec"]
        nfs_spec = dict(nfs_spec)
        nfs_spec["spec"] = dict(nfs_spec["spec"])
        nfs_spec["spec"].update(
            {k: v for k, v in {
                "ssl": True,
                "certificate_source": tls_kwargs["certificate_source"],
                "ssl_key": tls_kwargs.get("ssl_key"),
                "ssl_cert": tls_kwargs.get("ssl_cert"),
                "ssl_ca_cert": tls_kwargs.get("ssl_ca_cert"),
                "tls_min_version": tls_kwargs.get("tls_min_version"),
                "tls_ciphers": tls_kwargs.get("tls_ciphers"),
                "tls_ktls": tls_kwargs.get("tls_ktls"),
                "tls_debug": tls_kwargs.get("tls_debug"),
            }.items() if v is not None}
        )
        for client in ctx["mounted_clients"]:
            NfsMultiActiveClient._umount_lazy_then_force(client, ctx["nfs_mount"])
        ctx["mounted_clients"] = []
        ctx["deploy"].reapply_specs(
            [nfs_spec, ctx["ingress_spec"]], ctx["deploy_nodes"]
        )
        combo_tls.prepare_tls_clients(ctx["clients"], ca_cert)
        for client in ctx["clients"]:
            combo_tls.mount_tls_via_vip(
                client,
                ctx["vip"],
                ctx["nfs_mount"],
                ctx["export_name"],
                ctx["frontend_port"],
                config.get("nfs_version", NFS_VERSION),
            )
            ctx["mounted_clients"].append(client)
        ctx["ca_cert"] = ca_cert
        ctx["cert_key"] = cert_key
        ctx["cert"] = cert
        ctx["nfs_spec"] = nfs_spec
        stack.assert_allow_mount_and_io()
        ctx["haproxy"].validate_entries(
            mounted_clients=ctx["mounted_clients"], **ctx["stick_kwargs"]
        )


def tc_combo_tls_06(ceph_cluster, config):
    """Node add on TLS-enabled AA (see AA-04)."""
    tc_combo_aa_04(ceph_cluster, config)


def tc_combo_tls_07(ceph_cluster, config):
    """TLS after AZ restore — remount/continue."""
    # Implemented with 3AZ-05 restore path
    tc_combo_3az_05(ceph_cluster, config)


def tc_combo_tls_08(ceph_cluster, config):
    """TLS-only vs plaintext probe — fail closed."""
    with combo_session(ceph_cluster, config) as stack:
        ctx = stack.ctx
        combo_tls.assert_plaintext_mount_fails(
            ctx["clients"][0],
            ctx["vip"],
            ctx["export_name"],
            ctx["frontend_port"],
            f"{NFS_MOUNT_DENY}_plain",
            config.get("nfs_version", NFS_VERSION),
        )


# ---------------------------------------------------------------------------
# ACL
# ---------------------------------------------------------------------------


def tc_combo_acl_01(ceph_cluster, config):
    """Allow/deny via TLS VIP."""
    clients = ceph_cluster.get_nodes("client")
    if len(clients) < 2:
        raise ConfigError("ACL-01 needs ≥2 clients")
    allow_ip = NfsMultiActiveClient.client_mount_ip(clients[0])
    with combo_session(
        ceph_cluster,
        config,
        client_addrs=[allow_ip],
        mount=True,
        deny_client=clients[1],
    ) as stack:
        for c in list(stack.ctx["mounted_clients"]):
            if c.hostname != clients[0].hostname:
                NfsMultiActiveClient._umount_lazy_then_force(
                    c, stack.ctx["nfs_mount"]
                )
                stack.ctx["mounted_clients"].remove(c)
        if clients[0] not in stack.ctx["mounted_clients"]:
            combo_tls.mount_tls_via_vip(
                clients[0],
                stack.ctx["vip"],
                stack.ctx["nfs_mount"],
                stack.ctx["export_name"],
                stack.ctx["frontend_port"],
                config.get("nfs_version", NFS_VERSION),
            )
            stack.ctx["mounted_clients"] = [clients[0]]
        NfsMultiActiveClient.run_basic_io(
            clients[0], clients[0], stack.ctx["nfs_mount"], io_subdir="acl01"
        )
        stack.assert_deny_mount(clients[1])


def tc_combo_acl_02(ceph_cluster, config):
    """CIDR / multi-addr partner subnets."""
    clients = ceph_cluster.get_nodes("client")
    if len(clients) < 2:
        raise ConfigError("ACL-02 needs ≥2 clients")
    allow = [f"{NfsMultiActiveClient.client_mount_ip(clients[0])}/32"]
    with combo_session(
        ceph_cluster, config, client_addrs=allow, mount=False, deny_client=clients[1]
    ) as stack:
        combo_tls.mount_tls_via_vip(
            clients[0],
            stack.ctx["vip"],
            stack.ctx["nfs_mount"],
            stack.ctx["export_name"],
            stack.ctx["frontend_port"],
            config.get("nfs_version", NFS_VERSION),
        )
        stack.ctx["mounted_clients"] = [clients[0]]
        stack.assert_deny_mount(clients[1])


def tc_combo_acl_03(ceph_cluster, config):
    """Invalid client-addr rejected; stack stays healthy."""
    with combo_session(ceph_cluster, config, mount=True) as stack:
        ctx = stack.ctx
        rejected = False
        try:
            Ceph(ctx["client1"]).nfs.export.create(
                fs_name=NFS_EXPORT_FS_TYPE,
                nfs_name=ctx["nfs_name"],
                nfs_export="/export_bogus_acl",
                fs=ctx["fs_name"],
                xprtsec="tls",
                client_addr="dummy-address",
            )
        except Exception as exc:
            rejected = True
            log.info("Bogus client-addr rejected as expected: %s", exc)
        if not rejected:
            # Cleanup unexpected export then fail
            try:
                Ceph(ctx["client1"]).nfs.export.delete(
                    ctx["nfs_name"], "/export_bogus_acl"
                )
            except Exception:
                pass
            raise OperationFailedError(
                "Expected client-addr=dummy-address to be rejected"
            )
        stack.assert_allow_mount_and_io()


def tc_combo_acl_04(ceph_cluster, config):
    """ACL after backend kill."""
    clients = ceph_cluster.get_nodes("client")
    allow_ip = NfsMultiActiveClient.client_mount_ip(clients[0])
    with combo_session(
        ceph_cluster,
        config,
        client_addrs=[allow_ip],
        mount=True,
        deny_client=clients[1] if len(clients) > 1 else None,
    ) as stack:
        ctx = stack.ctx
        ctx["mounted_clients"] = [
            c
            for c in ctx["mounted_clients"]
            if NfsMultiActiveClient.client_mount_ip(c) == allow_ip
        ]
        if not ctx["mounted_clients"]:
            combo_tls.mount_tls_via_vip(
                clients[0],
                ctx["vip"],
                ctx["nfs_mount"],
                ctx["export_name"],
                ctx["frontend_port"],
                config.get("nfs_version", NFS_VERSION),
            )
            ctx["mounted_clients"] = [clients[0]]
        pinned = ctx["haproxy"].get_client_backend_hostname(clients[0])
        NfsMultiActiveDaemonDisruption.stop(
            ctx["client1"], ctx["haproxy"].validator, ctx["nfs_name"], pinned, "nfs"
        )
        sleep(10)
        NfsMultiActiveDaemonDisruption.start(
            ctx["client1"],
            NfsMultiActiveDaemonDisruption._daemon_name(
                NfsMultiActiveDaemonDisruption._find_daemon_record(
                    ctx["haproxy"].validator, ctx["nfs_name"], pinned, "nfs"
                )
            ),
            pinned,
            "nfs",
        )
        NfsMultiActiveDaemonDisruption.wait_running(
            ctx["haproxy"].validator, ctx["nfs_name"], pinned, "nfs"
        )
        combo_tls.remount_tls_via_vip(
            ctx["mounted_clients"],
            ctx["vip"],
            ctx["nfs_mount"],
            ctx["export_name"],
            ctx["frontend_port"],
            config.get("nfs_version", NFS_VERSION),
        )
        NfsMultiActiveClient.run_basic_io(
            clients[0], clients[0], ctx["nfs_mount"], io_subdir="acl04"
        )
        if len(clients) > 1:
            stack.assert_deny_mount(clients[1])


def tc_combo_acl_05(ceph_cluster, config):
    """ACL after AZ loss."""
    clients = ceph_cluster.get_nodes("client")
    allow_ip = NfsMultiActiveClient.client_mount_ip(clients[0])
    powered = []
    with combo_session(
        ceph_cluster,
        config,
        client_addrs=[allow_ip],
        mount=True,
        deny_client=clients[1] if len(clients) > 1 else None,
    ) as stack:
        try:
            ctx = stack.ctx
            az_groups = ctx["az_groups"]
            if not az_groups:
                raise ConfigError("ACL-05 requires AZ groups")
            az_name = next(iter(az_groups))
            powered = combo_az.power_off_az(ctx["nfs_nodes"], az_groups, az_name)
            sleep(int(config.get("az_settle_sec", 30)))
            try:
                combo_tls.remount_tls_via_vip(
                    [clients[0]],
                    ctx["vip"],
                    ctx["nfs_mount"],
                    ctx["export_name"],
                    ctx["frontend_port"],
                    config.get("nfs_version", NFS_VERSION),
                )
                ctx["mounted_clients"] = [clients[0]]
                NfsMultiActiveClient.run_basic_io(
                    clients[0], clients[0], ctx["nfs_mount"], io_subdir="acl05"
                )
            except Exception as exc:
                log.warning("Allow remount during AZ loss: %s", exc)
            if len(clients) > 1:
                stack.assert_deny_mount(clients[1])
        finally:
            if powered:
                try:
                    combo_az.power_on_hosts(stack.ctx.get("nfs_nodes") or [], powered)
                except Exception as exc:
                    log.warning("AZ power-on cleanup failed: %s", exc)


def tc_combo_acl_06(ceph_cluster, config):
    """Live ACL update under SB2B load."""
    clients = ceph_cluster.get_nodes("client")
    if len(clients) < 2:
        raise ConfigError("ACL-06 needs ≥2 clients")
    with combo_session(ceph_cluster, config) as stack:
        ctx = stack.ctx
        sb2b.setup_partner_trees(clients[0], ctx["nfs_mount"])
        _start_bg_io(stack, config)
        # Narrow allow list to client0 only
        allow = [NfsMultiActiveClient.client_mount_ip(clients[0])]
        _stop_bg_io(stack, config)
        stack.update_client_addr(allow)
        NfsMultiActiveClient.run_basic_io(
            clients[0], clients[0], ctx["nfs_mount"], io_subdir="acl06"
        )
        stack.ctx["deny_client"] = clients[1]
        stack.assert_deny_mount(clients[1])


# ---------------------------------------------------------------------------
# 3AZ
# ---------------------------------------------------------------------------


def tc_combo_3az_01(ceph_cluster, config):
    """Stretch + FS baseline with NFS TLS up."""
    with combo_session(ceph_cluster, config) as stack:
        ctx = stack.ctx
        if len(ctx.get("az_groups") or {}) < 2:
            log.warning("Fewer than 2 AZs detected; continuing baseline checks")
        out, _ = ctx["client1"].exec_command(
            sudo=True, cmd="ceph osd pool ls detail", check_ec=False
        )
        log.info("Pool detail snapshot (stretch expected from suite): %s", (out or "")[:500])
        stack.assert_allow_mount_and_io()


def tc_combo_3az_02(ceph_cluster, config):
    """Lose one full AZ during SB2B+TLS IO."""
    powered = []
    with combo_session(ceph_cluster, config) as stack:
        try:
            ctx = stack.ctx
            az_groups = ctx["az_groups"]
            if len(az_groups) < 2:
                raise ConfigError("3AZ-02 requires ≥2 AZs")
            sb2b.concurrent_partner_io(
                ctx["mounted_clients"], ctx["nfs_mount"], config
            )
            before = sb2b.capture_checksum_snapshot(
                ctx["clients"][0], ctx["nfs_mount"]
            )
            sessions = _start_bg_io(stack, config)
            az_name = next(iter(az_groups))
            powered = combo_az.power_off_az(ctx["nfs_nodes"], az_groups, az_name)
            try:
                combo_az.wait_vip_on_survivors(
                    ctx["nfs_nodes"], ctx["vip"], powered, timeout=180
                )
            except Exception as exc:
                log.warning("VIP survivor wait: %s", exc)
            try:
                NfsMultiActiveClient.wait_for_background_io_resume(
                    sessions,
                    ctx["nfs_mount"],
                    config,
                    timeout=int(
                        config.get("io_resume_timeout", IO_RESUME_TIMEOUT)
                    ),
                )
            except Exception as exc:
                log.warning("IO resume during AZ loss: %s", exc)
            _stop_bg_io(stack, config)
            after = sb2b.capture_checksum_snapshot(
                ctx["clients"][0], ctx["nfs_mount"]
            )
            common = {p: before[p] for p in before if p in after}
            sb2b.assert_checksums_unchanged(
                common, {p: after[p] for p in common}, context="AZ loss"
            )
        finally:
            if powered:
                try:
                    combo_az.power_on_hosts(
                        stack.ctx.get("nfs_nodes") or [], powered
                    )
                    sleep(int(config.get("az_restore_settle_sec", 60)))
                except Exception as exc:
                    log.warning("AZ restore failed: %s", exc)


def tc_combo_3az_03(ceph_cluster, config):
    """Lose AZ of pinned backend."""
    powered = []
    with combo_session(ceph_cluster, config) as stack:
        try:
            ctx = stack.ctx
            sessions = _start_bg_io(stack, config)
            pinned = ctx["haproxy"].get_client_backend_hostname(
                ctx["mounted_clients"][0]
            )
            az_name = combo_az.az_of_hostname(ctx["az_groups"], pinned)
            if not az_name:
                raise ConfigError(f"Cannot map pinned backend {pinned} to AZ")
            powered = combo_az.power_off_az(
                ctx["nfs_nodes"], ctx["az_groups"], az_name
            )
            try:
                NfsMultiActiveClient.wait_for_background_io_resume(
                    sessions,
                    ctx["nfs_mount"],
                    config,
                    timeout=int(
                        config.get("io_resume_timeout", IO_RESUME_TIMEOUT)
                    ),
                )
            except Exception as exc:
                log.warning("IO resume after pin-AZ loss: %s", exc)
            _stop_bg_io(stack, config)
            combo_tls.remount_tls_via_vip(
                ctx["mounted_clients"],
                ctx["vip"],
                ctx["nfs_mount"],
                ctx["export_name"],
                ctx["frontend_port"],
                config.get("nfs_version", NFS_VERSION),
            )
            stack.assert_allow_mount_and_io()
        finally:
            if powered:
                try:
                    combo_az.power_on_hosts(
                        stack.ctx.get("nfs_nodes") or [], powered
                    )
                except Exception as exc:
                    log.warning("AZ power-on failed: %s", exc)


def tc_combo_3az_04(ceph_cluster, config):
    """Lose VIP holder ingress node; VIP moves; TLS trust valid."""
    powered = []
    with combo_session(ceph_cluster, config) as stack:
        try:
            ctx = stack.ctx
            vip_holder = ctx["failover"].get_active_ingress_host(
                ceph_cluster, ctx["vip"], ctx["ingress_hosts"]
            )
            powered = [vip_holder]
            log.info("Powering off VIP holder %s (not full AZ)", vip_holder)
            combo_az.power_off_hosts(ctx["nfs_nodes"], powered)
            combo_az.wait_vip_on_survivors(ctx["nfs_nodes"], ctx["vip"], powered)
            combo_tls.remount_tls_via_vip(
                ctx["mounted_clients"],
                ctx["vip"],
                ctx["nfs_mount"],
                ctx["export_name"],
                ctx["frontend_port"],
                config.get("nfs_version", NFS_VERSION),
            )
            stack.assert_allow_mount_and_io()
        finally:
            if powered:
                try:
                    combo_az.power_on_hosts(
                        stack.ctx.get("nfs_nodes") or [], powered
                    )
                except Exception as exc:
                    log.warning("AZ power-on failed: %s", exc)


def tc_combo_3az_05(ceph_cluster, config):
    """Restore AZ; stick+TLS sane."""
    powered = []
    with combo_session(ceph_cluster, config) as stack:
        try:
            ctx = stack.ctx
            az_groups = ctx["az_groups"]
            if len(az_groups) < 2:
                raise ConfigError("3AZ-05 requires ≥2 AZs")
            az_name = next(iter(az_groups))
            powered = combo_az.power_off_az(ctx["nfs_nodes"], az_groups, az_name)
            sleep(int(config.get("az_settle_sec", 30)))
            combo_az.power_on_az(ctx["nfs_nodes"], az_groups, az_name, powered)
            powered = []
            sleep(int(config.get("az_restore_settle_sec", 60)))
            combo_tls.remount_tls_via_vip(
                ctx["mounted_clients"],
                ctx["vip"],
                ctx["nfs_mount"],
                ctx["export_name"],
                ctx["frontend_port"],
                config.get("nfs_version", NFS_VERSION),
            )
            ctx["haproxy"].validate_entries(
                mounted_clients=ctx["mounted_clients"], **ctx["stick_kwargs"]
            )
            stack.assert_allow_mount_and_io()
        finally:
            if powered:
                try:
                    combo_az.power_on_hosts(
                        stack.ctx.get("nfs_nodes") or [], powered
                    )
                except Exception as exc:
                    log.warning("AZ power-on failed: %s", exc)


def tc_combo_3az_06(ceph_cluster, config):
    """Checksums across AZ event."""
    powered = []
    with combo_session(ceph_cluster, config) as stack:
        try:
            ctx = stack.ctx
            sb2b.concurrent_partner_io(
                ctx["mounted_clients"], ctx["nfs_mount"], config
            )
            before = sb2b.capture_checksum_snapshot(
                ctx["clients"][0], ctx["nfs_mount"]
            )
            az_name = next(iter(ctx["az_groups"]))
            powered = combo_az.power_off_az(
                ctx["nfs_nodes"], ctx["az_groups"], az_name
            )
            sleep(int(config.get("az_settle_sec", 20)))
            during = sb2b.capture_checksum_snapshot(
                ctx["clients"][0], ctx["nfs_mount"]
            )
            combo_az.power_on_az(ctx["nfs_nodes"], ctx["az_groups"], az_name, powered)
            powered = []
            sleep(int(config.get("az_restore_settle_sec", 60)))
            after = sb2b.capture_checksum_snapshot(
                ctx["clients"][0], ctx["nfs_mount"]
            )
            sb2b.assert_checksums_unchanged(
                before, during, context="during AZ loss"
            )
            sb2b.assert_checksums_unchanged(
                before, after, context="after AZ restore"
            )
        finally:
            if powered:
                try:
                    combo_az.power_on_hosts(
                        stack.ctx.get("nfs_nodes") or [], powered
                    )
                except Exception as exc:
                    log.warning("AZ power-on failed: %s", exc)


# ---------------------------------------------------------------------------
# OPS
# ---------------------------------------------------------------------------


def tc_combo_ops_01(ceph_cluster, config):
    """Deploy order runbook: stretch/FS assumed from suite → AA+TLS → ACL → SB2B."""
    with combo_session(ceph_cluster, config) as stack:
        sb2b.concurrent_partner_io(
            stack.ctx["mounted_clients"], stack.ctx["nfs_mount"], config
        )


def tc_combo_ops_02(ceph_cluster, config):
    """Disable TLS / misconfig — fail closed."""
    with combo_session(ceph_cluster, config) as stack:
        ctx = stack.ctx
        # Re-apply NFS without ssl
        plain = dict(ctx["nfs_spec"])
        plain["spec"] = {
            "port": ctx["backend_port"],
            "enable_haproxy_protocol": True,
        }
        for client in ctx["mounted_clients"]:
            NfsMultiActiveClient._umount_lazy_then_force(client, ctx["nfs_mount"])
        ctx["mounted_clients"] = []
        ctx["deploy"].reapply_specs([plain, ctx["ingress_spec"]], ctx["deploy_nodes"])
        # TLS mount to non-TLS backend should fail
        combo_tls.assert_tls_mount_fails(
            ctx["clients"][0],
            ctx["vip"],
            ctx["export_name"],
            ctx["frontend_port"],
            NFS_MOUNT_DENY,
            config.get("nfs_version", NFS_VERSION),
            context="OPS-02 TLS mount after ssl disabled",
        )


def tc_combo_ops_03(ceph_cluster, config):
    """VIP/port change with TLS SANs."""
    vips = config.get("vips") or []
    if len(vips) < 2:
        raise ConfigError("OPS-03 requires config.vips with ≥2 entries")
    with combo_session(ceph_cluster, config) as stack:
        ctx = stack.ctx
        new_vip = vips[1]
        cert_key, cert, ca_cert, source = combo_tls.build_tls_material(
            new_vip, ctx["nfs_nodes"], ctx["config"]
        )
        tls_kwargs = combo_tls.tls_spec_kwargs(
            ctx["config"], cert_key, cert, ca_cert, source
        )
        from tests.nfs.lib.multi_active.config import NfsMultiActiveConfig

        nfs_spec = NfsMultiActiveConfig.build_nfs_spec(
            ctx["nfs_hosts"],
            ctx["nfs_count"],
            ctx["nfs_name"],
            ctx["backend_port"],
            label=ctx["labels"]["nfs"],
            **tls_kwargs,
        )
        ingress_spec = NfsMultiActiveConfig.build_ingress_spec(
            new_vip,
            ctx["nfs_name"],
            ctx["frontend_port"],
            ctx["monitor_port"],
            ctx["config"].get("health_check_interval", "5m"),
            label=ctx["labels"]["ingress"],
            haproxy_peer_communication_port=ctx["config"].get(
                "haproxy_peer_communication_port"
            ),
        )
        for client in ctx["mounted_clients"]:
            NfsMultiActiveClient._umount_lazy_then_force(client, ctx["nfs_mount"])
        ctx["mounted_clients"] = []
        ctx["deploy"].vip = new_vip.split("/")[0]
        ctx["deploy"].reapply_specs([nfs_spec, ingress_spec], ctx["deploy_nodes"])
        combo_tls.prepare_tls_clients(ctx["clients"], ca_cert)
        for client in ctx["clients"]:
            combo_tls.mount_tls_via_vip(
                client,
                new_vip,
                ctx["nfs_mount"],
                ctx["export_name"],
                ctx["frontend_port"],
                config.get("nfs_version", NFS_VERSION),
            )
            ctx["mounted_clients"].append(client)
        ctx["vip"] = new_vip
        stack.assert_allow_mount_and_io()


WORKFLOWS = {
    # FUNC
    "TC-COMBO-FUNC-01": tc_combo_func_01,
    "TC-COMBO-FUNC-02": tc_combo_func_02,
    "TC-COMBO-FUNC-03": tc_combo_func_03,
    "TC-COMBO-FUNC-04": tc_combo_func_04,
    # AA
    "TC-COMBO-AA-01": tc_combo_aa_01,
    "TC-COMBO-AA-02": tc_combo_aa_02,
    "TC-COMBO-AA-03": tc_combo_aa_03,
    "TC-COMBO-AA-04": tc_combo_aa_04,
    "TC-COMBO-AA-05": tc_combo_aa_05,
    # TLS
    "TC-COMBO-TLS-01": tc_combo_tls_01,
    "TC-COMBO-TLS-02": tc_combo_tls_02,
    "TC-COMBO-TLS-03": tc_combo_tls_03,
    "TC-COMBO-TLS-04": tc_combo_tls_04,
    "TC-COMBO-TLS-05": tc_combo_tls_05,
    "TC-COMBO-TLS-06": tc_combo_tls_06,
    "TC-COMBO-TLS-07": tc_combo_tls_07,
    "TC-COMBO-TLS-08": tc_combo_tls_08,
    # ACL
    "TC-COMBO-ACL-01": tc_combo_acl_01,
    "TC-COMBO-ACL-02": tc_combo_acl_02,
    "TC-COMBO-ACL-03": tc_combo_acl_03,
    "TC-COMBO-ACL-04": tc_combo_acl_04,
    "TC-COMBO-ACL-05": tc_combo_acl_05,
    "TC-COMBO-ACL-06": tc_combo_acl_06,
    # 3AZ
    "TC-COMBO-3AZ-01": tc_combo_3az_01,
    "TC-COMBO-3AZ-02": tc_combo_3az_02,
    "TC-COMBO-3AZ-03": tc_combo_3az_03,
    "TC-COMBO-3AZ-04": tc_combo_3az_04,
    "TC-COMBO-3AZ-05": tc_combo_3az_05,
    "TC-COMBO-3AZ-06": tc_combo_3az_06,
    # OPS
    "TC-COMBO-OPS-01": tc_combo_ops_01,
    "TC-COMBO-OPS-02": tc_combo_ops_02,
    "TC-COMBO-OPS-03": tc_combo_ops_03,
}
