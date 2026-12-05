"""NFS TSM rolling-upgrade state-retention workflow.

This module deploys a four-node TSM-enabled NFS service, stages every NFS daemon
on the requested source image, creates pre-upgrade open/lock/delegation state,
holds the cluster in grace with the CephCI spare-node method, starts a
destination-image upgrade during grace, and validates post-upgrade state.
"""

import json
import time

from ceph.ceph_admin.orch import Orch
from cli.cephadm.cephadm import CephAdm
from cli.exceptions import OperationFailedError
from tests.nfs.lib.tsm.grace_hold import (
    GraceCtx,
    hold_cluster_grace,
    release_cluster_grace,
    wait_grace_exit,
)
from tests.nfs.lib.tsm.helpers import (
    cleanup_grace_suite,
    ensure_deleg_export,
    file_base,
    get_nfs_daemon_name,
    log_workflow_summary,
    mount_clients,
    mount_spare_export,
    peer_summary,
    require_tsm_node_ids,
    seed_wf_files,
    start_spare_hold,
)
from tests.nfs.lib.tsm.interactive import (
    InteractiveSession,
    ensure_interactive_binary,
)
from tests.nfs.lib.tsm.share_open import (
    ShareOpenSession,
    ensure_open_share_script,
)
from tests.nfs.tsm.test_nfs_tsm_basic import deploy_step, safe_cleanup
from utility.log import Log

log = Log(__name__)

DEFAULT_NFS_COUNT = 4
MIN_CLIENTS = 3
DEFAULT_TSM_PORT = 36369
DEFAULT_UPGRADE_TIMEOUT = 1800


def _orch_ps_json(installer, nfs_name):
    """Return JSON list from ``ceph orch ps`` for one NFS service."""
    out = CephAdm(installer).ceph.orch.ps(service_name=f"nfs.{nfs_name}", format="json")
    if isinstance(out, tuple):
        out = out[0]
    try:
        return json.loads(out or "[]")
    except json.JSONDecodeError as exc:
        raise OperationFailedError(
            "Unable to parse ceph orch ps JSON for nfs.%s: %s" % (nfs_name, exc)
        )


def _running_daemons(installer, nfs_name):
    """Return running daemon dictionaries for the NFS service."""
    return [
        daemon
        for daemon in _orch_ps_json(installer, nfs_name)
        if daemon.get("status_desc") == "running"
    ]


def _image_ids(daemons):
    """Return non-empty container image IDs from daemon dictionaries."""
    return [
        daemon.get("container_image_id")
        for daemon in daemons
        if daemon.get("container_image_id")
    ]


def _wait_for_consistent_image(
    installer,
    nfs_name,
    expected_count,
    previous_image_ids=None,
    timeout=600,
    interval=5,
):
    """Wait until all NFS daemons run one consistent new container image."""
    previous_image_ids = set(previous_image_ids or [])
    deadline = time.time() + timeout
    last = []

    while time.time() < deadline:
        daemons = _running_daemons(installer, nfs_name)
        last = daemons
        ids = _image_ids(daemons)
        if (
            len(daemons) >= expected_count
            and len(ids) == expected_count
            and len(set(ids)) == 1
            and (not previous_image_ids or ids[0] not in previous_image_ids)
        ):
            image_id = ids[0]
            log.info(
                "All %s nfs.%s daemons use image id %s",
                expected_count,
                nfs_name,
                image_id,
            )
            return image_id
        time.sleep(interval)

    raise OperationFailedError(
        "Timed out waiting for a consistent nfs.%s image. Last daemons: %s"
        % (nfs_name, last)
    )


def _stage_source_image(
    installer, client, active_nodes, nfs_name, source_image, expected_count
):
    """Redeploy every NFS daemon on the source image and wait for convergence."""
    before = _running_daemons(installer, nfs_name)
    previous_ids = set(_image_ids(before))
    log.info(
        "Staging nfs.%s on source image %s (previous image ids: %s)",
        nfs_name,
        source_image,
        sorted(previous_ids),
    )

    for node in active_nodes:
        daemon_name = get_nfs_daemon_name(client, nfs_name, node.hostname)
        if not daemon_name:
            raise OperationFailedError(
                "No nfs.%s daemon found on %s" % (nfs_name, node.hostname)
            )
        CephAdm(installer).ceph.orch.daemon.redeploy(daemon_name, image=source_image)

    return _wait_for_consistent_image(
        installer,
        nfs_name,
        expected_count,
        previous_image_ids=previous_ids,
        timeout=600,
    )


def _start_upgrade(
    ceph_cluster,
    installer,
    destination_image,
    product,
    release,
    upgrade_timeout,
):
    """Start and monitor a cephadm upgrade to the destination image."""
    orch = Orch(
        cluster=ceph_cluster,
        container_image=destination_image,
        product=product,
        release=release,
    )
    log.info(
        "Starting cephadm upgrade to %s (product=%s release=%s)",
        destination_image,
        product,
        release,
    )
    orch.upgrade.start_upgrade({"args": {"image": destination_image}})
    orch.monitor_upgrade_status(timeout=upgrade_timeout)


def _start_interactive(client, base_prefix, tag):
    """Compile the interactive helper and start one session."""
    if ensure_interactive_binary(client):
        raise OperationFailedError(
            "Failed to prepare interactive helper on %s" % client.hostname
        )
    session = InteractiveSession(client, base_prefix, tag=tag)
    if not session.start():
        raise OperationFailedError(
            "Failed to start interactive session on %s" % client.hostname
        )
    return session


def _status_text(session):
    """Send ``status`` and return the complete helper output."""
    session.send("status")
    time.sleep(1)
    return session._cat_out()


def _assert_state_line(session, index, expected_mode, expected_lock=None):
    """Assert one interactive helper status line for an open/lock state."""
    text = _status_text(session)
    line = next(
        (ln for ln in text.splitlines() if f"Index {index} ->" in ln),
        None,
    )
    if not line:
        raise OperationFailedError(
            "Status line for index %s missing on %s: %s"
            % (index, session.client.hostname, text)
        )
    if expected_mode not in line:
        raise OperationFailedError(
            "Index %s expected %s, got %s" % (index, expected_mode, line)
        )
    if expected_lock and expected_lock not in line:
        raise OperationFailedError(
            "Index %s expected %s lock, got %s" % (index, expected_lock, line)
        )
    log.info("State retained on %s: %s", session.client.hostname, line)


def _stop_share_session(session):
    """Best-effort stop for a ShareOpenSession."""
    if session:
        try:
            session.stop()
        except Exception as exc:
            log.warning("ShareOpenSession stop failed: %s", exc)


def run(ceph_cluster, **kw):
    """Run the NFS TSM rolling-upgrade state-retention workflow."""
    config = kw.get("config") or {}
    results = {}

    nfs_count = int(config.get("nfs_count", DEFAULT_NFS_COUNT))
    nfs_version = str(config.get("nfs_version", "4.2"))
    tsm_port = int(config.get("tsm_port", DEFAULT_TSM_PORT))
    source_image = config.get("source_image")
    destination_image = config.get("destination_image")
    upgrade_timeout = int(config.get("upgrade_timeout", DEFAULT_UPGRADE_TIMEOUT))
    product = config.get("product", "ibm")
    release = str(config.get("release", "9.10"))
    include_delegations = bool(config.get("include_delegations", True))

    if not source_image or not destination_image:
        raise OperationFailedError(
            "source_image and destination_image are required for this workflow"
        )

    nfs_nodes = sorted(ceph_cluster.get_nodes("nfs"), key=lambda node: node.hostname)
    clients = ceph_cluster.get_nodes("client")
    installer = ceph_cluster.get_nodes("installer")[0]

    if len(nfs_nodes) < nfs_count:
        raise OperationFailedError(
            "Need at least %s NFS nodes, found %s" % (nfs_count, len(nfs_nodes))
        )
    if len(clients) < MIN_CLIENTS:
        raise OperationFailedError(
            "Need at least %s clients, found %s" % (MIN_CLIENTS, len(clients))
        )

    active_nodes = nfs_nodes[:nfs_count]
    use_clients = clients[:MIN_CLIENTS]
    client_a, client_b, spare_client = use_clients

    nfs_name = config.get("nfs_name", "tsmupg")
    export = config.get("nfs_export", "/export_tsmupg")
    mount = config.get("nfs_mount", "/mnt/tsmupg")
    spare_export = config.get("spare_export", "/export_tsmupg_spare")
    spare_mount = config.get("spare_mount", "/mnt/tsmupg_spare")
    deleg_export = config.get("deleg_export", "/export_tsmupg_deleg")
    deleg_mount = config.get("deleg_mount", "/mnt/tsmupg_deleg")

    ctx = None
    c1_session = None
    c2_session = None
    spare_session = None
    deleg_write_session = None
    deleg_read_session = None

    try:
        log.info(
            "Deploying nfs.%s with %s TSM-enabled daemons",
            nfs_name,
            nfs_count,
        )
        deploy_result = deploy_step(
            ceph_cluster,
            installer,
            client_a,
            active_nodes,
            {
                "nfs_count": nfs_count,
                "tsm_port": tsm_port,
                "enable_debug": True,
            },
            nfs_name,
            "rolling-upgrade-state",
        )
        if deploy_result is None:
            raise OperationFailedError("nfs.%s deployment failed" % nfs_name)

        _, active, nfs_port, _ = deploy_result
        if len(active) < nfs_count:
            raise OperationFailedError(
                "Expected %s active NFS daemons, found %s" % (nfs_count, len(active))
            )

        primary = active[0]
        spare = active[-1]
        tsm_node_ids = require_tsm_node_ids(active, nfs_name)

        ctx = GraceCtx(
            clients=[client_a, client_b],
            active=active,
            peers=active[1:],
            server=primary,
            nfs_name=nfs_name,
            export=export,
            mount=mount,
            nfs_port=nfs_port,
            spare_node=spare,
            spare_client=spare_client,
            spare_export=spare_export,
            spare_mount=spare_mount,
            tsm_port=tsm_port,
            tsm_node_ids=tsm_node_ids,
        )
        ctx.deleg_export = deleg_export
        ctx.deleg_mount = deleg_mount
        ctx._deleg_ready = False

        results["deploy"] = "passed"

        source_image_id = _stage_source_image(
            installer,
            client_a,
            active,
            nfs_name,
            source_image,
            nfs_count,
        )
        results["stage_source"] = "passed"
        log.info("Source image staged with image id %s", source_image_id)

        if mount_clients(
            [client_a, client_b],
            nfs_name,
            export,
            mount,
            nfs_port,
            primary.hostname,
            nfs_version=nfs_version,
        ):
            raise OperationFailedError("Primary export mount failed")
        if mount_spare_export(ctx, nfs_version=nfs_version):
            raise OperationFailedError("Spare export mount failed")
        if include_delegations and ensure_deleg_export(ctx, nfs_version=nfs_version):
            raise OperationFailedError("Delegation export mount failed")

        seed_wf_files(client_a, mount, [0, 1, 2, 3], kind="wf")
        seed_wf_files(client_b, mount, [0, 1, 2, 3], kind="wf")
        seed_wf_files(spare_client, spare_mount, [0], kind="spare")
        c1_session = _start_interactive(client_a, file_base(mount, "wf"), "upgrade-c1")
        c2_session = _start_interactive(client_b, file_base(mount, "wf"), "upgrade-c2")

        if c1_session.open_file(0, "rw") != "success":
            raise OperationFailedError("C1 OPEN-only state failed")
        if c1_session.open_file(1, "rw") != "success":
            raise OperationFailedError("C1 OPEN for WRITE lock failed")
        if c1_session.lock_file(1, "nwlock") != "success":
            raise OperationFailedError("C1 WRITE lock failed")
        if c1_session.open_file(2, "r") != "success":
            raise OperationFailedError("C1 OPEN for READ lock failed")
        if c1_session.lock_file(2, "nrlock") != "success":
            raise OperationFailedError("C1 READ lock failed")
        results["pre_upgrade_state"] = "passed"

        if include_delegations:
            if ensure_open_share_script(client_a):
                raise OperationFailedError(
                    "Failed to prepare open_share.py on %s" % client_a.hostname
                )
            deleg_write_session = ShareOpenSession(
                client_a,
                primary.hostname,
                nfs_port,
                deleg_export,
                "d3.txt",
                tag="upgrade-deleg-write",
            )
            if (
                deleg_write_session.open_hold(
                    "rw", "n", "nwlock", want_deleg=True, create=True
                )
                != "success"
            ):
                raise OperationFailedError("WRITE delegation + lock state failed")

            deleg_read_session = ShareOpenSession(
                client_a,
                primary.hostname,
                nfs_port,
                deleg_export,
                "d2.txt",
                tag="upgrade-deleg-read",
            )
            if (
                deleg_read_session.open_hold(
                    "r", "n", want_deleg=True, create=True
                )
                != "success"
            ):
                raise OperationFailedError("READ delegation state failed")
            results["pre_upgrade_delegation"] = "passed"

        baseline_counts = peer_summary(
            active[1:], nfs_name, node_id=tsm_node_ids.get(primary.hostname)
        )
        log.info("Pre-upgrade TSM counts: %s", baseline_counts)

        spare_session = start_spare_hold(ctx)
        if not spare_session:
            raise OperationFailedError("Spare OPEN hold failed")

        grace_rc, grace_since = hold_cluster_grace(ctx, spare_session)
        if grace_rc:
            raise OperationFailedError("Failed to enter full grace")
        results["enter_grace"] = "passed"

        _start_upgrade(
            ceph_cluster,
            installer,
            destination_image,
            product,
            release,
            upgrade_timeout,
        )
        results["upgrade"] = "passed"

        compatible_result = c2_session.open_file(2, "r", timeout=30)
        conflicting_result = c2_session.open_file(1, "rw", timeout=8)
        log.info(
            "During-grace probes: compatible READ=%s conflicting WRITE=%s",
            compatible_result,
            conflicting_result,
        )
        if compatible_result == "success":
            results["grace_compatible_read"] = "passed"
        else:
            results["grace_compatible_read"] = "failed"
        if conflicting_result == "blocked":
            results["grace_conflicting_write"] = "passed"
        else:
            results["grace_conflicting_write"] = "failed"

        if wait_grace_exit(ctx, grace_since, timeout=150):
            results["grace_exit"] = "failed"
        else:
            results["grace_exit"] = "passed"

        if c2_session.wait_opened(2, timeout=90) != "success":
            raise OperationFailedError("Compatible C2 OPEN did not complete")
        if c2_session.wait_opened(1, timeout=90) != "success":
            raise OperationFailedError("Conflicting C2 OPEN did not complete")

        if c2_session.lock_file(1, "nwlock", timeout=15) != "denied":
            raise OperationFailedError("Post-upgrade WRITE lock was not denied")
        results["post_upgrade_conflict"] = "passed"

        if c2_session.lock_file(2, "nrlock", timeout=15) != "success":
            raise OperationFailedError("Post-upgrade compatible READ lock failed")
        results["post_upgrade_compatible_lock"] = "passed"

        _assert_state_line(c1_session, 0, "OPEN RDWR")
        _assert_state_line(c1_session, 1, "OPEN RDWR", "WRITE")
        _assert_state_line(c1_session, 2, "OPEN RDONLY", "READ")
        results["post_upgrade_state"] = "passed"

        destination_image_id = _wait_for_consistent_image(
            installer,
            nfs_name,
            nfs_count,
            previous_image_ids={source_image_id},
            timeout=600,
        )
        if destination_image_id == source_image_id:
            raise OperationFailedError("NFS daemons did not move to destination image")
        results["destination_image"] = "passed"

        post_counts = peer_summary(
            active[1:], nfs_name, node_id=tsm_node_ids.get(primary.hostname)
        )
        log.info("Post-upgrade TSM counts: %s", post_counts)
        if post_counts.get("seen") and baseline_counts.get("seen"):
            if post_counts["open"] < baseline_counts["open"]:
                raise OperationFailedError("Post-upgrade TSM OPEN count decreased")
            if post_counts["lock"] < baseline_counts["lock"]:
                raise OperationFailedError("Post-upgrade TSM LOCK count decreased")
        results["post_upgrade_tsm_records"] = "passed"

    except Exception as exc:
        log.error("NFS TSM rolling-upgrade state workflow failed: %s", exc)
        results["workflow"] = "failed"
    finally:
        if ctx:
            try:
                release_cluster_grace(ctx)
            except Exception as exc:
                log.warning("release_cluster_grace failed: %s", exc)

        for session in (c1_session, c2_session, spare_session):
            if session:
                try:
                    session.stop()
                except Exception as exc:
                    log.warning("Interactive cleanup failed: %s", exc)

        for session in (deleg_write_session, deleg_read_session):
            _stop_share_session(session)

        if ctx:
            try:
                cleanup_grace_suite(
                    ctx,
                    [client_a, client_b],
                    mount,
                    nfs_name,
                    export,
                    active_nodes,
                    safe_cleanup,
                )
            except Exception as exc:
                log.warning("cleanup_grace_suite failed: %s", exc)

    return log_workflow_summary(
        results, title="NFS TSM ROLLING-UPGRADE STATE SUMMARY", name_width=32
    )
