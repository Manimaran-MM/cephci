"""NFS combo stack gate: Active-Active + 3AZ stretch + TLS + IP ACL + SB2B.

Each suite entry selects a ``workflow`` key matching a TC-COMBO-* ID.
All cases require the full five-pillar stack (see ``tests.nfs.lib.combo``).
"""

from cli.exceptions import ConfigError
from tests.nfs.combo.workflows import WORKFLOWS
from tests.nfs.lib.multi_active import init_crash_monitoring, wait_for_ceph_health
from utility.log import Log

log = Log(__name__)


def run(ceph_cluster, **kw):
    """Dispatch a single TC-COMBO-* workflow from suite config."""
    config = kw.get("config") or {}
    workflow = config.get("workflow")
    if not workflow:
        raise ConfigError(
            "config.workflow is required (e.g. TC-COMBO-FUNC-01). "
            f"Known: {sorted(WORKFLOWS)}"
        )
    if workflow not in WORKFLOWS:
        raise ConfigError(
            f"Unknown workflow {workflow!r}. Known: {sorted(WORKFLOWS)}"
        )

    log.info(
        "\n" + "=" * 70 + "\n  NFS COMBO STACK: %s\n" + "=" * 70,
        workflow,
    )
    init_crash_monitoring(config)
    try:
        WORKFLOWS[workflow](ceph_cluster, config)
        wait_for_ceph_health(ceph_cluster, config)
    except Exception:
        log.exception("Combo workflow %s failed", workflow)
        return 1
    log.info("Combo workflow %s PASSED", workflow)
    return 0
