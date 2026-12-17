"""Constants for NFS AA + 3AZ + TLS + ACL + Sterling-like combo stack."""

DEPLOY_TIMEOUT = 300
POLL_INTERVAL_SEC = 5
IO_RESUME_TIMEOUT = 300
IO_JOIN_TIMEOUT = 120
IO_WARMUP_SEC = 5
STICK_TABLE_TIMEOUT = 120
HEALTH_CHECK_INTERVAL = "5m"

NFS_MOUNT = "/mnt/nfs_combo"
NFS_MOUNT_DENY = "/mnt/nfs_combo_deny"
EXPORT_NAME = "/export_combo"
# 3AZ cluster uses per-DC volumes (cephfs-DC1/DC2/DC3); export type stays "cephfs"
NFS_EXPORT_FS_TYPE = "cephfs"
FS_NAME = "cephfs-DC1"
NFS_VERSION = "4.2"
NFS_DAEMON_COUNT = 2
MIN_NFS_NODES = 3

DEFAULT_PORTS = (20490, 2049, 9049)  # backend, frontend, monitor
SERVICE_ID_PREFIX = "cephfs-nfs-combo"

TLS_MIN_VERSION = "TLSv1.3"
TLS_CIPHERS = "ALL"
CERTIFICATE_SOURCE_INLINE = "inline"
CERTIFICATE_SOURCE_CEPHADM = "cephadm-signed"

# Sterling B2B–like workload defaults
SB2B_PARTNERS = ("partner_a", "partner_b", "partner_c")
SB2B_LARGE_FILE_MB = 64
SB2B_SMALL_FILE_COUNT = 32
SB2B_SUBDIR = "sb2b"

# Combo placement labels
COMBO_LABELS = {"nfs": "nfs-combo-nfs", "ingress": "nfs-combo-ingress"}

# Default placement: NFS on first 2 hosts, ingress on hosts 1–3, spare at index 2
COMBO_PLACEMENT = {
    "min_nodes": MIN_NFS_NODES,
    "nfs": (0, 2),
    "ingress": (0, 3),
    "spare": (2, 3),
    "labels": COMBO_LABELS,
}

# 3AZ: prefer one backend per DC when enough hosts exist
COMBO_3AZ_PLACEMENT = {
    "min_nodes": 3,
    "nfs": (0, 3),
    "ingress": (0, 3),
    "spare": (3, 4),
    "labels": COMBO_LABELS,
    "nfs_count": 3,
}

DC_ROLES = ("nfs-DC1", "nfs-DC2", "nfs-DC3")
DC_NAMES = ("DC1", "DC2", "DC3")


def log_section(logger, title):
    logger.info("\n" + "*" * 70 + "  %s\n", title)
