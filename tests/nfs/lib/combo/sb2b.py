"""Sterling B2B–like / MFT-shaped NFS workloads for combo stack validation."""

import hashlib
from concurrent.futures import ThreadPoolExecutor, as_completed

from cli.exceptions import OperationFailedError
from tests.nfs.lib.combo.constants import (
    SB2B_LARGE_FILE_MB,
    SB2B_PARTNERS,
    SB2B_SMALL_FILE_COUNT,
    SB2B_SUBDIR,
    log_section,
)
from utility.log import Log

log = Log(__name__)


def _sha256_remote(client, path):
    out, err = client.exec_command(
        sudo=True, cmd=f"sha256sum {path}", check_ec=False
    )
    text = (out or "").strip()
    if not text or " " not in text:
        raise OperationFailedError(
            f"sha256sum failed on {client.hostname}:{path}: {out or ''}{err or ''}"
        )
    return text.split()[0]


def partner_dirs(nfs_mount, partners=None, subdir=SB2B_SUBDIR):
    partners = partners or SB2B_PARTNERS
    base = f"{nfs_mount.rstrip('/')}/{subdir}"
    return base, {p: f"{base}/{p}" for p in partners}


def setup_partner_trees(client, nfs_mount, partners=None, subdir=SB2B_SUBDIR):
    """Create multi-partner directory trees (inbox/outbox/archive)."""
    base, dirs = partner_dirs(nfs_mount, partners, subdir)
    log_section(log, "SB2B SETUP PARTNER TREES")
    client.exec_command(sudo=True, cmd=f"mkdir -p {base}")
    for partner, path in dirs.items():
        for leaf in ("inbox", "outbox", "archive"):
            client.exec_command(sudo=True, cmd=f"mkdir -p {path}/{leaf}")
        log.info("Partner tree ready: %s", partner)
    client.exec_command(sudo=True, cmd=f"chown -R cephuser:cephuser {base}")
    return base, dirs


def write_large_file(client, path, size_mb=None):
    size_mb = int(size_mb or SB2B_LARGE_FILE_MB)
    client.exec_command(
        sudo=True,
        cmd=(
            f"dd if=/dev/urandom of={path} bs=1M count={size_mb} "
            f"status=none conv=fsync"
        ),
        timeout=max(300, size_mb * 5),
    )
    digest = _sha256_remote(client, path)
    log.info("Wrote large file %s (%s MiB) sha256=%s", path, size_mb, digest)
    return digest


def write_small_files(client, directory, count=None, prefix="mft"):
    count = int(count or SB2B_SMALL_FILE_COUNT)
    digests = {}
    for i in range(count):
        path = f"{directory}/{prefix}_{i:04d}.dat"
        payload = f"sb2b-{prefix}-{i}"
        client.exec_command(
            sudo=True,
            cmd=f"echo -n '{payload}' > {path}",
        )
        digests[path] = hashlib.sha256(payload.encode()).hexdigest()
    log.info("Wrote %d small files under %s", count, directory)
    return digests


def rename_overwrite_delete(client, directory, prefix="xfer"):
    """MFT-style rename, overwrite, then delete cycle with checksum checks."""
    src = f"{directory}/{prefix}_src.bin"
    dst = f"{directory}/{prefix}_dst.bin"
    digest = write_large_file(client, src, size_mb=min(16, SB2B_LARGE_FILE_MB))
    client.exec_command(sudo=True, cmd=f"mv -f {src} {dst}")
    if _sha256_remote(client, dst) != digest:
        raise OperationFailedError(f"Checksum mismatch after rename {src} -> {dst}")
    # Overwrite in place
    new_digest = write_large_file(client, dst, size_mb=min(8, SB2B_LARGE_FILE_MB))
    if new_digest == digest:
        log.warning("Overwrite produced identical digest (unlikely but possible)")
    client.exec_command(sudo=True, cmd=f"rm -f {dst}")
    out, _ = client.exec_command(
        sudo=True, cmd=f"test ! -e {dst} && echo gone", check_ec=False
    )
    if "gone" not in (out or ""):
        raise OperationFailedError(f"Delete failed for {dst}")
    log.info("Rename/overwrite/delete cycle OK under %s", directory)
    return new_digest


def verify_digests(client, digests):
    for path, expected in digests.items():
        actual = _sha256_remote(client, path)
        if actual != expected:
            raise OperationFailedError(
                f"Checksum mismatch {path}: expected {expected}, got {actual}"
            )
    log.info("Verified %d file checksums on %s", len(digests), client.hostname)


def concurrent_partner_io(clients, nfs_mount, config=None):
    """
    Run SB2B trees + large/small transfers concurrently across clients.

    Returns dict of {client.hostname: {path: sha256}} for later AZ checksum checks.
    """
    config = config or {}
    partners = tuple(config.get("sb2b_partners") or SB2B_PARTNERS)
    large_mb = int(config.get("sb2b_large_file_mb", SB2B_LARGE_FILE_MB))
    small_count = int(config.get("sb2b_small_file_count", SB2B_SMALL_FILE_COUNT))
    log_section(log, "SB2B CONCURRENT PARTNER IO")

    if not clients:
        raise OperationFailedError("concurrent_partner_io requires ≥1 client")

    # Seed trees from first client
    base, dirs = setup_partner_trees(clients[0], nfs_mount, partners)
    results = {}

    def _worker(client, partner):
        partner_path = dirs[partner]
        inbox = f"{partner_path}/inbox"
        outbox = f"{partner_path}/outbox"
        digests = {}
        large = f"{outbox}/large_{client.hostname}.bin"
        digests[large] = write_large_file(client, large, size_mb=large_mb)
        digests.update(
            write_small_files(
                client, inbox, count=small_count, prefix=f"{partner}_{client.hostname}"
            )
        )
        rename_overwrite_delete(client, outbox, prefix=f"{partner}_cycle")
        return client.hostname, digests

    # Map clients to partners (round-robin)
    pairs = []
    partner_list = list(partners)
    for i, client in enumerate(clients):
        pairs.append((client, partner_list[i % len(partner_list)]))

    with ThreadPoolExecutor(max_workers=max(1, len(pairs))) as pool:
        futures = [pool.submit(_worker, c, p) for c, p in pairs]
        for fut in as_completed(futures):
            hostname, digests = fut.result()
            results[hostname] = digests
            log.info("SB2B worker done on %s (%d files)", hostname, len(digests))

    # Cross-client verify from last client
    verifier = clients[-1]
    for digests in results.values():
        verify_digests(verifier, digests)
    log.info("SB2B concurrent partner IO completed under %s", base)
    return results


def capture_checksum_snapshot(client, nfs_mount, subdir=SB2B_SUBDIR):
    """Return {rel_path: sha256} for all regular files under SB2B tree."""
    base = f"{nfs_mount.rstrip('/')}/{subdir}"
    out, err = client.exec_command(
        sudo=True,
        cmd=f"find {base} -type f -print0 | sort -z | xargs -0 -r sha256sum",
        check_ec=False,
        timeout=600,
    )
    text = (out or "").strip()
    if err and not text:
        raise OperationFailedError(f"checksum snapshot failed: {err}")
    snapshot = {}
    for line in text.splitlines():
        parts = line.split(None, 1)
        if len(parts) != 2:
            continue
        digest, path = parts
        snapshot[path] = digest
    log.info("Captured %d checksums under %s", len(snapshot), base)
    return snapshot


def assert_checksums_unchanged(before, after, context="AZ event"):
    if before != after:
        missing = sorted(set(before) - set(after))
        extra = sorted(set(after) - set(before))
        changed = sorted(
            p for p in set(before) & set(after) if before[p] != after[p]
        )
        raise OperationFailedError(
            f"Checksum drift after {context}: "
            f"changed={changed[:10]} missing={missing[:10]} extra={extra[:10]}"
        )
    log.info("Checksums stable across %s (%d files)", context, len(before))
