"""TLS helpers for combo AA+VIP stacks (VIP SAN certs, client trust, mounts)."""

from cli.exceptions import OperationFailedError
from tests.nfs.lib.combo.constants import (
    CERTIFICATE_SOURCE_CEPHADM,
    CERTIFICATE_SOURCE_INLINE,
    TLS_CIPHERS,
    TLS_MIN_VERSION,
)
from tests.nfs.lib.multi_active.client import NfsMultiActiveClient
from tests.nfs.security.security_utils import (
    assert_mount_failed,
    attempt_nfs_mount_expect_failure,
    build_tls_nfs_mount_cmd,
    check_mount_fails,
    generate_tls_cert_bundle_for_vip,
    setup_tls_client,
)
from utility.log import Log

log = Log(__name__)


def vip_ip(vip):
    return vip.split("/")[0]


def build_tls_material(vip, nfs_nodes, config=None):
    """
    Build (cert_key, cert, ca_cert) covering VIP + backend hostnames/IPs.

    Default certificate_source is inline (VIP SAN). Suite may set
    ``certificate_source: cephadm-signed`` — then PEMs are None and orch
    must self-sign (client CA must be fetched separately if available).
    """
    config = config or {}
    source = str(
        config.get("certificate_source", CERTIFICATE_SOURCE_INLINE)
    ).lower()
    if source == CERTIFICATE_SOURCE_CEPHADM:
        log.info("Using certificate_source=cephadm-signed (no inline PEMs)")
        return None, None, None, source

    hostnames = [n.hostname for n in nfs_nodes]
    host_ips = [getattr(n, "ip_address", None) for n in nfs_nodes]
    host_ips = [ip for ip in host_ips if ip]
    cert_key, cert, ca_cert = generate_tls_cert_bundle_for_vip(
        vip_ip(vip),
        hostnames=hostnames,
        host_ips=host_ips,
        common_name=config.get("tls_common_name") or vip_ip(vip),
        days_valid=40,
    )
    return cert_key, cert, ca_cert, CERTIFICATE_SOURCE_INLINE


def tls_spec_kwargs(config, cert_key, cert, ca_cert, certificate_source):
    """Kwargs for NfsMultiActiveConfig.build_nfs_spec TLS fields."""
    kwargs = {
        "ssl": True,
        "certificate_source": certificate_source,
        "tls_min_version": config.get("tls_min_version", TLS_MIN_VERSION),
        "tls_ciphers": config.get("tls_ciphers", TLS_CIPHERS),
        "tls_ktls": bool(config.get("tls_ktls", True)),
        "tls_debug": bool(config.get("tls_debug", True)),
    }
    if certificate_source == CERTIFICATE_SOURCE_INLINE:
        if not (cert_key and cert and ca_cert):
            raise OperationFailedError(
                "inline certificate_source requires ssl_key/ssl_cert/ssl_ca_cert"
            )
        kwargs.update(
            {
                "ssl_key": cert_key,
                "ssl_cert": cert,
                "ssl_ca_cert": ca_cert,
            }
        )
    return kwargs


def prepare_tls_clients(clients, ca_cert):
    """Install ktls-utils / tlshd trust on each client. No-op if ca_cert is None."""
    if not ca_cert:
        log.warning(
            "No CA PEM for clients (cephadm-signed); TLS mount may need cluster CA"
        )
        return
    for client in clients:
        setup_tls_client(client, ca_cert)


def mount_tls_via_vip(client, vip, nfs_mount, export_name, port, version="4.2"):
    """Mount NFSv4.2 with xprtsec=tls through the ingress VIP."""
    NfsMultiActiveClient.mount_via_vip(
        client,
        vip,
        nfs_mount,
        export_name,
        str(port),
        version,
        xprtsec="tls",
    )


def remount_tls_via_vip(clients, vip, nfs_mount, export_name, port, version="4.2"):
    NfsMultiActiveClient.remount_clients_via_vip(
        clients,
        vip,
        nfs_mount,
        export_name,
        str(port),
        version,
        xprtsec="tls",
    )


def assert_plaintext_mount_fails(client, vip, export_name, port, mount_point, version):
    """Plain (no xprtsec) mount to TLS endpoint must fail closed."""
    client.create_dirs(dir_path=mount_point, sudo=True)
    server = vip_ip(vip)
    cmd = (
        f"mount -t nfs -o vers={version},port={port} "
        f"{server}:{export_name} {mount_point}"
    )
    if not check_mount_fails(client, cmd):
        raise OperationFailedError(
            f"Plaintext mount to TLS VIP {server} unexpectedly succeeded"
        )
    log.info("Plaintext mount to TLS VIP failed closed as expected")


def assert_tls_mount_fails(
    client, vip, export_name, port, mount_point, version, context="TLS mount"
):
    """TLS mount expected to fail (wrong CA, deny ACL after TLS, expired cert, …)."""
    client.create_dirs(dir_path=mount_point, sudo=True)
    cmd = build_tls_nfs_mount_cmd(
        vip_ip(vip), export_name, mount_point, version, port
    )
    result = attempt_nfs_mount_expect_failure(client, cmd)
    assert_mount_failed(result, context, client_node=client, mount_path=mount_point)
    log.info("%s failed as expected on %s", context, client.hostname)
