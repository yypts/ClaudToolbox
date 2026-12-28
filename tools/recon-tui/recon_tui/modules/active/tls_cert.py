"""TLS 证书解析与 SAN 子域提取。"""
from __future__ import annotations

import hashlib
import ipaddress
from datetime import datetime, timezone

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import ExtensionOID

from ...core.context import ReconContext
from ...core.errors import AuthorizationError, ScopeViolation, StageCancelled
from ...core.http_client import HttpClient
from ...core.model import Finding, sanitize_text
from ..helpers import parse_html


def _cert_name(name: x509.Name) -> str:
    try:
        return name.rfc4514_string()
    except Exception:
        return str(name)


def _cert_dt(value, utc_name: str):
    attr = getattr(value, utc_name, None)
    if attr is not None:
        return attr
    old = value.replace(tzinfo=timezone.utc)
    return old


def _dns_matches(pattern: str, host: str) -> bool:
    pattern = pattern.lower().rstrip(".")
    host = host.lower().rstrip(".")
    if pattern == host:
        return True
    if pattern.startswith("*."):
        suffix = pattern[2:]
        return host.endswith("." + suffix) and host != suffix
    return False


def _https_origins(ctx: ReconContext) -> list[str]:
    origins: list[str] = []
    for page in ctx.data.get("pages", []):
        if page.get("method") != "HEAD":
            pass
        final = str(page.get("final_url") or page.get("url") or "")
        if final.lower().startswith("https://"):
            origin = final.split("#", 1)[0].split("?", 1)[0].rstrip("/")
            # 使用 origin 而非路径做 TLS 探测；URL 范围校验由 HttpClient 逐次执行。
            parts = final.split("://", 1)[1].split("/", 1)[0]
            origin = "https://" + parts
            if origin not in origins:
                origins.append(origin)
    if not origins:
        domain = (ctx.target.primary_domain or "").strip().lower()
        if domain:
            candidate = f"https://{domain}"
            if ctx.scope.check_host(domain, record=False).allowed:
                origins.append(candidate)
    return origins


def run(ctx: ReconContext) -> list[Finding]:
    findings: list[Finding] = []
    certs: list[dict] = ctx.data.setdefault("tls_certs", [])
    for origin in _https_origins(ctx):
        if ctx.cancel_event.is_set():
            raise StageCancelled("用户已中止 TLS 证书探测")
        key = "tls:" + origin
        if key in ctx.completed():
            continue
        ctx.progress(f"TLS 证书: {origin}")
        try:
            result = ctx.http.fetch_tls_certificate(origin)
        except ScopeViolation as exc:
            ctx.log("warning", f"范围校验拒绝 TLS 探测 {origin}: {exc.reason}")
            continue
        except AuthorizationError:
            raise
        if result.error or not result.der_cert:
            ctx.log("warning", f"TLS 探测 {origin} 失败: {result.error or '未取得证书'}")
            ctx.raw(f"TLS 探测失败 {origin}", result.error or "未取得证书")
            # 连接失败仍记为完成，避免恢复时重复同一失败；不作为 Finding。
            ctx.mark_completed(key)
            continue
        try:
            cert = x509.load_der_x509_certificate(result.der_cert)
        except Exception as exc:
            ctx.log("warning", f"TLS 证书解析失败 {origin}: {exc}")
            continue

        subject = _cert_name(cert.subject)
        issuer = _cert_name(cert.issuer)
        not_before = _cert_dt(cert, "not_valid_before_utc")
        not_after = _cert_dt(cert, "not_valid_after_utc")
        now = datetime.now(timezone.utc)
        days_left = (not_after - now).total_seconds() / 86400.0
        expired = days_left < 0
        expiring_soon = 0 <= days_left < 30

        san_dns: list[str] = []
        san_ips: list[str] = []
        try:
            san = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
            san_dns = [str(v).strip().lower().rstrip(".") for v in san.get_values_for_type(x509.DNSName)]
            san_ips = [str(v) for v in san.get_values_for_type(x509.IPAddress)]
        except x509.ExtensionNotFound:
            pass
        except Exception:
            pass

        host = origin.split("://", 1)[1].split(":", 1)[0].lower()
        try:
            ipaddress.ip_address(host)
            host_is_ip = True
        except ValueError:
            host_is_ip = False
        if host_is_ip:
            name_matches = host in san_ips or bool(san_ips and host in san_ips)
        else:
            name_matches = any(_dns_matches(name, host) for name in san_dns)
            if not name_matches:
                # 没有 SAN 时回退到 CN。
                cns = [v.value for v in cert.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)]
                name_matches = any(_dns_matches(str(cn), host) for cn in cns)
        self_signed = cert.subject == cert.issuer
        try:
            cert.verify_directly_issued_by(cert)
            sig_ok = True
        except Exception:
            sig_ok = False
        # 链完整性：服务端至少提供了中间证书，或叶子证书由根/中间直接签发且非自签。
        chain_len = len(result.chain_der)
        chain_incomplete = bool(not self_signed and chain_len < 2)
        signature_alg = cert.signature_algorithm_oid._name or str(cert.signature_algorithm_oid.dotted_string)
        serial = format(cert.serial_number, "x")
        fingerprint = hashlib.sha256(result.der_cert).hexdigest()

        detail_parts = [
            f"Subject: {subject}",
            f"Issuer: {issuer}",
            f"有效期: {not_before.isoformat()} ~ {not_after.isoformat()}",
            f"剩余天数: {int(days_left)}" + ("（已过期）" if expired else ""),
            f"序列号: {serial}",
            f"签名算法: {signature_alg}",
            f"SAN DNS: {', '.join(san_dns) if san_dns else '-'}",
            f"自签名: {'是' if self_signed else '否'}",
            f"证书链: 服务端提供 {chain_len} 张证书" + ("（链可能不完整）" if chain_incomplete else ""),
            f"TLS: {result.tls_version or '-'} / {result.cipher or '-'}",
            f"SHA256: {fingerprint}",
        ]
        notes = []
        if expired:
            notes.append("证书已过期")
        if expiring_soon:
            notes.append("证书将在 30 天内过期")
        if not name_matches:
            notes.append("证书与目标域名不匹配")
        if chain_incomplete:
            notes.append("证书链不完整")
        if self_signed:
            notes.append("自签名证书")
        if notes:
            detail_parts.append("观察项: " + "、".join(notes))

        severity = "info"
        if not name_matches:
            severity = "medium"
        if expired:
            severity = "medium"
        elif expiring_soon or self_signed or chain_incomplete:
            severity = "low"
        if not name_matches and not expired:
            severity = "medium"

        finding = Finding.create(
            target_id=ctx.target.id,
            category="tls_cert",
            title=f"TLS 证书: {host}",
            detail=sanitize_text("；".join(detail_parts), 4000),
            source_module="tls_cert",
            source_stage="active",
            confidence="high",
            evidence=f"subject={subject}; issuer={issuer}; sha256={fingerprint}",
            reproduce_cmd=f"openssl s_client -connect {host}:443 -servername {host} </dev/null 2>/dev/null | openssl x509 -noout -text",
            tags=["tls", f"days_left={int(days_left)}", "self_signed=1" if self_signed else "self_signed=0", "name_match=1" if name_matches else "name_match=0"],
            severity=severity,
        )
        findings.append(finding)
        ctx.raw(
            f"TLS 证书 {host}",
            sanitize_text(cert.public_bytes(serialization.Encoding.PEM).decode("ascii", errors="replace"), 16000),
        )
        certs.append(
            {
                "url": origin,
                "subject": subject,
                "issuer": issuer,
                "not_before": not_before.isoformat(),
                "not_after": not_after.isoformat(),
                "days_left": int(days_left),
                "san_dns": san_dns,
                "san_ips": san_ips,
                "self_signed": self_signed,
                "name_match": name_matches,
                "chain_incomplete": chain_incomplete,
                "serial": serial,
                "signature_alg": signature_alg,
                "tls_version": result.tls_version,
                "cipher": result.cipher,
                "fingerprint": fingerprint,
                "severity": severity,
            }
        )

        # SAN 中的关联域名作为额外子域来源；仅保留目标主域及其子域，避免把第三方域名写入发现。
        primary = (ctx.target.primary_domain or "").strip().lower().rstrip(".")
        for san_name in san_dns:
            clean = san_name[2:] if san_name.startswith("*.") else san_name
            if not clean or clean == host:
                continue
            if primary and not (clean == primary or clean.endswith("." + primary)):
                continue
            if not ctx.scope.check_host(clean, record=False).allowed:
                continue
            findings.append(
                Finding.create(
                    target_id=ctx.target.id,
                    category="domain",
                    title=clean,
                    detail=f"来自证书 SAN；证书 {subject}；SubjectAltName={san_name}",
                    source_module="tls_cert",
                    source_stage="active",
                    confidence="high",
                    evidence=f"SAN DNSName={san_name}; certificate host={host}",
                    reproduce_cmd=f"openssl s_client -connect {host}:443 -servername {host} </dev/null 2>/dev/null | openssl x509 -noout -text | grep -A2 'Subject Alternative Name'",
                    tags=["san", "source=来自证书 SAN", f"san={san_name}"],
                    severity="info",
                )
            )
        ctx.mark_completed(key)
    ctx.log("info", f"TLS 证书探测完成：{len(findings)} 条相关 Finding，证书 {len(certs)} 张")
    return findings
