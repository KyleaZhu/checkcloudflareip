"""按 ip:port#注释 格式扫描 Cloudflare 可用 IP，并写入 bestip_ipport.txt。"""

import ipaddress
import os
import re
import socket
import ssl
import sys
from collections.abc import Callable, Iterable, Iterator
from concurrent.futures import (
    FIRST_COMPLETED,
    Future,
    ThreadPoolExecutor,
    as_completed,
    wait,
)

# ========================= 扫描配置 =========================

# TCP 连接超时保持较短，TLS 握手/HTTP 读写使用较长超时。
TIMEOUT = 1.5
TCP_TIMEOUT = 0.6
MAX_WORKERS = 512

# 第一步使用的 SNI，这一步一次连接完成 TCP 探测、TLS 握手和证书校验。
TLS_DOMAIN = "www.cloudflare.com"

# 第二步 TLS 握手的 SNI，以及 HTTP 请求的 Host。
HTTP_DOMAIN = "crypto.cloudflare.com"

# 第三步使用自己托管在 Cloudflare 上的域名验证证书。
CUSTOM_DOMAIN = "gcp.xdu.qzz.io"

# 输入、输出配置
IP_FILE = "ip.txt"
BESTIP_FILE = "bestip_ipport.txt"

# 每个探测线程最多保持 2 个在途任务，避免一次性创建过多 Future。
IN_FLIGHT_FACTOR = 2


# (ip, port, comment)
Target = tuple[str, int, str]


def _make_verify_context() -> ssl.SSLContext:
    """创建校验证书链与主机名的 SSLContext。"""
    context = ssl.create_default_context()
    context.hostname_checks_common_name = False
    return context


def _make_insecure_context() -> ssl.SSLContext:
    """创建不校验证书的 SSLContext。"""
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


# SSLContext 每次创建都要加载 CA 证书包，开销很大；创建后只读且可跨线程共享，因此全局复用。
VERIFY_CONTEXT = _make_verify_context()
INSECURE_CONTEXT = _make_insecure_context()


# ========================= 目标解析：ip:port#注释 =========================


def parse_entry(raw_line: str, lineno: int) -> Target | None:
    """解析一行 ip:port#注释，空行和纯注释行返回 None，格式错误抛 ValueError。"""
    line = raw_line.strip()
    if not line or line.startswith("#"):
        return None

    body, _, comment = line.partition("#")
    body = body.strip()
    comment = comment.strip()

    host, sep, port_text = body.rpartition(":")
    if not sep:
        raise ValueError(f"第 {lineno} 行缺少端口，应为 ip:port#注释: {raw_line!r}")

    try:
        ip = str(ipaddress.IPv4Address(host.strip()))
        port = int(port_text)
    except ValueError:
        raise ValueError(f"第 {lineno} 行不是有效的 ip:port: {raw_line!r}") from None

    if not 1 <= port <= 65535:
        raise ValueError(f"第 {lineno} 行端口超出范围: {raw_line!r}")

    return ip, port, comment


def load_targets(file_path: str = IP_FILE) -> list[Target]:
    """读取 ip:port#注释 列表，按 (ip, port) 去重并保留首次出现的注释。"""
    with open(file_path, encoding="utf-8") as file:
        lines = file.read().splitlines()

    targets: list[Target] = []
    seen: set[tuple[str, int]] = set()
    for lineno, line in enumerate(lines, 1):
        target = parse_entry(line, lineno)
        if target is None:
            continue
        key = target[0], target[1]
        if key in seen:
            continue
        seen.add(key)
        targets.append(target)

    if not targets:
        raise ValueError(f"文件 {file_path} 中没有有效的 ip:port 目标。")

    return targets


# ========================= 连接与流式探测 =========================


def open_tls(
    ip: str,
    port: int,
    server_name: str,
    context: ssl.SSLContext,
    *,
    connect_timeout: float = TIMEOUT,
    handshake_timeout: float = TIMEOUT,
) -> ssl.SSLSocket:
    """连接 ip:port 并完成 TLS 握手，SNI 使用 server_name。"""
    sock = socket.create_connection((ip, port), timeout=connect_timeout)
    sock.settimeout(handshake_timeout)
    try:
        tls_sock = context.wrap_socket(sock, server_hostname=server_name)
    except Exception:
        sock.close()
        raise

    tls_sock.settimeout(handshake_timeout)
    return tls_sock


def scan_stream(
    probe: Callable[[Target], bool],
    targets: Iterable[Target],
    max_workers: int,
    log_template: str,
) -> Iterator[Target]:
    """流式并发探测，在途任务不超过 max_workers 乘以 IN_FLIGHT_FACTOR，逐个产出命中目标。"""
    window = max_workers * IN_FLIGHT_FACTOR
    pending: dict[Future, Target] = {}

    def handle(future: Future) -> Target | None:
        target = pending.pop(future)
        try:
            ok = future.result()
        except Exception:
            # 探测函数本身应捕获预期异常，这里兜底，异常视为未命中。
            return None
        if ok:
            ip, port, comment = target
            message = log_template.format(ip=ip, port=port, comment=comment)
            print(message.rstrip(), flush=True)
            return target
        return None

    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        for target in targets:
            pending[executor.submit(probe, target)] = target
            if len(pending) >= window:
                done, _ = wait(pending, return_when=FIRST_COMPLETED)
                for future in done:
                    hit = handle(future)
                    if hit is not None:
                        yield hit

        for future in as_completed(pending):
            hit = handle(future)
            if hit is not None:
                yield hit


# ========================= 第一步：TCP + TLS + 证书校验 =========================


def probe_edge(target: Target) -> bool:
    """连接目标 ip:port，一次完成 TCP 探测、TLS 握手，并校验 www.cloudflare.com 证书。"""
    ip, port, _ = target
    try:
        with open_tls(
            ip,
            port,
            TLS_DOMAIN,
            VERIFY_CONTEXT,
            connect_timeout=TCP_TIMEOUT,
            handshake_timeout=TIMEOUT,
        ):
            return True
    except (OSError, ssl.SSLError, ValueError):
        return False


# ========================= 第二步：HTTP 301 验证 =========================


def probe_http_301(target: Target) -> bool:
    """使用 crypto.cloudflare.com 作为 TLS SNI 和 HTTP Host，严格检查 301。"""
    ip, port, _ = target
    try:
        with open_tls(ip, port, HTTP_DOMAIN, INSECURE_CONTEXT) as tls_sock:
            request = (
                "GET / HTTP/1.1\r\n"
                f"Host: {HTTP_DOMAIN}\r\n"
                "User-Agent: Mozilla/5.0\r\n"
                "Connection: close\r\n"
                "\r\n"
            ).encode("ascii")
            tls_sock.sendall(request)

            response = b""
            while b"\r\n" not in response and len(response) < 8192:
                chunk = tls_sock.recv(1024)
                if not chunk:
                    break
                response += chunk

            status_line = response.decode("ascii", errors="ignore").split(
                "\r\n", 1
            )[0]
            match = re.match(r"HTTP/\d\.\d\s+(\d{3})(?:\s|$)", status_line)
            return bool(match and match.group(1) == "301")
    except (OSError, ssl.SSLError, ValueError):
        return False


# ========================= 第三步：自定义域名验证 =========================


def probe_custom_domain(target: Target) -> bool:
    """使用自定义域名作为 TLS SNI，确认返回证书包含该域名。"""
    ip, port, _ = target
    try:
        with open_tls(ip, port, CUSTOM_DOMAIN, VERIFY_CONTEXT):
            return True
    except (OSError, ssl.SSLError, ValueError):
        return False


# ========================= 第四步：保存有效目标 =========================


def save_best_targets(targets: list[Target], file_path: str) -> bool:
    """去重并按 IP 数值、端口升序排序后原子写入，保留原注释；没有有效目标时保留旧文件并返回 False。"""
    unique_targets = sorted(
        set(targets),
        key=lambda target: (int(ipaddress.IPv4Address(target[0])), target[1]),
    )
    if not unique_targets:
        return False

    tmp_path = f"{file_path}.tmp"
    with open(tmp_path, "w", encoding="utf-8", newline="\n") as file:
        for ip, port, comment in unique_targets:
            line = f"{ip}:{port}"
            if comment:
                line += f"#{comment}"
            file.write(f"{line}\n")
    os.replace(tmp_path, file_path)
    return True


# ========================= 主流程：流式三步探测 =========================


def main() -> int:
    """依次执行三步探测，将最终有效 ip:port#注释 保存到 bestip_ipport.txt。"""
    targets = load_targets(IP_FILE)
    print(f"开始扫描 {len(targets)} 个 ip:port 目标...\n", flush=True)

    # 第一步：连接目标端口完成 TCP + TLS + 校验 www.cloudflare.com 证书。
    edge_targets = scan_stream(
        probe_edge,
        targets,
        MAX_WORKERS,
        "[TLS] 证书通过: {ip}:{port} {comment}",
    )

    # 第二步：SNI 和 Host 均为 crypto.cloudflare.com，要求返回 301。
    http_targets = scan_stream(
        probe_http_301,
        edge_targets,
        MAX_WORKERS,
        "[HTTP 301] 有效目标: {ip}:{port} {comment}",
    )

    # 第三步：SNI 为自定义域名，校验返回证书包含该域名。
    valid_targets = list(
        scan_stream(
            probe_custom_domain,
            http_targets,
            MAX_WORKERS,
            f"[CUSTOM TLS] 证书匹配 {CUSTOM_DOMAIN}: {{ip}}:{{port}} {{comment}}",
        )
    )

    if not save_best_targets(valid_targets, BESTIP_FILE):
        print(
            f"\n[警告] 没有得到任何有效目标，保留 {BESTIP_FILE} 旧内容不覆盖。",
            file=sys.stderr,
        )
        return 1

    print(f"\n已保存 {len(valid_targets)} 个有效目标到 {BESTIP_FILE}。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
