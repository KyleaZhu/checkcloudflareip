"""扫描 Cloudflare 可用 IP 并写入 bestip.txt。"""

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
EDGE_MAX_WORKERS = 1024

# 第一步使用的 SNI，这一步一次连接完成 TCP 探测、TLS 握手和证书校验。
TLS_DOMAIN = "www.cloudflare.com"

# 第二步 TLS 握手的 SNI，以及 HTTP 请求的 Host。
HTTP_DOMAIN = "crypto.cloudflare.com"

# 第三步使用自己托管在 Cloudflare 上的域名验证证书。
CUSTOM_DOMAIN = "gcp.xdu.qzz.io"

# 输入、输出配置
IP_RANGES_FILE = "ip.txt"
BESTIP_FILE = "bestip.txt"

# 每个探测线程最多保持 2 个在途任务，避免一次性创建上千万个 Future。
IN_FLIGHT_FACTOR = 2

# 第一阶段每提交这么多个 IP 打印一次进度。
PROGRESS_EVERY = 1_000_000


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


def load_ip_ranges(file_path: str = IP_RANGES_FILE) -> list[str]:
    """从文件读取 CIDR IP 段，支持空格或换行分隔，忽略 # 注释。"""
    with open(file_path, encoding="utf-8") as file:
        content = file.read()

    cidr_list = []
    for line in content.splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            cidr_list.extend(line.split())

    if not cidr_list:
        raise ValueError(f"文件 {file_path} 中没有有效的 CIDR IP 段。")

    return cidr_list


def iter_ips(cidr_list: list[str]) -> Iterator[str]:
    """惰性展开网段，避免一次性在内存里构造上千万个 IP 字符串。"""
    for cidr in cidr_list:
        network = ipaddress.ip_network(cidr, strict=False)
        for host in network.hosts():
            yield str(host)


def open_tls(
    ip: str,
    server_name: str,
    context: ssl.SSLContext,
    *,
    connect_timeout: float = TIMEOUT,
    handshake_timeout: float = TIMEOUT,
) -> ssl.SSLSocket:
    """连接 IP:443 并完成 TLS 握手，SNI 使用 server_name。"""
    sock = socket.create_connection((ip, 443), timeout=connect_timeout)
    sock.settimeout(handshake_timeout)
    try:
        tls_sock = context.wrap_socket(sock, server_hostname=server_name)
    except Exception:
        sock.close()
        raise

    tls_sock.settimeout(handshake_timeout)
    return tls_sock


def scan_stream(
    probe: Callable[[str], bool],
    ips: Iterable[str],
    max_workers: int,
    log_template: str,
    progress_every: int = 0,
) -> Iterator[str]:
    """流式并发探测，在途任务不超过 max_workers 乘以 IN_FLIGHT_FACTOR，逐个产出命中 IP。"""
    window = max_workers * IN_FLIGHT_FACTOR
    pending: dict[Future, str] = {}

    def handle(future: Future) -> str | None:
        ip = pending.pop(future)
        try:
            ok = future.result()
        except Exception:
            # 探测函数本身应捕获预期异常，这里兜底，异常视为未命中。
            return None
        if ok:
            print(log_template.format(ip=ip), flush=True)
            return ip
        return None

    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        submitted = 0
        for ip in ips:
            submitted += 1
            if progress_every and submitted % progress_every == 0:
                print(f"  ... 已探测 {submitted} 个", flush=True)
            pending[executor.submit(probe, ip)] = ip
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


def probe_edge(ip: str) -> bool:
    """一次连接完成 TCP 443 探测、TLS 握手，并校验 www.cloudflare.com 证书链及主机名。"""
    try:
        with open_tls(
            ip,
            TLS_DOMAIN,
            VERIFY_CONTEXT,
            connect_timeout=TCP_TIMEOUT,
            handshake_timeout=TIMEOUT,
        ):
            return True
    except (OSError, ssl.SSLError, ValueError):
        return False


# ========================= 第二步：HTTP 301 验证 =========================


def probe_http_301(ip: str) -> bool:
    """使用 crypto.cloudflare.com 作为 TLS SNI 和 HTTP Host，严格检查 301。"""
    try:
        with open_tls(ip, HTTP_DOMAIN, INSECURE_CONTEXT) as tls_sock:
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


def probe_custom_domain(ip: str) -> bool:
    """使用自定义域名作为 TLS SNI，确认返回证书包含该域名。"""
    try:
        with open_tls(ip, CUSTOM_DOMAIN, VERIFY_CONTEXT):
            return True
    except (OSError, ssl.SSLError, ValueError):
        return False


# ========================= 第四步：保存有效 IP =========================


def save_best_ips(ip_list: list[str], file_path: str) -> bool:
    """将有效 IP 去重并按 IP 数值升序排序后原子写入，没有有效 IP 时保留旧文件并返回 False。"""
    unique_ips = sorted(set(ip_list), key=lambda ip: int(ipaddress.IPv4Address(ip)))
    if not unique_ips:
        return False

    tmp_path = f"{file_path}.tmp"
    with open(tmp_path, "w", encoding="utf-8", newline="\n") as file:
        for ip in unique_ips:
            file.write(f"{ip}\n")
    os.replace(tmp_path, file_path)
    return True


# ========================= 主流程：流式三步探测 =========================


def main() -> int:
    """依次执行三步探测，将最终有效 IP 保存到 bestip.txt。"""
    cidr_list = load_ip_ranges(IP_RANGES_FILE)
    print(
        f"开始扫描 {len(cidr_list)} 个 IP 段（流式展开）...\n",
        flush=True,
    )

    # 第一步：一次连接完成 TCP 443 + TLS + 校验 www.cloudflare.com 证书。
    edge_ips = scan_stream(
        probe_edge,
        iter_ips(cidr_list),
        EDGE_MAX_WORKERS,
        "[TLS] 证书通过: {ip}",
        progress_every=PROGRESS_EVERY,
    )

    # 第二步：SNI 和 Host 均为 crypto.cloudflare.com，要求返回 301。
    http_ips = scan_stream(
        probe_http_301,
        edge_ips,
        MAX_WORKERS,
        "[HTTP 301] 有效 IP: {ip}",
    )

    # 第三步：SNI 为自定义域名，校验返回证书包含该域名。
    valid_ips = list(
        scan_stream(
            probe_custom_domain,
            http_ips,
            MAX_WORKERS,
            f"[CUSTOM TLS] 证书匹配 {CUSTOM_DOMAIN}: {{ip}}",
        )
    )

    if not save_best_ips(valid_ips, BESTIP_FILE):
        print(
            f"\n[警告] 没有得到任何有效 IP，保留 {BESTIP_FILE} 旧内容不覆盖。",
            file=sys.stderr,
        )
        return 1

    print(f"\n已保存 {len(set(valid_ips))} 个有效 IP 到 {BESTIP_FILE}。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
