#!/usr/bin/env python3
"""
IP 检测与地区标注工具

用途：从 ip.txt 读取 IP（支持自定义端口，未写端口时默认 443），筛选可连接
且通过 Cloudflare HTTPS 探测的节点，查询通过检测的 IP 所属国家，并将结果
写回输入文件。

处理流程：读取并去重 IP:端口 -> 并发检测 TCP 端口 -> 使用 gcp.xdu.qzz.io
作为 SNI/Host 请求 /cdn-cgi/trace 并验证 Cloudflare 响应 -> 按 IP 去重后查询
国家信息 -> 以 IP:端口#国家代码-中文名称 格式覆盖写回文件。

输入行格式：
    1.2.3.4                 -> 1.2.3.4:443
    1.2.3.4:8443            -> 1.2.3.4:8443
    1.2.3.4:8443#HK DMIT    -> 注释会被丢弃并重新生成

运行方式：python check_ips.py [输入文件路径]
未指定路径时使用脚本同目录下的 ip.txt。
"""

import concurrent.futures
import http.client
import json
import os
import random
import socket
import ssl
import sys
import urllib.request

TOKENS = (
    "22c3a963cd2796",
    "5aa4105b40adbc",
    "2a42580355dae4",
    "7773fc0de9f3ab",
    "13cd1dabec5b5b",
    "cd4f9bfe3ddaec",
    "7e7e36035b6a40",
    "ced7e643532edd",
)
DEFAULT_PORT = 443
HTTPS_DOMAIN = "gcp.xdu.qzz.io"
HTTPS_PATH = "/cdn-cgi/trace"
HTTPS_TIMEOUT = 5.0
TCP_TIMEOUT = 3.0
DEFAULT_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ip.txt")

# 常见国家/地区代码中文映射
COUNTRY_CN = {
    "HK": "香港",
    "TW": "台湾",
    "MO": "澳门",
    "CN": "中国",
    "JP": "日本",
    "KR": "韩国",
    "SG": "新加坡",
    "US": "美国",
    "CA": "加拿大",
    "MX": "墨西哥",
    "GB": "英国",
    "DE": "德国",
    "FR": "法国",
    "NL": "荷兰",
    "RU": "俄罗斯",
    "AU": "澳大利亚",
    "NZ": "新西兰",
    "IN": "印度",
    "ID": "印尼",
    "MY": "马来西亚",
    "TH": "泰国",
    "VN": "越南",
    "PH": "菲律宾",
    "IT": "意大利",
    "ES": "西班牙",
    "PT": "葡萄牙",
    "CH": "瑞士",
    "AT": "奥地利",
    "BE": "比利时",
    "SE": "瑞典",
    "NO": "挪威",
    "FI": "芬兰",
    "DK": "丹麦",
    "PL": "波兰",
    "CZ": "捷克",
    "HU": "匈牙利",
    "RO": "罗马尼亚",
    "BG": "保加利亚",
    "UA": "乌克兰",
    "TR": "土耳其",
    "IL": "以色列",
    "AE": "阿联酋",
    "SA": "沙特",
    "ZA": "南非",
    "BR": "巴西",
    "AR": "阿根廷",
    "CL": "智利",
    "CO": "哥伦比亚",
    "PE": "秘鲁",
    "IE": "爱尔兰",
    "LU": "卢森堡",
    "GR": "希腊",
    "IS": "冰岛",
    "EE": "爱沙尼亚",
    "LV": "拉脱维亚",
    "LT": "立陶宛",
    "SK": "斯洛伐克",
    "SI": "斯洛文尼亚",
    "HR": "克罗地亚",
    "RS": "塞尔维亚",
    "PK": "巴基斯坦",
    "BD": "孟加拉国",
    "LK": "斯里兰卡",
    "NP": "尼泊尔",
    "KH": "柬埔寨",
    "MM": "缅甸",
    "LA": "老挝",
    "MN": "蒙古",
    "KZ": "哈萨克斯坦",
    "UZ": "乌兹别克斯坦",
    "EG": "埃及",
    "NG": "尼日利亚",
    "KE": "肯尼亚",
}

# SSLContext 每次创建都要加载 CA 证书包，开销较大；创建后只读且可跨线程共享，因此全局复用。
VERIFY_CONTEXT = ssl.create_default_context()


def parse_port(text: str) -> int:
    """解析端口文本，非法或越界时回退到默认端口 443"""
    text = text.strip()
    if not text.isdigit():
        return DEFAULT_PORT
    port = int(text)
    return port if 0 < port < 65536 else DEFAULT_PORT


def parse_node(line: str) -> tuple[str, int] | None:
    """从行中解析出 (ip, port)，缺省端口为 443；无法解析时返回 None"""
    text = line.split("#", 1)[0].strip()
    if not text:
        return None

    if ":" in text:
        ip, _, port_text = text.partition(":")
        ip = ip.strip()
        return (ip, parse_port(port_text)) if ip else None

    return text, DEFAULT_PORT


def check_tcp_port(node: tuple[str, int]) -> bool:
    """检测节点的 TCP 端口是否可建立连接"""
    ip, port = node
    try:
        with socket.create_connection((ip, port), timeout=TCP_TIMEOUT):
            return True
    except (OSError, ValueError):
        return False


def check_https_cloudflare(node: tuple[str, int]) -> tuple[tuple[str, int], bool]:
    """连接指定 IP:端口，并使用配置的域名作为 SNI 和 Host 检查 HTTPS Cloudflare trace"""
    ip, port = node
    raw_sock = None
    tls_sock = None
    try:
        raw_sock = socket.create_connection((ip, port), timeout=HTTPS_TIMEOUT)
        tls_sock = VERIFY_CONTEXT.wrap_socket(
            raw_sock,
            server_hostname=HTTPS_DOMAIN,
        )

        request = (
            f"GET {HTTPS_PATH} HTTP/1.1\r\n"
            f"Host: {HTTPS_DOMAIN}\r\n"
            "User-Agent: check_ips.py\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii")
        tls_sock.sendall(request)

        response = http.client.HTTPResponse(tls_sock)
        response.begin()
        body = response.read().decode("utf-8", errors="replace")
        server = response.getheader("Server", "")
        trace_fields = dict(
            line.split("=", 1)
            for line in body.splitlines()
            if "=" in line
        )
        valid = (
            response.status == 200
            and server.lower() == "cloudflare"
            and trace_fields.get("h") == HTTPS_DOMAIN
            and trace_fields.get("visit_scheme") == "https"
        )
        return node, valid
    except (OSError, http.client.HTTPException):
        return node, False
    finally:
        if tls_sock is not None:
            tls_sock.close()
        elif raw_sock is not None:
            raw_sock.close()


def get_country_info(ip: str) -> tuple[str, str, str]:
    """通过随机选择的 ipinfo lite Token 获取国家代码和中文名称"""
    token = random.choice(TOKENS)
    url = f"https://api.ipinfo.io/lite/{ip}?token={token}"
    req = urllib.request.Request(url, headers={"User-Agent": "curl/8.0"})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            code = data.get("country_code")
            if not isinstance(code, str) or not code:
                code = "UN"
            country_en = data.get("country")
            if not isinstance(country_en, str) or not country_en:
                country_en = "Unknown"
            country_cn = COUNTRY_CN.get(code, country_en)
            return ip, code, country_cn
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return ip, "UN", "未知"


def load_nodes(file_path: str) -> list[tuple[str, int]]:
    """读取文件，解析并去重 IP:端口"""
    nodes = []
    seen = set()
    with open(file_path, "r", encoding="utf-8") as f:
        for line in f:
            node = parse_node(line)
            if node and node not in seen:
                seen.add(node)
                nodes.append(node)
    return nodes


def main():
    file_path = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_FILE
    if not os.path.exists(file_path):
        print(f"文件不存在: {file_path}")
        sys.exit(1)

    nodes = load_nodes(file_path)
    custom_ports = sum(1 for _, port in nodes if port != DEFAULT_PORT)

    print(f"读取到 {len(nodes)} 个 IP:端口（其中 {custom_ports} 个使用自定义端口，其余默认 {DEFAULT_PORT}）")
    print("正在并发执行 TCP 端口检测...")

    with concurrent.futures.ThreadPoolExecutor(max_workers=30) as executor:
        tcp_results = list(executor.map(check_tcp_port, nodes))

    reachable_nodes = [node for node, ok in zip(nodes, tcp_results) if ok]
    unreachable_count = len(nodes) - len(reachable_nodes)

    print(f"TCP 检测完成: 可连接 {len(reachable_nodes)} 个，已剔除 {unreachable_count} 个不通的节点")

    print(f"正在对 {len(reachable_nodes)} 个节点执行 HTTPS Cloudflare 探测...")
    with concurrent.futures.ThreadPoolExecutor(max_workers=30) as executor:
        https_results = list(executor.map(check_https_cloudflare, reachable_nodes))

    https_nodes = [node for node, ok in https_results if ok]

    print(f"HTTPS 探测完成: Cloudflare 验证通过 {len(https_nodes)} 个，失败 {len(reachable_nodes) - len(https_nodes)} 个")

    print("正在通过 API 获取国家代码...")
    # 同一 IP 可能有多个端口，按 IP 去重后再查询，避免重复请求。
    unique_ips = list(dict.fromkeys(ip for ip, _ in https_nodes))
    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as executor:
        country_results = list(executor.map(get_country_info, unique_ips))
    country_by_ip = {
        ip: (code, country_cn) for ip, code, country_cn in country_results
    }

    output_lines = []
    for node in https_nodes:
        code, country_cn = country_by_ip[node[0]]
        formatted = f"{node[0]}:{node[1]}#{code}-{country_cn}"
        output_lines.append(formatted)

    temp_file = f"{file_path}.tmp"
    with open(temp_file, "w", encoding="utf-8", newline="\n") as f:
        if output_lines:
            f.write("\n".join(output_lines) + "\n")

    os.replace(temp_file, file_path)
    print(f"\n处理完成！结果已写入: {file_path}")


if __name__ == "__main__":
    main()
