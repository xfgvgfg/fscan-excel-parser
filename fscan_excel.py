import re
import pandas as pd


def get_24_segment(ip):
    """根据有效主机IP生成/24网段，网段地址直接返回空"""
    try:
        ip_parts = ip.strip().split('.')
        if len(ip_parts) == 4:
            # 过滤掉网段地址（最后一段为0），不生成网段
            if ip_parts[3] == '0':
                return ""
            return f"{ip_parts[0]}.{ip_parts[1]}.{ip_parts[2]}.0/24"
    except:
        return ""
    return ""


def extract_valid_host_ip_port(line):
    """
    【核心函数】只提取有效主机IP和端口，过滤网段、无IP的统计行
    返回：(有效主机IP, 端口)，无有效IP直接返回("", "")
    """
    # 1. 优先匹配带http/https的URL格式（真实资产行）
    url_pattern = re.compile(r'(https?://)(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(?::(\d+))?')
    url_match = url_pattern.search(line)
    if url_match:
        ip = url_match.group(2)
        ip_parts = ip.split('.')
        # 过滤网段地址（最后一段为0），只保留主机IP
        if len(ip_parts) == 4 and ip_parts[3] != '0':
            port = url_match.group(3) if url_match.group(3) else ('443' if url_match.group(1) == 'https://' else '80')
            return ip, port

    # 2. 匹配IP:端口格式（端口开放、弱口令、漏洞行），过滤网段地址
    ip_port_pattern = re.compile(r'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}):(\d+)')
    ip_port_match = ip_port_pattern.search(line)
    if ip_port_match:
        ip = ip_port_match.group(1)
        ip_parts = ip.split('.')
        if len(ip_parts) == 4 and ip_parts[3] != '0':
            return ip, ip_port_match.group(2)

    # 3. 仅匹配主机IP（无端口），过滤网段地址
    only_ip_pattern = re.compile(r'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})')
    only_ip_match = only_ip_pattern.search(line)
    if only_ip_match:
        ip = only_ip_match.group(1)
        ip_parts = ip.split('.')
        if len(ip_parts) == 4 and ip_parts[3] != '0':
            return ip, ""

    # 无有效主机IP，直接返回空
    return "", ""


def is_invalid_stat_line(line):
    """
    【第二重过滤】判断是否为无效统计行，用正则模糊匹配，无视空格/标点差异
    返回True=无效行，直接丢弃
    """
    # 无效统计行正则规则，覆盖所有汇总类、统计类行
    invalid_patterns = [
        r'Icmp\s+alive\s+hosts\s+len\s+is',  # 存活主机数统计
        r'alive\s+ports\s+len\s+is',  # 开放端口数统计
        r'扫描结束.*耗时',  # 扫描耗时统计
        r'LiveTop',  # 网段存活统计
        r'start\s+infoscan',  # 扫描开始标记
        r'start\s+vulscan',  # 漏洞扫描开始标记
        r'fscan\s+version',  # 版本信息
        r'\(icmp\)\s+Target.*is\s+alive'  # ICMP存活行（无端口，非资产行）
    ]
    for pattern in invalid_patterns:
        if re.search(pattern, line, re.IGNORECASE):
            return True
    return False


def parse_fscan_file(file_path):
    """解析fscan扫描结果，拆分资产/漏洞行，双重过滤无效行"""
    asset_list = []  # [*]开头的有效资产行
    vuln_list = []  # [+]开头的有效漏洞行
    src_ip = ""  # 扫描源IP，可自行在此处填写固定值

    try:
        with open(file_path, 'r', encoding='utf-8') as f:
            for line in f:
                raw_line = line.strip()
                # 空行直接跳过
                if not raw_line:
                    continue
                # 第一重过滤：无效统计行直接丢弃
                if is_invalid_stat_line(raw_line):
                    continue
                # 第二重过滤：提取有效主机IP，无有效IP直接丢弃
                dst_ip, dst_port = extract_valid_host_ip_port(raw_line)
                if not dst_ip:
                    continue

                # 生成网段信息
                segment = get_24_segment(dst_ip)
                # 构造行数据
                row_data = {
                    '源ip': src_ip,
                    '目的ip': dst_ip,
                    '目的端口': dst_port,
                    '所在网段（x.x.x.x/24）': segment,
                    '资产信息': raw_line
                }

                # 分类归档
                if raw_line.startswith('[*]'):
                    asset_list.append(row_data)
                elif raw_line.startswith('[+]'):
                    vuln_list.append(row_data)
    except FileNotFoundError:
        print(f"❌ 错误：文件 '{file_path}' 不存在，请检查文件名！")
        return [], []
    except Exception as e:
        print(f"❌ 读取文件时出错：{e}")
        return [], []

    return asset_list, vuln_list


def export_excel(data, output_name):
    """导出Excel，自动去重+排序"""
    if not data:
        print(f"【提示】{output_name} 无有效数据，跳过生成")
        return
    df = pd.DataFrame(data)
    # 按IP、端口排序
    df = df.sort_values(by=['目的ip', '目的端口'], na_position='last')
    # 完全重复的行自动去重
    df = df.drop_duplicates(subset=['目的ip', '目的端口', '资产信息'], keep='first')
    df.to_excel(f"{output_name}.xlsx", index=False)
    print(f"✅ 生成成功：{output_name}.xlsx，共{len(df)}条有效记录")


if __name__ == '__main__':
    # -------------------------- 配置区（仅需修改此处） --------------------------
    asset_output_name = "内网资产扫描结果"  # 资产表文件名
    vuln_output_name = "内网漏洞扫描结果"  # 漏洞表文件名
    # ---------------------------------------------------------------------------

    # 用户输入扫描结果文件
    print("=" * 50)
    print("fscan 扫描结果解析工具")
    print("=" * 50)
    scan_result_file = input("请输入扫描结果文件路径（例如：1.txt）：").strip()

    # 如果用户输入为空，提示并退出
    if not scan_result_file:
        print("❌ 错误：未输入文件名，程序退出！")
        exit(1)

    print(f"\n正在处理文件：{scan_result_file}")
    print("-" * 50)

    # 执行解析与导出
    asset_data, vuln_data = parse_fscan_file(scan_result_file)

    if not asset_data and not vuln_data:
        print("❌ 未提取到任何有效数据，请检查文件格式！")
    else:
        export_excel(asset_data, asset_output_name)
        export_excel(vuln_data, vuln_output_name)

    print("\n处理完成！")