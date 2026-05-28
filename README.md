# Fscan 扫描结果解析工具

将 [fscan](https://github.com/shadow1ng/fscan) 扫描结果解析为结构化 Excel 表格，自动分类资产信息与漏洞信息，并生成网段信息辅助分析。

## 功能特点

- **自动分类**：将扫描结果按 `[*]`（资产信息）和 `[+]`（漏洞信息）自动拆分为两个 Excel 文件
- **智能过滤**：自动过滤统计行、网段地址、无效行，只保留有效主机资产
- **网段生成**：自动根据主机 IP 生成对应的 `/24` 网段，方便内网拓扑分析
- **去重排序**：按 IP 和端口排序，自动去重，数据整洁可用
- **支持多种格式**：兼容 URL（http/https）、IP:端口、纯 IP 等多种资产行格式

## 使用方法

### 1. 安装依赖

```bash
pip install -r requirements.txt
```

### 2. 准备扫描结果

使用 fscan 进行扫描，将输出保存到文本文件：

```bash
fscan -h 192.168.1.0/24 > result.txt
```

### 3. 运行解析工具

```bash
python fscan_excel.py
```

按提示输入扫描结果文件路径，例如：`result.txt`

### 4. 输出结果

运行成功后生成两个 Excel 文件：

| 文件名 | 内容 |
|--------|------|
| `内网资产扫描结果.xlsx` | 所有有效资产信息（开放端口、服务等） |
| `内网漏洞扫描结果.xlsx` | 所有漏洞信息（弱口令、漏洞等） |

每个表格包含以下字段：

| 字段 | 说明 |
|------|------|
| 源ip | 扫描源 IP（可自行填写） |
| 目的ip | 目标主机 IP |
| 目的端口 | 目标端口 |
| 所在网段（x.x.x.x/24） | 自动生成的网段信息 |
| 资产信息 | 原始扫描结果行 |

## 自定义配置

打开 `fscan_excel.py`，在底部的配置区修改：

```python
asset_output_name = "内网资产扫描结果"   # 资产表文件名
vuln_output_name = "内网漏洞扫描结果"    # 漏洞表文件名
```

可根据需要修改 `parse_fscan_file` 函数中的 `src_ip` 变量填写固定源 IP。

## 项目结构

```
fscan-excel-parser/
├── fscan_excel.py          # 核心解析脚本
├── requirements.txt        # Python 依赖
├── .gitignore              # Git 排除规则
└── README.md               # 项目说明
```

## 依赖

- Python 3.6+
- pandas
- openpyxl
