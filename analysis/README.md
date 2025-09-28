# API Security Analysis Pipeline

一套基于 CodeQL CLI 的全自动化 API 安全分析流程，专为 Spring Boot 项目设计，能够扫描并提取所有 API 端点，生成完整的执行路径分析，自动识别安全检查与关键业务逻辑，并输出结构化 JSON 报告以支持大模型进行高效的漏洞分析。

## 🎯 核心功能

- **API 端点扫描**: 自动识别所有 Spring Boot API 端点
- **执行路径分析**: 追踪从用户输入到核心逻辑再到数据库操作的完整路径
- **安全检查识别**: 自动识别沿途的安全检查与关键业务逻辑
- **漏洞检测**: 检测 SQL 注入、XSS、权限绕过等常见安全漏洞
- **结构化报告**: 输出符合预定义 Schema 的 JSON 报告
- **一键化执行**: 从数据库构建到报告输出的全自动化流程

## 🏗️ 项目结构

```
analysis/
├── queries/                    # CodeQL 查询脚本
│   ├── api_endpoints.ql       # API 端点提取
│   ├── execution_paths.ql     # 执行路径分析
│   ├── security_checks.ql     # 安全检查识别
│   ├── sql_injection.ql       # SQL 注入检测
│   └── business_logic.ql      # 业务逻辑分析
├── scripts/                   # Python 自动化脚本
│   ├── codeql_analyzer.py     # CodeQL 分析器
│   ├── security_analyzer.py   # 安全分析器
│   └── one_click_analyzer.py  # 一键化执行脚本
├── schema/                    # JSON Schema 定义
│   └── api_analysis_schema.json
├── requirements.txt           # Python 依赖
└── README.md                 # 项目说明
```

## 🚀 快速开始

### 1. 环境准备

#### 安装 CodeQL CLI

```bash
# 下载 CodeQL CLI
wget https://github.com/github/codeql-cli-binaries/releases/latest/download/codeql-win64.zip
unzip codeql-win64.zip
export PATH=$PATH:/path/to/codeql
```

#### 安装 Python 依赖

```bash
cd analysis
pip install -r requirements.txt
```

### 2. 运行分析

#### 一键化分析（推荐）

```bash
# 运行完整分析流程
python scripts/one_click_analyzer.py /path/to/your/spring-boot-project

# 指定 CodeQL 路径和输出目录
python scripts/one_click_analyzer.py /path/to/project --codeql-path /path/to/codeql --output-dir ./reports

# 仅检查环境依赖
python scripts/one_click_analyzer.py /path/to/project --check-only
```

#### 分步执行

```bash
# 1. 仅运行 CodeQL 分析
python scripts/codeql_analyzer.py /path/to/project

# 2. 仅运行静态安全分析
python scripts/security_analyzer.py /path/to/java/file.java

# 3. 创建 CodeQL 数据库
python scripts/codeql_analyzer.py /path/to/project --create-db-only
```

### 3. 查看结果

分析完成后，将在输出目录生成以下文件：

- `detailed_analysis_report_YYYYMMDD_HHMMSS.json` - 详细分析报告
- `executive_summary_YYYYMMDD_HHMMSS.md` - 执行摘要
- `api_reports/` - 逐个 API 的详细报告
- `analysis_YYYYMMDD_HHMMSS.log` - 分析日志

## 📊 报告格式

### 详细报告结构

```json
{
  "metadata": {
    "project_name": "mall",
    "analysis_timestamp": "2024-01-01T10:00:00",
    "codeql_version": "2.15.0",
    "total_apis": 50,
    "analysis_duration": "0:05:30"
  },
  "apis": [
    {
      "api_id": "UserController_login",
      "endpoint": {
        "method": "POST",
        "path": "/api/user/login",
        "controller_class": "UserController",
        "method_name": "login"
      },
      "execution_path": {
        "entry_point": {...},
        "call_chain": [...],
        "database_operations": [...]
      },
      "security_analysis": {
        "authentication": {...},
        "authorization": {...},
        "input_validation": {...},
        "vulnerabilities": [...]
      },
      "business_logic": {
        "critical_operations": [...],
        "data_flow": [...]
      }
    }
  ],
  "summary": {
    "total_vulnerabilities": 15,
    "vulnerability_breakdown": {...},
    "security_coverage": {...},
    "security_score": {
      "score": 75.5,
      "grade": "B"
    }
  }
}
```

### 安全评分

系统会根据以下因素计算安全评分（0-100分）：

- **漏洞严重程度**: 严重漏洞 -20分，高危漏洞 -10分
- **认证覆盖率**: 缺少认证的 API 会扣分
- **输入验证覆盖率**: 缺少输入验证的 API 会扣分
- **安全控制完整性**: 综合评估安全控制的实施情况

评分等级：
- A (90-100): 优秀
- B (80-89): 良好  
- C (70-79): 一般
- D (60-69): 较差
- F (0-59): 不及格

## 🔍 支持的漏洞类型

### 代码层面漏洞

- **SQL 注入**: 检测字符串拼接构造的 SQL 查询
- **XSS**: 检测未转义的用户输入输出
- **敏感数据暴露**: 检测硬编码的密码、密钥等
- **输入验证缺失**: 检测缺少验证注解的参数

### 架构层面问题

- **认证绕过**: 检测缺少认证注解的敏感端点
- **授权缺失**: 检测缺少权限控制的操作
- **业务逻辑缺陷**: 检测关键业务操作的逻辑问题

## 🛠️ 自定义配置

### 扩展 CodeQL 查询

在 `queries/` 目录下添加新的 `.ql` 文件：

```ql
/**
 * @name Custom Security Check
 * @description Detect custom security patterns
 * @kind problem
 * @problem.severity warning
 */

import java

from Method m
where m.hasName("customMethod")
select m, "Custom security issue detected"
```

### 扩展安全分析规则

在 `security_analyzer.py` 中添加新的分析方法：

```python
def analyze_custom_vulnerability(self, code_content: str, file_path: str) -> List[Vulnerability]:
    """自定义漏洞检测逻辑"""
    vulnerabilities = []
    # 实现检测逻辑
    return vulnerabilities
```

## 📋 最佳实践

### 1. 定期分析

建议将分析集成到 CI/CD 流程中：

```yaml
name: API Security Analysis
on: [push, pull_request]
jobs:
  security-analysis:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v2
      - name: Setup CodeQL
        run: |
          wget -q https://github.com/github/codeql-cli-binaries/releases/latest/download/codeql-linux64.zip
          unzip -q codeql-linux64.zip
          echo "$PWD/codeql" >> $GITHUB_PATH
      - name: Run Security Analysis
        run: |
          cd analysis
          pip install -r requirements.txt
          python scripts/one_click_analyzer.py ..
```

### 2. 结果处理

- 优先修复严重和高危漏洞
- 关注安全评分趋势
- 定期审查业务逻辑缺陷
- 建立漏洞修复流程

### 3. 报告集成

可以将 JSON 报告集成到其他安全工具中：

```python
# 示例：集成到 SIEM 系统
import json
import requests

def send_to_siem(report_file):
    with open(report_file, 'r') as f:
        report = json.load(f)
    
    # 发送到 SIEM
    requests.post('https://siem.company.com/api/security-reports', json=report)
```

## 🤝 贡献指南

1. Fork 项目
2. 创建特性分支 (`git checkout -b feature/AmazingFeature`)
3. 提交更改 (`git commit -m 'Add some AmazingFeature'`)
4. 推送到分支 (`git push origin feature/AmazingFeature`)
5. 开启 Pull Request

## 📄 许可证

本项目采用 MIT 许可证 - 查看 [LICENSE](LICENSE) 文件了解详情。

## 🆘 故障排除

### 常见问题

1. **CodeQL 数据库创建失败**
   - 确保项目可以正常编译
   - 检查 Java 版本兼容性
   - 确保有足够的磁盘空间

2. **查询执行超时**
   - 增加 CodeQL 内存限制
   - 优化查询逻辑
   - 分批处理大型项目

3. **Python 依赖问题**
   - 使用虚拟环境
   - 升级 pip 版本
   - 检查 Python 版本兼容性

### 获取帮助

- 查看日志文件了解详细错误信息
- 检查 页面
- 联系维护团队

## 🔄 更新日志

### v1.0.0 (2024-01-01)
- 初始版本发布
- 支持 Spring Boot API 分析
- 实现 CodeQL 集成
- 提供一键化执行流程