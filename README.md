<p align="center">
  <h1 align="center">🔒 CIPilot</h1>
  <p align="center">
    <strong>Lightweight CI/CD Pipeline Security Intelligent Audit Engine</strong><br>
    轻量级CI/CD流水线安全智能审计引擎
  </p>
  <p align="center">
    <a href="#-简体中文"><img src="https://img.shields.io/badge/语言-简体中文-red" alt="简体中文"></a>
    <a href="#-繁體中文"><img src="https://img.shields.io/badge/語言-繁體中文-orange" alt="繁體中文"></a>
    <a href="#-english"><img src="https://img.shields.io/badge/Lang-English-blue" alt="English"></a>
    <br><br>
    <img src="https://img.shields.io/badge/Python-3.8+-green" alt="Python 3.8+">
    <img src="https://img.shields.io/badge/Dependencies-Zero-success" alt="Zero Dependencies">
    <img src="https://img.shields.io/badge/Rules-28+-orange" alt="28+ Rules">
    <img src="https://img.shields.io/badge/Platforms-3-blue" alt="3 Platforms">
    <img src="https://img.shields.io/badge/License-MIT-informational" alt="MIT License">
  </p>
</p>

---

<a id="-简体中文"></a>

## 🇨🇳 简体中文

### 🎉 项目介绍

**CIPilot** 是一款轻量级CI/CD流水线安全智能审计引擎，专为DevSecOps团队设计。它能够自动扫描 **GitHub Actions**、**GitLab CI/CD** 和 **Jenkins** 三大主流CI/CD平台的配置文件，检测潜在的安全风险。

**解决的痛点：**
- CI/CD配置文件中的安全漏洞往往被忽视，成为供应链攻击的入口
- 现有工具大多仅支持单一平台，缺乏统一的安全审计方案
- 企业级工具部署复杂、依赖繁多，小团队难以快速上手

**自研差异化亮点：**
- 🚫 **零外部依赖** — 纯Python标准库实现，无需安装任何第三方包
- 🌐 **三平台覆盖** — 同时支持 GitHub Actions + GitLab CI + Jenkins
- 📊 **28+安全规则** — 覆盖注入、凭据泄露、权限过大、供应链攻击等场景
- 📋 **SARIF格式输出** — 可直接集成 GitHub Code Scanning
- 🎨 **TUI交互式仪表盘** — 直观的风险评分和可视化展示
- ⚡ **毫秒级扫描** — 轻量高效，适合CI/CD流水线集成

### ✨ 核心特性

| 特性 | 描述 |
|------|------|
| 🔍 **模板注入检测** | 检测 `${{ github.event.* }}` 等不受信任输入在Shell中的使用 |
| 🔑 **凭据泄露检测** | 发现硬编码密钥、Token、密码等敏感信息 |
| 🛡️ **权限审计** | 检测 `write-all` 等过度权限配置 |
| 🏃 **Runner安全** | 检测自托管Runner在PR触发时的滥用风险 |
| 📌 **Action固定** | 检测未固定到commit SHA的GitHub Actions |
| 🐳 **Docker安全** | 检测特权容器、Docker Socket挂载等风险 |
| 🔒 **SSL验证** | 检测禁用SSL/TLS验证的配置 |
| 📦 **供应链安全** | 检测未固定Docker镜像、依赖混淆风险 |
| 📊 **风险评分** | 0-100分智能风险评分，一目了然 |
| 📋 **多格式输出** | CLI、JSON、SARIF、Markdown、TUI 五种输出格式 |

### 🚀 快速开始

**环境要求：** Python 3.8+（无需其他依赖）

**安装：**

```bash
# 克隆仓库
git clone https://github.com/gitstq/CIPilot.git
cd CIPilot

# 直接运行（无需安装）
python -m cipilot version
```

**扫描GitHub Actions工作流：**

```bash
python -m cipilot scan .github/workflows/
```

**扫描GitLab CI配置：**

```bash
python -m cipilot scan .gitlab-ci.yml
```

**扫描Jenkinsfile：**

```bash
python -m cipilot scan Jenkinsfile
```

**扫描整个项目：**

```bash
python -m cipilot scan . --format tui
```

**输出SARIF报告（集成GitHub Code Scanning）：**

```bash
python -m cipilot scan . --format sarif -o results.sarif
```

**输出JSON报告：**

```bash
python -m cipilot scan . --format json -o report.json
```

**按严重级别过滤：**

```bash
python -m cipilot scan . --severity high
```

### 📖 详细使用指南

**命令行参数：**

```
cipilot scan <path> [path2 ...]    扫描CI/CD文件或目录
  -f, --format FORMAT              输出格式: cli, json, sarif, markdown, tui
  -o, --output FILE                将输出写入文件
  -v, --verbose                    启用详细输出
  -s, --severity LEVEL             最低严重级别: critical, high, medium, low, info
  --no-color                       禁用彩色输出
  --ignore RULE                    忽略指定规则（逗号分隔）

cipilot list-rules                 列出所有安全规则
cipilot version                    显示版本信息
```

**查看所有规则：**

```bash
python -m cipilot list-rules
python -m cipilot list-rules --platform github_actions
```

**在CI/CD中集成：**

```yaml
# GitHub Actions 集成示例
name: Security Audit
on: [push, pull_request]
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: pip install .
      - run: cipilot scan . --format sarif -o results.sarif
      - run: cipilot scan . --severity critical
```

### 💡 设计思路与迭代规划

**设计理念：**
- **零依赖原则** — 使用纯Python标准库，降低使用门槛和供应链风险
- **多平台统一** — 一套工具覆盖三大CI/CD平台，减少工具碎片化
- **DevSecOps友好** — 支持SARIF格式，无缝集成现有安全工作流
- **轻量高效** — 毫秒级扫描，适合在CI/CD流水线中运行

**后续迭代计划：**
- [ ] 支持 Bitbucket Pipelines 和 Azure DevOps
- [ ] 添加自动修复建议（`--fix` 模式）
- [ ] 开发 VS Code 扩展提供实时检查
- [ ] 支持自定义规则（YAML配置）
- [ ] 添加历史趋势追踪和回归检测
- [ ] 支持 GitHub Actions LSP（语言服务器协议）

### 📦 打包与部署

**作为Python包安装：**

```bash
pip install .
```

**安装后直接使用：**

```bash
cipilot scan . --format tui
```

**兼容环境：**
- Python 3.8+
- Linux / macOS / Windows
- 无需额外运行时依赖

### 🤝 贡献指南

欢迎贡献！请遵循以下步骤：

1. Fork 本仓库
2. 创建特性分支 (`git checkout -b feature/amazing-feature`)
3. 提交更改 (`git commit -m 'feat: 添加某个特性'`)
4. 推送到分支 (`git push origin feature/amazing-feature`)
5. 创建 Pull Request

**提交规范：** 遵循 Angular 提交规范
- `feat:` 新增功能
- `fix:` 修复问题
- `docs:` 文档更新
- `refactor:` 代码重构
- `test:` 测试相关
- `chore:` 构建/工具链相关

### 📄 开源协议

本项目基于 [MIT License](LICENSE) 开源。

---

<a id="-繁體中文"></a>

## 🇹🇼 繁體中文

### 🎉 專案介紹

**CIPilot** 是一款輕量級CI/CD流水線安全智慧審計引擎，專為DevSecOps團隊設計。它能夠自動掃描 **GitHub Actions**、**GitLab CI/CD** 和 **Jenkins** 三大主流CI/CD平台的設定檔，偵測潛在的安全風險。

**解決的痛點：**
- CI/CD設定檔中的安全漏洞往往被忽視，成為供應鏈攻擊的入口
- 現有工具大多僅支援單一平台，缺乏統一的安全審計方案
- 企業級工具部署複雜、依賴繁多，小團隊難以快速上手

**自研差異化亮點：**
- 🚫 **零外部依賴** — 純Python標準函式庫實現，無需安裝任何第三方套件
- 🌐 **三平台覆蓋** — 同時支援 GitHub Actions + GitLab CI + Jenkins
- 📊 **28+安全規則** — 覆蓋注入、憑證洩露、權限過大、供應鏈攻擊等場景
- 📋 **SARIF格式輸出** — 可直接整合 GitHub Code Scanning
- 🎨 **TUI互動式儀表板** — 直觀的風險評分和視覺化展示
- ⚡ **毫秒級掃描** — 輕量高效，適合CI/CD流水線整合

### ✨ 核心特性

| 特性 | 描述 |
|------|------|
| 🔍 **模板注入偵測** | 偵測 `${{ github.event.* }}` 等不受信任輸入在Shell中的使用 |
| 🔑 **憑證洩露偵測** | 發現硬編碼金鑰、Token、密碼等敏感資訊 |
| 🛡️ **權限審計** | 偵測 `write-all` 等過度權限設定 |
| 🏃 **Runner安全** | 偵測自託管Runner在PR觸發時的濫用風險 |
| 📌 **Action固定** | 偵測未固定到commit SHA的GitHub Actions |
| 🐳 **Docker安全** | 偵測特權容器、Docker Socket掛載等風險 |
| 🔒 **SSL驗證** | 偵測停用SSL/TLS驗證的設定 |
| 📦 **供應鏈安全** | 偵測未固定Docker映像、依賴混淆風險 |
| 📊 **風險評分** | 0-100分智慧風險評分，一目了然 |
| 📋 **多格式輸出** | CLI、JSON、SARIF、Markdown、TUI 五種輸出格式 |

### 🚀 快速開始

**環境需求：** Python 3.8+（無需其他依賴）

**安裝：**

```bash
# 克隆倉庫
git clone https://github.com/gitstq/CIPilot.git
cd CIPilot

# 直接執行（無需安裝）
python -m cipilot version
```

**掃描GitHub Actions工作流程：**

```bash
python -m cipilot scan .github/workflows/
```

**掃描GitLab CI設定：**

```bash
python -m cipilot scan .gitlab-ci.yml
```

**掃描Jenkinsfile：**

```bash
python -m cipilot scan Jenkinsfile
```

**掃描整個專案：**

```bash
python -m cipilot scan . --format tui
```

**輸出SARIF報告（整合GitHub Code Scanning）：**

```bash
python -m cipilot scan . --format sarif -o results.sarif
```

### 📖 詳細使用指南

**命令列參數：**

```
cipilot scan <path> [path2 ...]    掃描CI/CD檔案或目錄
  -f, --format FORMAT              輸出格式: cli, json, sarif, markdown, tui
  -o, --output FILE                將輸出寫入檔案
  -v, --verbose                    啟用詳細輸出
  -s, --severity LEVEL             最低嚴重級別: critical, high, medium, low, info
  --no-color                       停用彩色輸出
  --ignore RULE                    忽略指定規則（逗號分隔）

cipilot list-rules                 列出所有安全規則
cipilot version                    顯示版本資訊
```

**在CI/CD中整合：**

```yaml
# GitHub Actions 整合範例
name: Security Audit
on: [push, pull_request]
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: pip install .
      - run: cipilot scan . --format sarif -o results.sarif
      - run: cipilot scan . --severity critical
```

### 💡 設計思路與迭代規劃

**設計理念：**
- **零依賴原則** — 使用純Python標準函式庫，降低使用門檻和供應鏈風險
- **多平台統一** — 一套工具覆蓋三大CI/CD平台，減少工具碎片化
- **DevSecOps友善** — 支援SARIF格式，無縫整合現有安全工作流程
- **輕量高效** — 毫秒級掃描，適合在CI/CD流水線中執行

**後續迭代計劃：**
- [ ] 支援 Bitbucket Pipelines 和 Azure DevOps
- [ ] 新增自動修復建議（`--fix` 模式）
- [ ] 開發 VS Code 擴充功能提供即時檢查
- [ ] 支援自訂規則（YAML設定）
- [ ] 新增歷史趨勢追蹤和回歸偵測

### 📦 打包與部署

**作為Python套件安裝：**

```bash
pip install .
```

**安裝後直接使用：**

```bash
cipilot scan . --format tui
```

**相容環境：**
- Python 3.8+
- Linux / macOS / Windows
- 無需額外執行期依賴

### 🤝 貢獻指南

歡迎貢獻！請遵循以下步驟：

1. Fork 本倉庫
2. 建立特性分支 (`git checkout -b feature/amazing-feature`)
3. 提交變更 (`git commit -m 'feat: 新增某個特性'`)
4. 推送到分支 (`git push origin feature/amazing-feature`)
5. 建立 Pull Request

### 📄 開源協議

本專案基於 [MIT License](LICENSE) 開源。

---

<a id="-english"></a>

## 🇬🇧 English

### 🎉 Introduction

**CIPilot** is a lightweight CI/CD pipeline security intelligent audit engine designed for DevSecOps teams. It automatically scans configuration files across **GitHub Actions**, **GitLab CI/CD**, and **Jenkins** — the three most popular CI/CD platforms — to detect potential security risks.

**Pain Points Solved:**
- Security vulnerabilities in CI/CD configs are often overlooked, becoming entry points for supply chain attacks
- Existing tools typically support only a single platform, lacking a unified security audit solution
- Enterprise tools are complex to deploy with heavy dependencies, making them hard for small teams to adopt

**Key Differentiators:**
- 🚫 **Zero Dependencies** — Pure Python standard library, no third-party packages needed
- 🌐 **Triple Platform Coverage** — GitHub Actions + GitLab CI + Jenkins in one tool
- 📊 **28+ Security Rules** — Covering injection, credential leaks, excessive permissions, supply chain attacks, and more
- 📋 **SARIF Output** — Direct integration with GitHub Code Scanning
- 🎨 **TUI Interactive Dashboard** — Intuitive risk scoring and visual display
- ⚡ **Millisecond Scanning** — Lightweight and fast, ideal for CI/CD pipeline integration

### ✨ Core Features

| Feature | Description |
|---------|-------------|
| 🔍 **Template Injection Detection** | Detects untrusted inputs like `${{ github.event.* }}` in shell commands |
| 🔑 **Credential Exposure Detection** | Finds hardcoded keys, tokens, passwords, and other sensitive data |
| 🛡️ **Permission Audit** | Detects `write-all` and other overly permissive configurations |
| 🏃 **Runner Security** | Detects self-hosted runner abuse when triggered by PRs |
| 📌 **Action Pinning** | Detects GitHub Actions not pinned to commit SHA |
| 🐳 **Docker Security** | Detects privileged containers, Docker socket mounts, etc. |
| 🔒 **SSL Verification** | Detects disabled SSL/TLS verification |
| 📦 **Supply Chain Security** | Detects unpinned Docker images, dependency confusion risks |
| 📊 **Risk Scoring** | 0-100 intelligent risk score at a glance |
| 📋 **Multi-format Output** | CLI, JSON, SARIF, Markdown, TUI — five output formats |

### 🚀 Quick Start

**Requirements:** Python 3.8+ (no other dependencies needed)

**Installation:**

```bash
# Clone the repository
git clone https://github.com/gitstq/CIPilot.git
cd CIPilot

# Run directly (no installation needed)
python -m cipilot version
```

**Scan GitHub Actions workflows:**

```bash
python -m cipilot scan .github/workflows/
```

**Scan GitLab CI config:**

```bash
python -m cipilot scan .gitlab-ci.yml
```

**Scan Jenkinsfile:**

```bash
python -m cipilot scan Jenkinsfile
```

**Scan entire project:**

```bash
python -m cipilot scan . --format tui
```

**Output SARIF report (for GitHub Code Scanning):**

```bash
python -m cipilot scan . --format sarif -o results.sarif
```

**Output JSON report:**

```bash
python -m cipilot scan . --format json -o report.json
```

**Filter by severity:**

```bash
python -m cipilot scan . --severity high
```

### 📖 Detailed Usage Guide

**CLI Arguments:**

```
cipilot scan <path> [path2 ...]    Scan CI/CD files or directories
  -f, --format FORMAT              Output format: cli, json, sarif, markdown, tui
  -o, --output FILE                Write output to file
  -v, --verbose                    Enable verbose output
  -s, --severity LEVEL             Minimum severity: critical, high, medium, low, info
  --no-color                       Disable colored output
  --ignore RULE                    Ignore specific rule(s) (comma-separated)

cipilot list-rules                 List all security rules
cipilot version                    Show version info
```

**List all rules:**

```bash
python -m cipilot list-rules
python -m cipilot list-rules --platform github_actions
```

**CI/CD Integration:**

```yaml
# GitHub Actions integration example
name: Security Audit
on: [push, pull_request]
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: pip install .
      - run: cipilot scan . --format sarif -o results.sarif
      - run: cipilot scan . --severity critical
```

### 💡 Design Philosophy & Roadmap

**Design Principles:**
- **Zero Dependencies** — Pure Python standard library, reducing attack surface and setup complexity
- **Multi-Platform Unity** — One tool covering three major CI/CD platforms, reducing tool fragmentation
- **DevSecOps Friendly** — SARIF format support for seamless integration with existing security workflows
- **Lightweight & Fast** — Millisecond-level scanning, ideal for CI/CD pipeline integration

**Roadmap:**
- [ ] Support for Bitbucket Pipelines and Azure DevOps
- [ ] Auto-fix suggestions (`--fix` mode)
- [ ] VS Code extension for real-time checking
- [ ] Custom rules support (YAML configuration)
- [ ] Historical trend tracking and regression detection
- [ ] GitHub Actions LSP (Language Server Protocol) support

### 📦 Installation & Deployment

**Install as Python package:**

```bash
pip install .
```

**Use after installation:**

```bash
cipilot scan . --format tui
```

**Compatible Environments:**
- Python 3.8+
- Linux / macOS / Windows
- No additional runtime dependencies

### 🤝 Contributing

Contributions are welcome! Please follow these steps:

1. Fork this repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Commit your changes (`git commit -m 'feat: add some feature'`)
4. Push to the branch (`git push origin feature/amazing-feature`)
5. Create a Pull Request

**Commit Convention:** Follow the Angular commit convention
- `feat:` New features
- `fix:` Bug fixes
- `docs:` Documentation updates
- `refactor:` Code refactoring
- `test:` Test-related changes
- `chore:` Build/tooling changes

### 📄 License

This project is licensed under the [MIT License](LICENSE).

---

<p align="center">
  <sub>Built with ❤️ by CIPilot Team | Zero Dependencies | Multi-Platform CI/CD Security</sub>
</p>
