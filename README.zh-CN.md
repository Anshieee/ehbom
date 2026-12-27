# ehbom

[English](README.md) · [贡献指南](CONTRIBUTING.md) · [新手任务](https://github.com/EmbedHarbor/ehbom/labels/good%20first%20issue) · [社区讨论](https://github.com/EmbedHarbor/ehbom/discussions)

ehbom 是一款离线 SBOM 校验和修复命令行工具，支持 CycloneDX 1.4 至 1.7 JSON、SPDX 2.3 JSON 和 3.0.1 JSON-LD。用它查看清单、选择校验范围、逐项补充已核实的事实、统一预览修复、复验并撤销。运行时无需账号、网络或后台服务。

## 安装

macOS 和 Linux 的 Arm64、x86-64 用户可通过 Homebrew 安装。第三条命令在临时目录里用内置样本完成修复、复验和撤销。

```sh
brew install embedharbor/tap/ehbom
ehbom version
brew test embedharbor/tap/ehbom
```

安装后用 `ehbom` 调用命令。示例文件位于 `$(brew --prefix ehbom)/share/ehbom/testdata/author.json`。

Windows 用户请在[正式发布页](https://github.com/EmbedHarbor/ehbom/releases)选择 x64 对应的 `windows-amd64.zip` 或 Arm64 对应的 `windows-arm64.zip`。按[验签说明](docs/releasing.md)核对下载文件，解压后在 `ehbom` 目录打开 PowerShell。

```powershell
.\ehbom.exe version
.\ehbom.exe inspect .\testdata\author.json
.\ehbom.exe fix .\testdata\author.json --interactive
```

修复时请使用支持 Windows 访问控制的本地磁盘，确保 `%APPDATA%` 目录存在，工作路径避开符号链接和目录联接。PowerShell 7 用户可运行 `./conformance/allow.ps1` 自动验收。

macOS 和 Linux 也可下载对应的 tar.gz 压缩包。正式版提供 GitHub Actions 身份绑定的 Sigstore 签名，未做 Apple 公证或 Windows Authenticode 签名，系统仍可能显示信任提示。

## 从源码构建

需要 Go 1.27.4 或更高版本。首次构建可能需要联网下载 Go 依赖。

```sh
git clone https://github.com/EmbedHarbor/ehbom.git
cd ehbom
CGO_ENABLED=0 go build -trimpath -o ehbom ./cmd/ehbom
./ehbom --help
```

如需一键演示完整流程，在根目录执行 `sh conformance/allow.sh ./ehbom`。该脚本核对合成样本摘要后，在独立临时目录内完成校验、批量修复、复验和撤销。

## 快速上手

在源码仓库根目录或对应系统的二进制压缩包解压目录中运行以下示例。

```sh
./ehbom inspect testdata/author.json
./ehbom validate testdata/author.json --profile all
./ehbom fix testdata/author.json --interactive
```

1. 查看概览里的 CycloneDX 1.6、文档修订号 1、一个组件 sample@1.0.0 和生成工具 Example Writer。作者、供应商和依赖未声明。组件统计包含产品主体及嵌套组件，生成工具单列。依赖数只统计已声明的直接链接。
2. 全标准校验会返回 BLOCK（退出 1），终端列出失败规则、位置、原因、处理建议和未评估项。默认 `inspect` 和 `validate` 只查 Format。脚本开启 `set -e` 时，应单独处理预期的退出码 1。
3. 向导默认查全部标准。选择 `1,3-8,10,13`，按下表逐行输入。编号仅适用于随包的原始 `testdata/author.json`。所有值都是合成示例，实际修复请核对构建记录和许可证资料。事实不明时，留空取消。

| 编号 | 提示 | 本例输入 |
|---|---|---|
| 1 | SBOM 作者 | `HP` |
| 3 | 生成工具版本 | `2.4.0` |
| 4 | UTC 生成时间 | `2026-01-01T00:00:00Z` |
| 5 | 生命周期阶段 | `build` |
| 6 | 组件制造商 | `Sample Labs` |
| 7 | 组件声明的许可证 | `MIT` |
| 8 | SBOM 创建者联系邮箱 | `sbom@example.invalid` |
| 10 | 组件制造商联系邮箱 | `component@example.invalid` |
| 13 | 产品类型 | `application` |
| | 产品名称 | `demo-app` |
| | 产品版本 | `1.0.0` |
| | 产品的新 bom-ref | `app` |
| | 产品 PURL | `pkg:generic/demo-app@1.0.0` |
| | 产品制造商 | `Sample Labs` |
| | 产品制造商联系邮箱 | `product@example.invalid` |
| | 产品原始声明的许可证 | `MIT` |
| | 产品经评估的发行许可证 | `MIT` |
| | 已核实的直接依赖 bom-ref | `sample` |
| | 产品依赖的总体覆盖程度 | `complete` |
| | 确认已列出所有直接依赖 | `y` |

原件仅列出组件 `sample@1.0.0`。CRA-003 缺少明确的产品主体，CRA-005 也就无法确定哪条记录描述产品的直接依赖。第 13 项合并引导两条规则，创建产品 `demo-app`，保留原组件，并按回答建立 `app → sample`。新增主体也参与 CISA 和 BSI 检查。两个许可证分别按事实填写，不能把原始声明自动当作发行结论。

可用英文逗号分隔多个依赖，或输入 JSON 字符串数组。确认没有直接依赖才填写 `[]`。总体覆盖程度可填 `complete` 或 `incomplete`。确认直接依赖清单与声明总体覆盖范围是两个问题。

核对一次完整预览，确认修订号 1 → 2、产品、直接依赖和覆盖声明。此时再输入 `y` 才应用全部九项，产生一份收据和一条历史。回车或输入 `n` 取消，Ctrl+C 可中止。目标冲突、原件改变或某项未通过复验会阻止整批写入。

```sh
./ehbom inspect author.fixed.json
./ehbom validate author.fixed.json --profile all --details independent.json
./ehbom history
```

本例中格式保持 VALID，CISA 失败 6 → 0，BSI 失败 3 → 0，CRA 通过 3 → 5。全部画像下的普通模式得到 ALLOW，独立校验退出 0。CISA 和 BSI 分别还有 9 和 10 项未评估，BSI 有 3 个警告。ALLOW 只描述本次文件检查，不能证明事实、签名或法规合规。签名严格模式 `--profile all --strict` 仍为 BLOCK。

可选的收据和报告复核中，先将 `bundle` 设为上面输出的 Bundle 路径。以下两次比较均应显示 MATCH。最后的 `undo --last` 撤销整批。

```sh
bundle='填入 Bundle 路径'
./ehbom reassess testdata/author.json --bundle "$bundle" --details reassessed.json
./ehbom compare "$bundle/after.json" independent.json
./ehbom compare "$bundle/after.json" reassessed.json
./ehbom undo --last
./ehbom history
cmp testdata/author.json "$bundle/../restored/working.json"
./ehbom validate "$bundle/../restored/working.json" --profile all
```

`cmp` 无输出且退出 0 表示字节一致。恢复件再次校验为 BLOCK，退出 1。原始文件一直保留。

### 已用上一版修过八项

如果之前选择了 `1,3-8,10`，请对上次 Saved 指向的修订件运行 `./ehbom fix author.fixed.json --interactive`。该样本中选 `4`，按上表第 13 项填写产品信息，确认依赖清单并批准预览。新文件默认为 `author.fixed.fixed.json`，修订号 3。对该文件运行 `validate --profile all` 得到 ALLOW。两次修复各有一条记录。第一次撤销还原八项修订件，仍有两条 CRA 规则待复核。若还要恢复原件，先用 `history` 核对第一条记录，再用 `undo --id ID` 撤销它。

第一次修订默认在当前目录生成 `author.fixed.json`。同名文件存在时使用 `author.fixed-2.json` 等新名字，请以 Saved 行为准。也可以用 `--out PATH` 指定新文件。撤销会再次验证两端、计划、报告和收据，另存原始字节到 Restored 行指向的 `working.json`，记录由 ACTIVE 变为 RESTORED。原件、修订件和审计记录保留。可用 `cmp testdata/author.json "恢复文件路径"` 核对。

## 使用边界

- 结果只适用于所选检查范围。请阅读警告和未评估项。工具不能证明法律合规、文件内容真实或签名可信。详见[检查范围与退出码](docs/scope.md)。
- 本地历史包含路径、修订件、计划、报告和收据，未单独加密。请妥善保管，勿上传到公开仓库。撤销时需要原件与修订件仍在原位。
- 查看[修复事实格式和约束](internal/repair/README.md)与[自动化示例](docs/walkthrough.md)。参与贡献前，请阅读[行为准则](CODE_OF_CONDUCT.md)。安全漏洞请通过[私密渠道](SECURITY.md)报告。
- 自有代码使用 [Apache-2.0](LICENSE)。嵌入的标准资源和第三方依赖遵守[各自的许可](NOTICE)。
