# ehbom 离线修复事实与适用范围

每份事实描述一个动作和一个目标。`Propose` 只生成候选结果。宿主按原运行配置重新评估，调用 `Verify` 并完成回归检查后才能输出。原文件、事实和计划均需按字节绑定。事实来自用户，工具不会替用户证明事实、签名身份、清单完整性或外部资源内容。

## 组合已诊断的修复

CLI 和 Go 引擎的 `Plan` 与 `Apply` 同时接受单个对象或长度为 2 到 32 的数组。数组中的所有事实都绑定原始文件摘要、相同校验范围和相同的示例标记。用户确认一次完整的变更，再按输入顺序重建计划。每一项都必须有原文件的诊断证据，主动编辑仍走单项流程。批量文件上限为 2,000,000 字节，每项仍限制 64 KiB。

组合计划保存逐项的 intent、checks 和 paths，操作按顺序列出。允许在本次新建的对象中补充尚不存在的字段。冲突、目标过期、保护限制、某项未解决或复验发现回归时阻止整批发布。文档修订号或 SPDX 2.3 命名空间只更新一次。一次撤销恢复原始字节，保留修订件与记录。无需对中间文件逐个申请授权或按步撤销。

## 两种事实格式

可运行的 v1 示例见 [HP 作者事实](../../testdata/author-facts.json) 和 [输入](../../testdata/author.json)。v1 由路径推断简单动作，`value` 仅接收单个字符串或正整数。v2 多一个必填的 `method`，适用于下表的显式动作和组合事实。下例也绑定同一个 HP 样本。

```json
{
  "kind": "facts",
  "contractVersion": 2,
  "method": "ENTER_SBOM_AUTHOR",
  "sourceSha256": "96c82d4c201623d90e31e0c64ae4521bb39deb1ebf4cd40efa23800ba67edc1e",
  "synthetic": true,
  "target": { "pointer": "/metadata/authors/0/name", "componentRef": null },
  "record": { "buildId": "build-142", "reference": "synthetic-build-manifest" },
  "value": "HP",
  "origin": "USER_SUPPLIED_UNVERIFIED"
}
```

- `sourceSha256` 是输入原始字节的 SHA-256 小写十六进制。按实际来源填写 `synthetic` 和证据记录，不要把密钥放入事实文件。
- 目标使用规范 JSON Pointer。CDX 组件有 `bom-ref` 时必须给出该唯一标识。SPDX 目标使用对应的 `SPDXID` 或 `spdxId`。无标识的 CDX 组件和文档字段使用 `null`。仅根对象尾逗号使用空指针。
- 方法、层级、值和字段集合须全部匹配。最多 64 KiB，不接受通用补丁、多余字段、重复键、模糊身份、受保护或签名文件。检测到自引用或无法安全保留旧数据时拒绝写入。
- 操作保留 `oldValue` 或 `expected=ABSENT`。CycloneDX 通常增加一次修订号，未声明时使用默认 1 的下一版。明确修订修复直接采用确认的正整数。SPDX 2.3 在改动后生成新的确定性 `documentNamespace`。SPDX 3.0.1 保留已有节点标识。

## 缺少产品主体和顶层依赖

`DECLARE_CRA_PRODUCT` 是 CLI 和 Go 的联合诊断方法。v2 事实的目标固定为 `{"pointer":"/metadata/component","componentRef":null}`。下面是随包合成例子的 `value`。

```json
{
  "type": "application",
  "name": "demo-app",
  "version": "1.0.0",
  "ref": "app",
  "purl": "pkg:generic/demo-app@1.0.0",
  "manufacturer": "Sample Labs",
  "email": "product@example.invalid",
  "declaredLicense": "MIT",
  "license": "MIT",
  "dependsOn": ["sample"],
  "coverage": "complete",
  "confirmedComplete": true
}
```

- 限格式有效的 CycloneDX JSON 1.6 / 1.7，未声明产品且 CRA-003 和 CRA-005 同时要求复核，结构为 UNDETERMINED 和 SUBJECT_UNDETERMINED。不能覆盖已有产品或把已有组件改成产品。已有主体的缺失或断链关系使用原有方法。
- `ref` 使用尚未在文档中出现的本地标识，字符限字母、数字、点、加号及连字符。PURL 必须包含对应的名称与版本。两项许可证分别填写单个 SPDX 标识，`declaredLicense` 为原始声明，`license` 为经评估的发行结论。
- `dependsOn` 最多 250 项，必须引用现有清单中唯一的本地组件。禁止工具、服务、自引用、重复和悬空引用。`confirmedComplete` 必须为 true，空数组表示明确确认没有直接依赖。依赖总体覆盖 `coverage` 单独声明为 complete 或 incomplete。未知时请停止，勿推断。
- 操作只新增主体、相应的顶层依赖和以新标识为范围的 composition。原有关系按序保留。复验要求明确绑定新主体且两条 CRA 规则全部通过，仍执行原范围下全部回归保护。可和其他修复一起申请一次预览、确认和撤销。

## 48 个历史动作的受限映射

以下仅列出已实现的子集。示例路径中 `C` 表示 `/components/0` 或其他实际 CDX 组件路径，`R` 表示 `C/externalReferences/0`。每个示例值写在 `value` 中。**编辑**动作必须使用 v2，值对象另加 `"confirmedEdit":true`。表中的“替换”表示 `{"previous":"旧值","replacement":"新值","confirmedEdit":true}`。编辑在有效输入上执行，回执标为 `EDIT_ONLY`，不会把建议、未评估项或用户勘误计成已修复规则。其余动作需要匹配的诊断和复验。

| 历史动作 | Go 方法 | 示例目标与约束 |
|---|---|---|
| FIX_SBOM_AUTHOR | ENTER_SBOM_AUTHOR / ENTER_CREATOR_ORGANIZATION | `/metadata/authors/0/name` 或 `/metadata/manufacturer/name`，分别填作者或实际编制组织 |
| FIX_FORMAT_NAME | CORRECT_FORMAT_DECLARATION | `/bomFormat` 写 `CycloneDX`，须有可辨识的 CDX 结构与版本 |
| FIX_SPEC_VERSION | CORRECT_SPEC_VERSION | `/specVersion`，仅纠正 `1.60` 一类尾零拼写 |
| FIX_LIFECYCLE | ENTER_LIFECYCLE | `/metadata/lifecycles/0/phase` 写 `build` 等受支持的标准阶段 |
| FIX_SBOM_TIME | ENTER_CREATION_TIME / EDIT_TIMESTAMP | `/metadata/timestamp` 使用 UTC RFC 3339，后者为**编辑**替换 |
| FIX_ADD_THE_GENERATING_TOOL | ENTER_GENERATOR | `/metadata/tools` 填 `{"name":"demo","version":"1.0"}`，需原字段缺失 |
| EDIT_GENERATOR | EDIT_GENERATOR | **编辑**替换 `/metadata/tools/components/0/version` 或该工具名称，须原工具名称和版本都明确 |
| FIX_GENERATOR_VERSION | ENTER_GENERATOR_VERSION | `/metadata/tools/components/0/version`，工具存在且缺少真实版本 |
| FIX_COMPONENT_MANUFACTURER | ENTER_MANUFACTURER | `C/manufacturer/name`，仅 CDX 1.6 及以后 |
| FIX_ADD_EDGE | ENTER_DEPENDENCIES / ADD_EDGE | `/dependencies` 填 `{"ref":"app","dependsOn":["lib"],"confirmedComplete":true}`，或**编辑**填 `{"from":"app","to":"lib"}` |
| FIX_REFERENCE | RECONNECT_REFERENCE | `/dependencies/0/dependsOn/0` 填唯一已声明的本地目标，联动同一失效引用的依赖覆盖声明 |
| NORMALIZE_DIGEST | NORMALIZE_DIGEST | `C/hashes/0/content`，仅规范已有完整字节的冒号或空白编码，见下方摘要事实 |
| MOVE_DIGEST_BINDING | MOVE_DIGEST_BINDING | **编辑** `R/hashes` 填 `fromURL`、`toURL`、`sha512`，限同一组件两个唯一分发地址，目标没有已有摘要 |
| NORMALIZE_ALGORITHM | NORMALIZE_ALGORITHM | `C/hashes/0/alg`，仅同一算法别名 |
| FIX_HASH_BINDING | FIX_HASH_BINDING | `C/hashes/0/alg`，缺少算法且事实与全部摘要字节一致 |
| FIX_COMPONENT_IDENTIFIERS | ENTER_COMPONENT_IDENTIFIER | `C/purl`，名称、已知版本须与 PURL 一致 |
| FIX_DECLARED_LICENSE | ENTER_DECLARED_LICENSE | `C/licenses` 写有效 SPDX 表达式，保留已有结论 |
| FIX_TERMS_URL | EDIT_TERMS_URL | **编辑**替换 `C/licenses/0/license/url`，仅具名专有条款，原地址缺失时 `previous` 为 `null` |
| NAME_PROPRIETARY_LICENSE | NAME_PROPRIETARY_LICENSE | **编辑** `C/licenses` 填 `{"name":"Vendor terms"}`，只写名称，不确认条款 |
| FIX_COMPONENT_NAME | ENTER_COMPONENT_NAME / EDIT_COMPONENT_NAME | `C/name` 补名，已有名称勘误使用**编辑**替换且无既有 PURL 或 CPE |
| FIX_COMPONENT_VERSION | ENTER_COMPONENT_VERSION | `C/version`，具体版本，不接收范围或占位符 |
| FIX_ADD_COMPONENT | ADD_COMPONENT | **编辑** `/components` 填 `ref`、`type`、`name`、`version`，新本地标识不能接管已有引用 |
| FIX_DELIVERY_URL | EDIT_EXTERNAL_URL | **编辑**替换 `/externalReferences/0/url`，限有明确用途的外部引用 |
| FIX_RELEASE_BINDING | EDIT_RELEASE_VERSION | **编辑**替换 `/metadata/component/version`，只处理无相关标识、摘要或外链的产品版本笔误 |
| FIX_LOCAL_SYNTAX | REMOVE_TRAILING_COMMA | `""` 指向根，值为唯一根对象尾逗号的零基字节偏移。修正后必须能严格解析 |
| FIX_CONVERT_MODEL | MIGRATE_LEGACY_TOOL_MODEL | `/specVersion`，仅 1.4/1.5 旧工具模型，见下方转换限制 |
| FIX_CHILD_URL | ENTER_BOM_URL / EDIT_EXTERNAL_URL | `R/url`，用途 `bom`。已有效的错误地址使用**编辑**替换，外部内容保持未评估 |
| FIX_CREATOR_CONTACT | ENTER_CREATOR_CONTACT | `/metadata/manufacturer/contact/0/email`，联系列表原为空 |
| FIX_COMPONENT_CREATOR_CONTACT | ENTER_MANUFACTURER_CONTACT | `C/manufacturer/contact/0/email`，不能借用分发方地址 |
| FIX_SET_AN_UNNAMED_FILE_S_COMPONENT_NAME | ENTER_COMPONENT_NAME | `C/name`，实际文件组件的确认名称 |
| FIX_FILENAME | ENTER_FILE_FACTS | `C/properties`，确认完整交付事实，不根据名称猜测文件角色 |
| FIX_CONTAINMENT | EDIT_CONTAINMENT | **编辑** `/components` 填 `{"parent":"app","child":"module"}`，整体移动两个顶层组件中的子项，保留依赖边 |
| FIX_RECORD_NO_DEPENDENCIES | ENTER_DEPENDENCIES | `/dependencies` 填 `{"ref":"app","dependsOn":[],"confirmedComplete":true}`。1.6 确认该范围完整且需要同时补覆盖声明时再加 `"confirmedScope":true` |
| FIX_COVERAGE | ENTER_COVERAGE | `/compositions` 填 `{"ref":"app","aggregate":"complete","confirmedScope":true}`，也允许 `incomplete`，保留已有装配声明 |
| FIX_DISTRIBUTION_LICENSE | ENTER_CONCLUDED_LICENSE | `C/licenses` 写实际分发许可，保留原始许可 |
| FIX_DISTRIBUTION_HASH_LABEL | FIX_DISTRIBUTION_HASH_LABEL | `R/hashes/0/alg`，限同一分发地址的完整 SHA-512 字节与算法别名 |
| FIX_FILE_PROPERTIES | ENTER_FILE_FACTS / EDIT_FILE_PROPERTY | `C/properties` 填交付事实，已有属性勘误使用**编辑**替换 `C/properties/0/value`，单一已知 BSI 角色属性 |
| FIX_SERIAL_NUMBER | ENTER_SERIAL_NUMBER | `/serialNumber` 填已确认的小写 UUID URN |
| FIX_SOURCE_URL | ENTER_SOURCE_URL / EDIT_EXTERNAL_URL | `R/url`，用途 `source-distribution`。有效地址勘误使用**编辑** |
| FIX_DISTRIBUTION_URL | ENTER_DISTRIBUTION_URL / EDIT_EXTERNAL_URL | `R/url`，用途 `distribution`。有效地址勘误使用**编辑** |
| FIX_SECURITY_URL | ENTER_SECURITY_URL / EDIT_EXTERNAL_URL | `R/url`，用途 `rfc-9116`。有效地址勘误使用**编辑** |
| FIX_LICENSE_TOKEN | EDIT_LICENSE_TOKEN | **编辑**替换 `C/licenses/0/expression`，只从单一 concluded 本地编号改为已证实的 SPDX ID |
| FIX_LICENSE_EXCEPTION | FIX_LICENSE_EXCEPTION | `C/licenses/0/expression` 填 `{"license":"GPL-2.0-only","exception":"Classpath-exception-2.0"}`，仅将相同两项的错误 `AND` 纠正为有效 `WITH` |
| FIX_ASSIGN_A_PRODUCT_REFERENCE | ASSIGN_PRODUCT_REFERENCE | **编辑** `/metadata/component/bom-ref` 填 `{"ref":"app-1"}`，仅未使用的新标识 |
| FIX_REVERSE_EDGE | REVERSE_EDGE | **编辑** `/dependencies` 填期望方向 `{"from":"app","to":"lib"}`，只有唯一反向边且没有覆盖声明时可用 |
| FIX_AFFECTED_REFERENCE | EDIT_AFFECTED_REFERENCE | **编辑**替换 `/vulnerabilities/0/affects/0/ref`，限定原条目只有本地 `ref` |
| FIX_REPORTING_URL | EDIT_EXTERNAL_URL | **编辑**替换 `/externalReferences/0/url`，用途 `security-contact` |
| RECONCILE_COMPONENT_VERSION | RECONCILE_COMPONENT_VERSION | `C/version` 填 `{"previousVersion":"1.0.0","purl":"pkg:npm/mod@2.0.0","version":"2.0.0"}`，仅同一位置的确定冲突 |

### 补充事实与限制

- `ENTER_DOCUMENT_REVISION` 在 `/version` 使用 1 到 9007199254740991 的 JSON 整数。`CORRECT_DISCLOSURE` 在 `C/properties/0/value` 填 `UNKNOWN`、`WITHHELD` 或 `CONFIRM_VERSION:1.2`，后一种要求已有版本确为 `1.2` 且标志单一。P4 流程仍须保持未评估。
- `REMOVE_REDUNDANT_FIELDS` 在 `C` 使用 `{"confirmedRedundant":true,"fields":["purl","licenses"]}`，只允许 1.6 外链组件的选定简单重复声明。保留身份和原外链，残留告警不算解决。
- 摘要规范化和绑定需 `{"alg":"SHA-256","content":"完整十六进制","artifact":"组件原 bom-ref"}`，算法也可选 SHA-512。组件必须已明确为可执行。分发摘要的 `artifact` 使用实际唯一分发地址。`ENTER_DIGEST` 在 `C/hashes` 填完整 SHA-256。`ENTER_SOURCE_DIGEST` 为**编辑**，在源码 `R/hashes` 填 `{"declaration":"完整 SHA-512 十六进制"}`。不联网，也不会从摘要长度推测算法。
- `ENTER_FILE_FACTS` 的值为 `{"delivered":true,"filename":"app.bin","executable":"executable","archive":"no archive","structured":"unstructured","url":"https://example.invalid/app.bin","sha512":"完整 SHA-512 十六进制"}`。只补同一文件缺失的条目，已有冲突、角色不明或多个分发目标拒绝。`ENTER_EFFECTIVE_LICENSE` 为**编辑**，在 `C/properties` 填 `{"declaration":"MIT"}`。
- `MIGRATE_LEGACY_TOOL_MODEL` 只在 BSI 拒绝旧版本且原格式有效时使用。填 `{"source":"1.5","target":"1.6","application":"demo","version":"1.0","confirmedMigration":true}`。原 `metadata.tools` 只能有一个仅含名称和版本的工具，经确认转为 `metadata.tools.components` 下的应用。`conversion.go` 拒绝不在封闭子集内的字段。复验要求旧拒绝消失、`bsi:format` 通过且进入实际内容评估。禁止仅改版本标签或跨格式改写。
- SPDX 2.3 的组件目标为 `/packages/0`，可处理 `name`、`versionInfo`、`externalRefs`、`originator`、`licenseDeclared` 或 `licenseConcluded` 的适用诊断。文档目标包括 `/creationInfo/created` 与 `/creationInfo/creators`。SPDX 3.0.1 只处理标准上下文内明确的 `software_Package`，支持 `name`、`software_packageVersion`、`externalIdentifier`。声明或结论许可用包节点本身（例如 `/@graph/4`），同组追加许可表达式和关系节点，已有同角色关系、身份碰撞或不明确的创建记录拒绝。
- 诊断模式要求已选择对应评估，精确绑定位置，保留未知字段和 JSON 数字。一般规则还须在候选文档重新通过。因此同一规则残留其他失败时可能拒绝独立发布。CRA 元数据建议和版本冲突只核对原位置，不能代表整份文档合规。完整性、签名信任、交付角色与外部材料仍须独立确认。
- 测试覆盖上述方法的限定正例及关键拒绝情形。适用范围由文件结构、检查范围和可验证的诊断共同决定。
