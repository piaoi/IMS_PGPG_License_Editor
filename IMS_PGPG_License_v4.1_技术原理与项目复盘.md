# IMS / PGPG License 编辑器 v4.1 技术原理与项目复盘

文档版本：1.0  
对应程序：IMS / PGPG License 编辑器 v4.1（双证书安全模式）  
用途：开发学习、运维交接、故障排查、后续版本维护

---

## 一、先说最终结论

这套系统并不是简单的“一个证书解开一个 License”。

实际存在三套相互关联、但职责不同的机制：

1. **PGFA JAR 启动保护**
   - 固定读取原始 `pangus.cer`。
   - 用于验证 JAR 内置的保护密文。
   - 验证失败时可能直接调用 `System.exit(0)`，Tomcat 进程会自行退出。

2. **License 解密和签名校验**
   - 读取 `ims.properties` 中的 `licensor.file.name`。
   - v4.1 使用独立证书 `pangus-license-v2.cer`。
   - 用于解析 `ims.license` 和 `pgpg.license`。

3. **业务数据签名**
   - 例如 `BS_PL.DATA_SIGN` 和 `BS_STORE.DATA_SIGN`。
   - 用来检查产线、仓库记录是否被非正常修改。
   - 它不是 License 中的 RSA 签名，也不由 v4.1 生成。

因此最终采用“双证书”部署：

| 文件 | 作用 | 部署动作 |
|---|---|---|
| 原 `pangus.cer` | PGFA JAR 启动保护 | 永久保留，禁止覆盖 |
| `pangus-license-v2.cer` | 解密新 License | 新增或更新 |
| `ims.license` | IMS 基础租户授权 | 替换 |
| `pgpg.license` | PGPG 业务租户授权 | 替换 |
| `configprod/ims.properties` | 指定 License 证书等运行参数 | 只修改 `licensor.file.name` |
| `saas.properties` | 其他运行配置 | 不修改 |

核心配置应为：

```properties
license.file.name=ims.license
licensor.name=www.pangus-ims.com
licensor.file.name=pangus-license-v2.cer
```

不同服务的 `host.system.id`、数据源、URL 等配置必须保持各自原值，不能拿
`ims-mes` 的完整 `ims.properties` 覆盖 `ims-cust`、`ims-bs` 或其他服务。

---

# 第一部分：v4.1 当前程序逻辑

## 二、程序的定位和边界

v4.1 是一个离线的 License 迁移、编辑、签发和验证工具。

它负责：

1. 读取服务器现有的 `pangus.cer`、`ims.license`、`pgpg.license`。
2. 读取真实的 `configprod/ims.properties`。
3. 按原系统算法解开两份 License。
4. 验证两份 License 是否属于同一套公共配置。
5. 将完整配置展示在界面中。
6. 允许修改日期、用户数、产品授权、产线数、仓库数、客户端数等字段。
7. 生成一套新的根密钥和客户密钥，或者复用上一次生成的密钥包。
8. 调用 Java 8 原生密码接口生成：
   - `pangus-license-v2.cer`
   - `ims.license`
   - `pgpg.license`
9. 生成后再次解密、验签、比对全部字段。
10. 验证原始 `pangus.cer` 仍可通过 PGFA JAR 启动保护。
11. 输出部署文件、修改后的配置、私钥、解析结果和哈希清单。

它不负责：

1. 修改服务器上的 JAR 或 Class。
2. 直接连接数据库修改授权。
3. 修改 `BS_PL.DATA_SIGN` 或 `BS_STORE.DATA_SIGN`。
4. 自动清理各 JVM 中已经缓存的旧授权。
5. 自动把文件部署到所有 Tomcat 服务。
6. 从公钥、证书或现有 License 反推出旧私钥。

---

## 三、程序总体流程

```mermaid
flowchart TD
    A["加载服务器原文件"] --> B["验证原 pangus.cer 启动保护"]
    B --> C["解密 IMS 与 PGPG License"]
    C --> D["双 License 一致性与签名校验"]
    D --> E["形成一份公共可编辑配置"]
    E --> F["用户修改日期、人数、产品等字段"]
    F --> G["生成或加载两套签发私钥"]
    G --> H["Java 8 核心生成新证书与双 License"]
    H --> I["Python 与 Java 双重回读验证"]
    I --> J["输出 deploy、config、private、inspection"]
```

程序采用“界面层、Python 核心层、Java 生成层”三层结构。

| 层次 | 主要职责 |
|---|---|
| Tkinter 界面 | 文件选择、配置展示、用户编辑、按钮操作、错误提示 |
| Python 核心 | 解析旧文件、字段校验、双 License 一致性校验、输出组织 |
| `LicenseJavaCore.jar` | 使用 Java 8 JCA/JCE 生成新文件，并按 Java 行为回读验证 |

最终双 License 生成不是“Python 自己生成、Python 自己验证”的封闭循环。
v4.1 会调用 Java 核心生成并验证，以尽量贴近服务器实际运行环境。

---

## 四、界面要求的六类输入文件

### 4.1 启动保护 CER

界面名称：

```text
启动保护 CER
```

应选择服务器原始：
<!--  -->
```text
WEB-INF/classes/pangus.cer
```

用途：

- 只用于验证原 PGFA JAR 的启动保护。
- 生成部署包时不会修改或输出替代它的文件。
- 验证失败时，程序禁止生成部署包。

### 4.2 License 解密 CER

界面名称：

```text
License 解密 CER
```

选择规则：

- 第一次从旧授权迁移：选择原 `pangus.cer`。
- 以后续签新授权：选择当前 `pangus-license-v2.cer`。

用途：

- 解开当前 `ims.license` 和 `pgpg.license`。
- 它必须与当前两份 License 是同一套根密钥。

### 4.3 IMS License

选择当前服务器使用的：

```text
ims.license
```

解开后要求：

```text
data.clientName = IMS
```

### 4.4 PGPG License

选择当前服务器使用的：

```text
pgpg.license
```

解开后要求：

```text
data.clientName = PGPG
```

### 4.5 ims.properties

必须选择目标服务真实的：

```text
tomcat/war/configprod/ims.properties
```

程序严格读取：

```properties
license.file.name
licensor.name
licensor.file.name
```

校验规则：

1. 每个键必须且只能出现一次有效配置。
2. `licensor.name` 不能为空。
3. `license.file.name` 必须为 `ims.license`。
4. 如果不是 `ims.license`，程序会停止，防止把两套独立授权混用。

### 4.6 签发私钥

以后续签时选择上一次输出的：

```text
private/issuer_keys.json
```

文件中同时保存：

- 根私钥；
- 客户私钥；
- 可选的 `licensor.name`；
- 密钥格式与兼容信息。

程序会检查：

1. 根私钥对应的公钥是否等于当前 License 根公钥。
2. 客户私钥对应的公钥是否等于当前 License 内嵌客户公钥。
3. 密钥包中的 `licensor.name` 是否与服务器配置一致。

任意一项不一致都会拒绝加载。

---

## 五、License 的两层密码结构

### 5.1 两套 RSA 密钥

系统使用两套独立的 1024 位 RSA 密钥：

| 密钥 | 公钥出现位置 | 私钥作用 |
|---|---|---|
| 根密钥 | `pangus-license-v2.cer` | 加密整个外层 License，并加密客户公钥 |
| 客户密钥 | 外层字段 `key` 解开后得到 | 加密业务配置，并生成两类签名 |

两套密钥不能混用。

旧版错误工具把根密钥和客户密钥混成一套，会导致运行时后续解密或验签失败。

### 5.2 RSA 兼容参数

原 Java 代码固定使用：

```text
RSA 位数：1024
密文块：128 字节
明文块：117 字节
填充：PKCS#1 v1.5
Java Cipher：Cipher.getInstance("RSA")
签名：MD5withRSA
```

原系统的“加密”方向是：

```text
私钥运算 → 公钥解密
```

这不是现代系统常见的“公钥加密、私钥解密”保密模式，而是为了兼容原系统现有实现。
v4.1 不擅自升级算法，否则旧 Java 程序将无法读取。

### 5.3 外层 License 结构

外层 JSON 包含：

| 字段 | 内容 |
|---|---|
| `sign` | 对 `licensor.name` 进行 `MD5withRSA` 签名 |
| `data` | 使用客户私钥加密的客户公共信息 |
| `limit` | 使用客户私钥加密的产品授权数组 |
| `date` | 本次生成时间 |
| `key` | 使用根私钥加密的客户公钥 |
| `clientSign` | 对租户编码 `IMS` 或 `PGPG` 的签名 |
| `userTotalNum` | 全局用户总数 |
| `device` | 使用客户私钥加密的设备授权 |

整个外层 JSON 最后还会再用根私钥处理一次，形成 `.license` 文件正文。

### 5.4 解密顺序

服务器运行时按以下顺序处理：

1. 读取 `licensor.file.name` 指定的证书。
2. 取得根公钥。
3. 使用根公钥解开整个 License 外层。
4. 使用根公钥解开外层 `key`。
5. 得到客户公钥。
6. 使用客户公钥分别解开：
   - `data`
   - `limit`
   - `device`
7. 使用客户公钥验证：
   - `sign`
   - `clientSign`

所以外层 `key` 不是无用字段。没有它就无法取得客户公钥，也无法继续解密和验签。

---

## 六、加载服务器文件时的完整检查

用户点击：

```text
加载服务器文件
```

程序依次执行以下检查。

### 6.1 文件存在性

以下五项必须存在：

1. 启动保护 `pangus.cer`
2. License 解密 CER
3. `ims.license`
4. `pgpg.license`
5. `ims.properties`

### 6.2 配置文件检查

读取三个关键属性，并确定真实：

```text
licensor.name
```

这个字符串是 `sign` 的原文，必须逐字符一致。

### 6.3 PGFA 启动保护检查

程序调用：

```text
LicenseJavaCore verify-guard
```

使用所选原 `pangus.cer` 验证 PGFA JAR 内的三个保护值。

如果出现：

```text
BadPaddingException
```

通常说明选择的不是服务器原始 `pangus.cer`，或者证书与内置保护密文不配套。
此时禁止生成。

### 6.4 字符编码尝试

程序依次尝试：

```text
UTF-8
GB18030
```

任何一种编码能够完成全部解密和验签，才认定加载成功。

### 6.5 单份 License 检查

每份 License 都必须：

1. 外层 JSON 可解析。
2. 包含必要字段。
3. `key` 能解出合法的 1024 位客户公钥。
4. `data`、`limit`、`device` 可解密。
5. `clientSign` 验证通过。
6. `sign` 能使用 `ims.properties` 的真实 `licensor.name` 验证通过。

### 6.6 IMS 与 PGPG 一致性检查

两份 License 必须满足：

| 检查项 | 要求 |
|---|---|
| IMS `clientName` | 必须为 `IMS` |
| PGPG `clientName` | 必须为 `PGPG` |
| 根公钥 | 相同 |
| 客户公钥 | 相同 |
| 除 `clientName` 外的 `data` | 相同 |
| 产品授权数组 | 完全相同 |
| 设备授权 | 完全相同 |
| 用户总数 | 相同 |
| `licensor sign` | 相同 |
| 文本编码 | 相同 |

两份文件不能各自独立编辑成两套不同配置。

v4.1 的设计原则是：

```text
IMS 和 PGPG 只有租户身份不同，授权公共配置必须一致。
```

---

## 七、加载后形成的内存数据

加载成功后，界面不再直接修改原密文，而是形成以下内存对象：

```text
ims_document       IMS 原始完整解析文档
pgpg_document      PGPG 原始完整解析文档
common_data        两份 License 的公共客户配置
products           完整产品授权数组
device             完整设备授权对象
user_total         全局用户总数
properties_values  三个关键 properties 值
```

原文件不会被原地修改。

生成时会写入一个新的输出目录。若输出目标已存在，程序先改名保留旧目录，再原子替换，
避免生成中途失败留下半套文件。

---

## 八、界面字段和 License 字段的对应关系

### 8.1 公共客户配置

| 界面字段 | License 字段 | 说明 |
|---|---|---|
| 客户 | IMS / PGPG | 只读；生成两份文件时分别写入 |
| MAC | `data.clientMac` | 多个 MAC 以冒号分隔 |
| 开始 | `data.startDate` | 全局开始时间 |
| 结束 | `data.endDate` | 全局结束时间 |
| 用户总数 | `userTotalNum` | 全局用户总数 |

日期格式必须为：

```text
yyyy-MM-dd HH:mm:ss
```

### 8.2 产品列表

表格显示：

| 表格列 | 字段 |
|---|---|
| 产品编码 | `productCode` |
| 产线/客户端数 | `clientNum` |
| 用户上限 | `userLimitNum` |
| 结束时间 | `endDate` |

双击或点击“编辑选中产品”后还可编辑：

```text
clientNum
userLimitNum
startDate
endDate
productVersion
```

### 8.3 未在简化表格中显示的高级字段

以下字段不会丢弃，也不会被简化编辑窗口清空：

```text
totalAmount
amountPreGroup
recordPreGroup
productDetailLicenses
其他原产品对象字段
```

程序采用：

```text
复制原对象 → 只覆盖用户明确修改的字段
```

所以正式环境 License 中的仓库数、分组数量和产品明细可以保留。

### 8.4 `clientNum` 的业务含义

`clientNum` 不是所有模块都表示同一含义。

| 产品编码 | `clientNum` 实际用途 |
|---|---|
| `SYSTEM_IMS_MES` | 普通 MES 产线数量 |
| `SYSTEM_IMS_MES_SMT` | SMT 产线数量 |
| `SYSTEM_IMS_WMS` | 仓库数量 |
| `SYSTEM_IMS_IOT` | IOT 客户端或设备侧数量 |
| 其他产品 | 由各自业务 JAR 的消费逻辑决定 |

当前确认的正式配置示例：

```text
SYSTEM_IMS_MES.clientNum = 4
SYSTEM_IMS_MES_SMT.clientNum = 3
SYSTEM_IMS_WMS.clientNum = 93
```

### 8.5 全局日期和人数同步

v4.1 新增以下行为：

- 在顶部“结束”输入框按回车；
- 在顶部“用户总数”输入框按回车；
- 点击“同步日期/人数”。

三种操作调用同一个函数，执行原子同步：

```text
顶部结束时间
    → 所有产品 endDate

顶部用户总数
    → 所有产品 userLimitNum
```

同步前会一次性检查：

1. 整体开始时间早于新结束时间。
2. 每个产品开始时间早于新结束时间。
3. 用户数是大于等于 1 的整数。

任意一项失败，整个产品列表都不会被部分修改。

同步不会修改：

```text
clientNum
productVersion
device
totalAmount
amountPreGroup
recordPreGroup
productDetailLicenses
```

### 8.6 快捷按钮

| 按钮 | 实际动作 |
|---|---|
| `全部9999` | 把所有产品的 `clientNum` 设置为 9999 |
| `全部0` | 把所有产品的 `clientNum` 设置为 0 |
| `永久有效` | 把公共结束时间和所有产品结束时间设置为 `2999-12-31 23:59:59` |
| `查看完整配置` | 以只读 JSON 显示全部公共配置、产品、设备和源文件指纹 |

`全部9999` 和 `全部0` 会影响所有产品的 `clientNum`，使用前必须理解不同产品的
业务含义。

---

## 九、签发私钥逻辑

### 9.1 首次换证

第一次采用双证书方案时：

1. 先加载服务器原三件套。
2. 点击“生成新密钥对”。
3. 程序生成：
   - 一套根密钥；
   - 一套客户密钥。
4. 两套密钥均为 1024 位 RSA，公钥指数为 65537。

新根公钥输出为：

```text
pangus-license-v2.cer
```

原始 `pangus.cer` 不变。

### 9.2 以后续签

选择上一次输出：

```text
private/issuer_keys.json
```

程序要求它与当前三件套的根公钥和客户公钥完全匹配。

复用同一密钥的好处：

- 不需要再次更换 `pangus-license-v2.cer` 信任根；
- 只更新 License 内容即可；
- 更容易控制服务器变更范围。

### 9.3 私钥丢失

如果 `issuer_keys.json`、`pangus.key` 和 `client.key` 全部丢失：

- 不能从 `.cer`、`.license` 或签名反推出私钥；
- 无法在同一信任根下继续签发；
- 只能再次生成新密钥并轮换 `pangus-license-v2.cer`。

### 9.4 私钥部署原则

以下文件只能离线保管：

```text
private/issuer_keys.json
private/pangus.key
private/client.key
private/client.cer
```

其中私钥绝不能放入业务服务器的 `WEB-INF/classes`。

---

## 十、生成新双 License 的逻辑

用户点击：

```text
生成双证书部署包
```

程序执行以下步骤。

### 10.1 前置条件

必须已经具备：

1. 成功加载的 IMS/PGPG 双 License。
2. 成功读取的真实 `ims.properties`。
3. 新生成或正确加载的两套私钥。
4. 通过 PGFA 启动保护验证的原 `pangus.cer`。

### 10.2 收集并规范化界面配置

程序重新检查：

- MAC 格式；
- 开始、结束时间；
- 用户总数；
- 每个产品的数字字段；
- 产品编码是否重复；
- 设备字段是否为合法对象。

### 10.3 验证 `licensor.name`

界面中的值必须与所选 `ims.properties` 完全相同。

当前实际值为：

```text
www.pangus-ims.com
```

它是 `sign` 的签名原文，不能自行改成客户名称或域名缩写。

### 10.4 Java 核心生成

Python 将以下内容通过临时 JSON 请求交给 `LicenseJavaCore.jar`：

```text
文本编码
licensor.name
根私钥
客户私钥
公共 data
完整 products
完整 device
userTotalNum
```

Java 核心使用：

```text
Cipher.getInstance("RSA")
MD5withRSA
```

生成两份 License。

### 10.5 IMS 和 PGPG 的差异

两份 License 使用同一套：

```text
根密钥
客户密钥
MAC
日期
用户总数
产品列表
设备配置
licensor sign
```

只在以下字段不同：

| 文件 | `data.clientName` | `clientSign` 原文 |
|---|---|---|
| `ims.license` | `IMS` | `IMS` |
| `pgpg.license` | `PGPG` | `PGPG` |

### 10.6 配置文件生成

程序复制用户选择的真实 `ims.properties`，只替换：

```properties
licensor.file.name=pangus-license-v2.cer
```

其他字节和换行风格保持不变。

程序不会修改：

```text
host.system.id
数据源
CAS 地址
上传路径
端口
其他业务参数
```

---

## 十一、生成后的多重验证

只有全部检查通过，程序才保留最终输出目录。

### 11.1 启动保护验证

验证原：

```text
pangus.cer
```

能通过 PGFA JAR 内置保护值。

### 11.2 Java 自身生成和回读

`LicenseJavaCore.jar` 生成后立即使用 Java 公钥解密，检查：

- IMS `clientSign`；
- PGPG `clientSign`；
- 两份 `licensorSign`；
- 公共字段；
- 产品数组；
- 设备配置；
- 用户总数。

### 11.3 Python 独立解析

Python 再读取 Java 输出的三个文件，执行完整反向解密。

### 11.4 双 License 一致性

重新调用双 License 一致性检查，保证 IMS/PGPG 只有租户身份不同。

### 11.5 字段逐项比对

生成后解密结果必须与界面收集结果完全一致：

```text
data
products
device
userTotalNum
```

### 11.6 失败保护

如果任何一步失败：

- 删除临时生成目录；
- 不留下可部署的半套文件；
- 界面显示“操作失败，未生成可部署文件”。

---

## 十二、输出目录说明

### 12.1 deploy

上传到目标服务：

```text
WEB-INF/classes/
```

文件：

```text
pangus-license-v2.cer
ims.license
pgpg.license
```

### 12.2 config

文件：

```text
config/ims.properties
```

注意：

- 由 `ims-mes` 源配置生成的完整文件只能直接回写 `ims-mes`。
- `ims-cust`、`ims-bs` 等服务要保留自己的完整配置，只修改
  `licensor.file.name=pangus-license-v2.cer`。

### 12.3 private

离线保存：

```text
issuer_keys.json
pangus.key
client.key
client.cer
```

### 12.4 inspection

包含：

```text
java-verification.json
ims.license.decoded.json
pgpg.license.decoded.json
pgfa-startup-guard-verification.txt
```

### 12.5 manifest.json

记录：

- 工具版本；
- 生成时间；
- 源文件 SHA256；
- 原启动保护证书状态；
- 新证书状态；
- 生效 properties；
- 根公钥和客户公钥指纹；
- 产品数量；
- 用户总数；
- 部署文件大小和 SHA256；
- IMS/PGPG 签名验证结果；
- Java 生成核心信息。

`manifest.json` 是部署前后核对文件是否传错的重要依据。

---

## 十三、独立解析验证程序

`双证书License解析验证.py` 是只读程序，不生成任何授权。

输入：

1. 原启动保护 `pangus.cer`
2. License 解密 CER
3. `ims.license`
4. `pgpg.license`
5. `ims.properties`

检查：

1. 原证书能通过 PGFA 启动保护。
2. `ims.properties` 的 `licensor.file.name` 与所选解密证书文件名一致。
3. IMS/PGPG 可解密。
4. 两份 `clientSign` 通过。
5. 两份 `licensorSign` 通过。
6. 公共配置一致。
7. 输出每个文件 SHA256。

它可以导出完整 JSON 报告，适合作为部署审批或变更记录附件。

---

# 第二部分：服务器端实际运行逻辑

## 十四、PGFA 启动保护为什么会让 Tomcat 自行退出

`pgfa-v5.0.20211202.jar` 中的 PageHelper、MapperHelper、OrderByHelper 等启动逻辑
固定读取：

```text
classpath:pangus.cer
```

它们会用该证书解开 JAR 内置保护值。

如果替换为新生成的证书：

```text
旧内置密文 + 新公钥 = BadPaddingException
```

部分保护路径并不会把普通异常完整写入业务日志，而是直接结束 JVM。

这解释了第一次部署时的现象：

1. 替换三个文件后，Tomcat 启动几秒或几十秒后自行退出。
2. 系统日志没有 OOM、Segfault、Core Dump。
3. 恢复原 `pangus.cer` 后，Tomcat 不再退出。

所以原 `pangus.cer` 不是普通 License 证书，它同时承担了 JAR 启动保护信任根。

---

## 十五、License 加载顺序

`FaLicenseLoader` 的加载顺序为：

1. JVM 内 Caffeine 缓存。
2. 数据库 `ims_partner_auth` 中的有效授权。
3. Classpath 下的 `.license` 文件。
4. `IMS` 仍无授权时，回退到 JAR 内置默认授权。

数据库有效授权条件包括：

```text
partner_code
valid_flag = 'Y'
partner_auth
```

重要影响：

- 如果数据库中存在有效授权，替换文件可能完全不生效。
- 当前已查询数据库结果为空，所以本次主要使用文件授权。
- Caffeine 缓存没有自动过期设置。
- 替换文件后必须完整重启对应 JVM。

每个 Tomcat 都是独立 JVM：

```text
ims-mes
ims-cust
ims-bs
ims-wms
ims-mes-smt
……
```

更新 `ims-mes` 不会清除 `ims-cust` 或 `ims-bs` 的缓存。

---

## 十六、登录时的授权检查

`LoginControlFilter` 在登录入口执行：

1. 加载当前租户 License。
2. 判断 License 是否成功解析。
3. 取得客户公钥。
4. 检查服务器本机 MAC 是否存在于 License MAC 列表。
5. 验证：

```text
verify(licensor.name, clientPublicKey, sign)
verify(partnerCode, clientPublicKey, clientSign)
```

6. 检查当前时间是否位于开始和结束时间之间。
7. 任意一项失败，返回非法授权。

这解释了：

- 保留旧证书但替换新 License 时，会出现“非法授权”；
- 原因是旧证书无法解开使用新根密钥生成的 License；
- 新证书、License 和 `licensor.file.name` 必须同时配套。

---

## 十七、产线数量检查

`BsPlService.getLineNum(partnerCode, phaseType)` 映射为：

```text
phaseType = 1
    → SYSTEM_IMS_MES.clientNum

phaseType = 2
    → SYSTEM_IMS_MES_SMT.clientNum
```

前端保存产线时：

1. 读取当前 JVM 缓存中的 License。
2. 取得授权产线数量。
3. 查询当前已启用数量。
4. 达到上限时阻止保存。
5. 保存成功时重新生成 `BS_PL.DATA_SIGN`。

因此前端能保存，只能证明“处理这次请求的 JVM”读到了足够的授权。
不能证明其他 JVM 也已更新。

---

## 十八、`ims-bs` 的后台定时检查

类：

```text
com.pangus.ims.bs.license.FaLicenseClientNumInit
```

只在以下服务执行：

```properties
host.system.id=SYSTEM_IMS_BS_V5
```

当前对应：

```text
/home/app/ims-bs
```

定时周期：

```text
600000 毫秒 = 10 分钟
```

它按 JVM 启动时刻计算周期，不是从每次新增产线后重新计时。
所以新增一分钟后被禁用，可能只是距离下一个十分钟检查点只剩一分钟。

### 18.1 超额产线处理

定时任务：

1. 按租户取得普通产线和 SMT 产线授权上限。
2. 统计 `BS_PL.IS_VALID='Y'` 的数量。
3. 如果实际数量超过上限，计算超出数量。
4. 按 `CREATED_DATE DESC` 选择最新产线。
5. 将超出的最新产线设置为 `IS_VALID='N'`。

本次现场数据：

```text
新授权：MES=4、SMT=3
旧授权：MES=2、SMT=2
被禁用后数据库数量：MES=2、SMT=2
```

结果精确回落到旧上限，证明 `ims-bs` 当时仍在加载旧 License。

### 18.2 产线 DATA_SIGN

产线签名原文由以下字段组成：

```text
partnerCode
plCode
isValid
```

定时任务还会：

1. 重新计算每条产线签名。
2. 与 `BS_PL.DATA_SIGN` 比较。
3. 不一致时将产线设为 `N`。
4. 按新的状态重新生成签名。

所以不能直接执行 SQL 把 `IS_VALID` 从 `N` 改成 `Y`。
必须通过前端保存，让业务代码同时写入正确的 `DATA_SIGN`。

---

## 十九、仓库数量和 DATA_SIGN

仓库上限取自：

```text
SYSTEM_IMS_WMS.clientNum
```

当前正式授权为：

```text
93
```

同一个 `ims-bs` 定时任务会：

1. 读取 WMS 仓库授权数量。
2. 统计 `BS_STORE.IS_VALID='Y'` 的仓库。
3. 超出上限时禁用最新仓库。
4. 检查全部仓库的 `DATA_SIGN`。

仓库签名原文由以下字段组成：

```text
partnerCode
storeCode
isValid
```

仓库签名与 License RSA 签名是两套机制。

正确恢复方式：

1. 先让 `ims-bs` 加载包含 `SYSTEM_IMS_WMS.clientNum=93` 的新 License。
2. 重启 `ims-bs` 清除旧缓存。
3. 通过前端重新启用仓库并保存。
4. 让业务代码生成与 `Y` 状态匹配的 `DATA_SIGN`。
5. 等待至少一个 10 分钟周期确认未再次禁用。

已发现的源码风险：

- 仓库超额时，选择“最新仓库”的 SQL 没有完整附带 `partner_code` 条件。
- 如果同一数据库中存在多个租户，可能选中其他租户的最新仓库。
- 多租户环境部署前应先按 `PARTNER_CODE` 分组核对仓库数量。

---

## 二十、正确的多服务部署思想

同一套生成文件可以供共享同一授权配置的服务使用：

```text
pangus-license-v2.cer
ims.license
pgpg.license
```

但每个服务必须分别完成：

1. 停止自己的 Tomcat。
2. 确认自己的 Java 进程已经退出。
3. 保留自己的原 `pangus.cer`。
4. 上传同一套三个新文件。
5. 在自己的 `configprod/ims.properties` 中只修改：

```properties
licensor.file.name=pangus-license-v2.cer
```

6. 保留自己的 `host.system.id`。
7. 启动自己的 Tomcat。
8. 检查进程、日志和业务功能。

针对当前产线和仓库问题，关键服务至少包括：

| 服务 | 作用 |
|---|---|
| `ims-cust` | 前端产线维护请求可能从这里进入 |
| `ims-mes` | MES 登录、菜单和 License 信息 |
| `ims-bs` | 产线、仓库数量及 DATA_SIGN 后台定时检查 |

仅更新 `ims-mes` 和 `ims-cust`，但不更新 `ims-bs`，会出现：

```text
前端保存成功 → 后台定时任务按旧授权重新禁用
```

---

## 二十一、标准部署与验证步骤

### 21.1 部署前

1. 保存 v4.1 输出目录完整副本。
2. 保存 `private/issuer_keys.json` 的离线备份。
3. 核对 `manifest.json` 中三个部署文件 SHA256。
4. 核对产品字段：

```text
SYSTEM_IMS_MES.clientNum
SYSTEM_IMS_MES_SMT.clientNum
SYSTEM_IMS_WMS.clientNum
userTotalNum
整体结束时间
各产品结束时间
```

5. 使用独立解析验证程序得到 PASS。

### 21.2 单个服务部署

1. 停止 Tomcat。
2. 确认对应 Java 进程消失。
3. 备份：
   - `pangus.cer`
   - `ims.license`
   - `pgpg.license`
   - `configprod/ims.properties`
4. 保持原 `pangus.cer` 不变。
5. 上传：
   - `pangus-license-v2.cer`
   - `ims.license`
   - `pgpg.license`
6. 修改本服务自己的 `ims.properties` 一行。
7. 检查文件属主、权限、大小、SHA256。
8. 启动 Tomcat。
9. 持续观察进程。
10. 检查 Catalina、PGFA、业务日志。

### 21.3 业务验证

1. 正常登录。
2. 打开授权信息页面。
3. 核对用户数、日期、产线数、仓库数。
4. 新增或重新启用一条普通产线。
5. 新增或重新启用一条 SMT 产线。
6. 保存仓库记录。
7. 等待至少 11 分钟。
8. 再查 `BS_PL`、`BS_STORE` 的 `IS_VALID` 和 `DATA_SIGN`。

### 21.4 回滚

发生异常时：

1. 停止对应 Tomcat。
2. 恢复旧 `ims.license`。
3. 恢复旧 `pgpg.license`。
4. 恢复该服务原 `ims.properties`。
5. 确认原 `pangus.cer` 未变化。
6. 重新启动。

`pangus-license-v2.cer` 即使暂时保留，只要配置重新指向原 `pangus.cer`，
一般也不会影响旧授权。

---

# 第三部分：我们之间的沟通和排查历程

## 二十二、阶段一：先梳理旧代码，不急着生成

最初目标是：

```text
检查所有 License 相关代码，理清完整逻辑，再更新 License。
```

第一轮静态分析发现：

1. 已提供的类能够解释加载和解密。
2. `LicenseUtils.genLicense(...)` 实际返回空字符串。
3. 正式签发逻辑不在最初那批 Class 中。
4. 日期、MAC、人数、版本、设备数量的消费逻辑尚未全部出现。

这一阶段的重要做法是：

- 没有因为看见 RSA 工具类就直接写生成器；
- 先列出缺失的 JAR、配置、样例 License 和证书；
- 把“能解密”与“能签发”分开。

经验：

> 反编译出数据结构，不等于已经掌握完整运行逻辑。

---

## 二十三、阶段二：确认两层公钥和签名链

用户观察到：

```text
替换 cer 后系统才有反应，所以怀疑 key 没用。
```

随后对现有 License 进行了真实解密，确认：

1. `pangus.cer` 解开整个外层。
2. 外层 `key` 再解出客户公钥。
3. 客户公钥解开 `data`、`limit`、`device`。
4. 客户公钥验证 `sign` 和 `clientSign`。

最终确认：

```text
pangus.cer 是根信任公钥；
外层 key 是第二层客户公钥的封装；
两者都不可缺少。
```

经验：

> 系统对某个文件“有反应”，只能说明该文件位于关键路径，不能证明其他字段无用。

---

## 二十四、阶段三：旧 pangus.key 无法使用

服务器下载的 `pangus.key` 经检查：

- 是 JKS 二进制结构；
- 不是源码预期的 Base64 PKCS#8 私钥；
- 文件中存在大量替换字符和异常换行；
- `keytool` 在密码校验前就报 `EOFException`。

结论：

1. 当前副本已经发生二进制转码损坏。
2. 它也可能是 HTTPS 或其他用途的 JKS，不一定是 License 签发私钥。
3. RSA 私钥不能由证书、公钥、密文或签名反推。

可行路线变为：

```text
不保留旧信任根；
生成新的根密钥和客户密钥；
同时更换 License 解密证书和两份 License。
```

经验：

> “算法已知”不等于“私钥可逆”；密码系统的安全性正建立在这一点上。

---

## 二十五、阶段四：从命令行工具转向图形编辑器

第一版工具以配置文件和命令行为主，能够：

- 读取配置；
- 生成新证书和双 License；
- 使用 Java 解密验签。

但用户真正需要的操作方式是：

```text
加载当前 ims.license 和 pgpg.license
→ 自动解密并展示全部配置
→ 手工修改
→ 重新生成配套文件
```

因此产品方向调整为 Tkinter 图形界面：

- 操作方式参考用户给的截图；
- 加密逻辑不参考旧错误工具；
- GUI 和核心生成共用同一条逻辑；
- 避免界面版与命令行版产生算法分叉。

经验：

> 技术正确还不够，工具必须符合实际运维人员的操作路径。

---

## 二十六、阶段五：第一次三件套部署失败

第一次按“新证书 + 新双 License”覆盖原三件套后：

1. Tomcat 启动后自行关闭。
2. 恢复原 `pangus.cer` 后，Tomcat 可以持续运行。
3. 但新 License 配合旧证书会提示非法授权。
4. 再恢复原两份 License 后，系统恢复正常。

这一组对照实验非常关键：

| 状态 | 结果 | 推论 |
|---|---|---|
| 新 CER + 新 License | JVM 退出 | 新 CER 触发启动期保护失败 |
| 旧 CER + 新 License | JVM 不退出，但授权非法 | 旧 CER 无法解新 License |
| 旧 CER + 旧 License | 正常 | 原三件套本身无误 |

此时已经证明：

- License 算法本身不是唯一问题；
- `pangus.cer` 在 License 校验前还参与了其他启动逻辑。

经验：

> 恢复单个变量做 A/B 对照，比只看一个异常堆栈更容易确定故障层。

---

## 二十七、阶段六：定位 PGFA JAR 隐藏启动保护

继续反查 JAR 后发现：

- PageHelper；
- MapperHelper；
- OrderByHelper；

会固定读取 `classpath:pangus.cer`，解密 JAR 内置值。

新证书无法解开旧内置密文时，可能触发：

```text
System.exit(0)
```

这解释了：

- `mesps` 中 Java 进程出现后消失；
- `/var/log/messages` 没有 OOM；
- `dmesg` 没有 OOM Killer；
- 没有 `hs_err_pid`；
- 普通日志不一定留下明显异常。

最终形成双证书设计：

```text
原 pangus.cer
    → 只负责 PGFA 启动保护

pangus-license-v2.cer
    → 只负责新 License 解密
```

经验：

> 同一个证书文件可能被多个模块复用，不能只从 License 类的直接引用判断它的全部作用。

---

## 二十八、阶段七：找到真实 configprod 配置加载路径

最初在：

```text
WEB-INF/classes
```

没有找到 `ims.properties` 和 `saas.properties`。

进一步检查发现真实路径：

```text
/home/app/ims-mes/tomcat/war/configprod/ims.properties
/home/app/ims-mes/tomcat/war/configprod/saas.properties
```

Tomcat：

```properties
common.loader=...,"${catalina.home}/war/configprod"
```

因此 `configprod` 被加入公共 ClassLoader。

最终确认：

```properties
license.file.name=ims.license
licensor.name=www.pangus-ims.com
licensor.file.name=pangus.cer
```

经验：

> Java Web 应用的有效配置不一定在 WEB-INF/classes；必须检查 Tomcat ClassLoader 和启动参数。

---

## 二十九、阶段八：Java 双重验证与路径问题

早期本地验证曾出现：

```text
NoSuchFileException
BadPaddingException
```

两类问题分别表示：

1. `NoSuchFileException`
   - 文件路径选择或工作目录不正确；
   - 与算法无关。

2. `BadPaddingException`
   - 所选证书与待解密保护密文不配套；
   - 不能简单忽略。

随后生成流程增加硬性门禁：

```text
原 pangus.cer 必须先通过 JAR 启动保护验证；
否则禁止生成部署包。
```

并使用 Java 8 JCA/JCE 对生成结果做最终验证。

经验：

> 验证工具报错要先区分“文件没读到”和“密码学不匹配”，两者处理方向完全不同。

---

## 三十、阶段九：双证书部署成功

最终部署动作调整为：

1. 保留原 `pangus.cer`。
2. 新增 `pangus-license-v2.cer`。
3. 替换 `ims.license`。
4. 替换 `pgpg.license`。
5. 将 `licensor.file.name` 改为 `pangus-license-v2.cer`。
6. 完整重启对应 JVM。

结果：

- 服务不再自行退出；
- 前端可正常打开；
- 新授权中的产线数开始生效；
- 前端新增产线能够保存。

这验证了双证书架构正确。

---

## 三十一、阶段十：完善 v4.1 全局日期和人数操作

用户希望：

```text
输入整体结束时间和用户总数后按回车，
所有产品的对应字段同时更新。
```

v4.1 增加：

- 结束时间回车同步；
- 用户总数回车同步；
- “同步日期/人数”按钮；
- 原子校验和更新。

同时明确：

- 顶部 `userTotalNum` 是全局人数；
- 每个产品还有独立 `userLimitNum`；
- 两者需要同时更新，前端授权页面才不会继续显示旧产品人数。

经验：

> 同一个业务概念可能在数据结构中存在“全局字段”和“子项字段”，只改一个会产生看似未生效的问题。

---

## 三十二、阶段十一：补全仓库等高级字段

测试 License 中 WMS 数量为空，正式 License 中确认：

```text
SYSTEM_IMS_WMS.clientNum = 93
```

进一步确认完整产品对象还包含：

```text
totalAmount
amountPreGroup
recordPreGroup
productDetailLicenses
productVersion
```

界面采用“展示常用字段、保留所有原字段”的策略。

经验：

> 不应以测试环境样例推断正式环境字段；编辑器必须做到未知字段不丢失。

---

## 三十三、阶段十二：前端保存成功，但产线又被禁用

新授权部署后：

- 前端新增产线成功；
- 约一分钟后产线变成“未启用”。

数据库结果显示：

```text
普通产线最终剩 2 条
SMT 产线最终剩 2 条
```

而新授权为：

```text
普通产线 4
SMT 产线 3
```

反编译 `FaLicenseClientNumInit` 后确认：

- 只有 `SYSTEM_IMS_BS_V5` 执行；
- 每 10 分钟检查一次；
- 超额时禁用最新产线；
- `ims-bs` 仍指向旧 `pangus.cer` 和旧 License。

完整因果链：

```text
ims-cust 读取新授权 4/3
    → 前端允许保存

ims-bs 读取旧授权 2/2
    → 定时任务发现超额
    → 禁用最新普通产线和 SMT 产线
    → 数据库重新回到 2/2
```

解决办法：

- 同一套新 License 也要部署到 `ims-bs`；
- 保留 `ims-bs` 原 `pangus.cer`；
- 新增 `pangus-license-v2.cer`；
- 修改 `ims-bs` 自己的 `licensor.file.name`；
- 重启 `ims-bs`；
- 通过前端重新启用产线，重新生成 `DATA_SIGN`。

经验：

> “前端保存成功”只能证明请求所在服务通过校验，不能排除另一个后台服务稍后回收数据。

---

## 三十四、阶段十三：仓库授权与数据签名

进一步检查确认：

- 仓库数量也由 `ims-bs` 定时检查；
- 数量读取 `SYSTEM_IMS_WMS.clientNum`；
- 仓库记录还有独立 `BS_STORE.DATA_SIGN`；
- 超量或签名异常都会被设置为未启用。

所以仓库问题与产线问题的共同根因可能是：

```text
ims-bs 仍使用旧 License 或旧缓存
```

但恢复数据时仍必须使用前端保存，不能只改 SQL。

经验：

> 授权上限解决“允许多少条”，业务数据签名解决“这条数据是否可信”，必须分别验证。

---

# 第四部分：供团队学习的关键方法

## 三十五、这次项目最值得复用的排查方法

### 35.1 先画清边界

至少区分：

```text
文件解析
密码学结构
签名原文
业务消费逻辑
启动保护
配置加载
JVM 缓存
数据库覆盖
后台定时任务
部署拓扑
```

不要把所有异常都归类为“算法不对”。

### 35.2 用原系统 Java 做验收

仅用 Python 自己生成、自己解析，只能证明内部逻辑自洽。

更可靠的做法：

1. Python 负责解析和编辑。
2. Java 8 原生 JCA/JCE 负责最终生成。
3. Python 再做独立反向解析。
4. 最后放入真实系统验证。

### 35.3 使用最小变量对照

本次最有价值的对照是：

```text
新 CER + 新 License
旧 CER + 新 License
旧 CER + 旧 License
```

三组结果快速把问题分成：

- 启动保护层；
- License 解密层；
- 原文件正确性。

### 35.4 记录哈希

每次部署前后记录：

```text
SHA256
文件大小
修改时间
属主
权限
配置路径
服务 PID
JAR 版本
```

这样可以排除“传错文件”“改错目录”“服务未重启”等问题。

### 35.5 每个 JVM 单独看待

在分模块 MES 中：

- 每个 Tomcat 有自己的 ClassLoader；
- 每个 JVM 有自己的 License 缓存；
- 每个服务有自己的 `ims.properties`；
- 同一数据库可能被多个服务同时修改。

因此部署和验证必须按服务逐个完成。

### 35.6 前端结果不是最终状态

保存成功之后还要观察：

- 是否有定时任务；
- 是否有异步消费者；
- 是否有数据库触发器；
- 是否有数据签名修复；
- 是否有其他服务共享该表。

本次产线约一分钟后被禁用，就是典型的异步后台校验。

### 35.7 不直接修改带 DATA_SIGN 的状态字段

如果签名原文包含：

```text
isValid
```

直接 SQL 修改 `IS_VALID` 会造成：

```text
字段值已变
DATA_SIGN 仍对应旧值
```

下一轮校验仍会认定数据异常。

应该通过正式业务接口或前端保存，让程序同时生成新签名。

---

## 三十六、当前版本已解决的问题

v4.1 已解决：

- 自动解析现有 IMS/PGPG 双 License；
- 自动读取真实 `licensor.name`；
- 双 License 配套一致性检查；
- 全局日期和用户数同步；
- 完整保留产品高级字段；
- 正确保留 WMS 仓库数量；
- 两套 RSA 密钥分离；
- IMS/PGPG 独立 `clientSign`；
- Java 8 原生生成和回读；
- 原 `pangus.cer` 启动保护验证；
- 双证书输出；
- 只修改一行 `ims.properties`；
- 独立只读解析验证；
- 输出哈希、指纹、解析结果和私钥包。

---

## 三十七、仍需持续注意的风险

1. 原系统使用 RSA 1024 和 MD5withRSA，属于兼容旧系统的历史算法。
2. 不得自行升级算法，否则现有 JAR 无法读取。
3. 原 `pangus.cer` 必须永久保留。
4. `private` 目录必须多份离线备份。
5. `ims_partner_auth` 的有效数据库记录会覆盖文件 License。
6. 每个 JVM 都必须单独重启。
7. 不能把一个服务的完整 `ims.properties` 覆盖到另一个服务。
8. 产线和仓库的 `DATA_SIGN` 必须由业务程序生成。
9. `ims-bs` 会定时禁用超量或签名错误的数据。
10. 多租户仓库环境要注意后台 SQL 缺少完整租户过滤的源码风险。
11. 每次正式部署都应先在测试环境完成至少一个完整定时周期验证。

---

## 三十八、推荐的团队交接清单

交接时至少包含：

```text
1. IMS_PGPG授权编辑器.py
2. LicenseJavaCore.jar
3. lib/jackson-*.jar
4. 双证书License解析验证.py
5. 使用说明.txt
6. 版本说明.txt
7. 最近一次完整输出目录
8. private/issuer_keys.json 的离线备份位置
9. manifest.json
10. 各服务实际 ims.properties 路径
11. 各服务 host.system.id
12. 各服务当前 License 文件 SHA256
13. 回滚文件和回滚步骤
14. ims_partner_auth 查询结果
15. 产线、SMT、仓库的当前授权值
```

不得在普通共享目录、邮件或聊天工具中分发私钥正文。

---

## 三十九、最终理解

这次项目最终解决的不只是“生成三个文件”，而是建立了一套完整的授权工程方法：

```text
从旧文件取证
→ 反编译确认真实运行逻辑
→ 分离启动保护与 License 信任根
→ 生成和验证新授权
→ 按 JVM 分模块部署
→ 追踪后台定时任务
→ 处理业务 DATA_SIGN
→ 建立可回滚、可审计、可续签的流程
```

v4.1 的价值在于：

- 不依赖猜测字段；
- 不丢失原授权高级配置；
- 不覆盖原启动保护证书；
- 不允许错误密钥、错误配置或错误文件进入部署包；
- 将 Python 的可视化编辑能力与 Java 原生兼容性验证结合；
- 为以后续签、扩容和排障留下可审计资料。

