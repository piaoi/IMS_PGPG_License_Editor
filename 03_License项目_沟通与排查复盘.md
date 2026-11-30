# IMS / PGPG License 项目沟通与排查复盘

文档版本：1.2  
用途：供同事学习需求澄清、源码分析、故障定位和部署验证方法

---

## 1. 项目最初目标

最初需求不是直接生成 License，而是：

```text
检查所有 License 相关代码
→ 理清完整加载、解密、验签和业务校验逻辑
→ 再决定怎样更新 License
```

这一要求是正确的，因为最初提供的代码并不包含完整签发实现。

---

## 2. 第一阶段：静态分析现有 Class

第一轮确认：

1. 文件均为 Java 8 字节码。
2. 能看到 License 数据结构和加载路径。
3. `LicenseUtils.genLicense(...)` 实际只返回空字符串。
4. 真正签发逻辑不在最初那批 Class 中。
5. 日期、MAC、人数、产品数量等消费方还需要继续找。

当时没有立即写生成器，而是继续索要完整 JAR、配置和样例文件。

团队经验：

> 看见解密函数不代表已经掌握签发函数；数据结构、读取逻辑和业务消费逻辑必须分别确认。

---

## 3. 第二阶段：确认两层密钥

用户根据现场现象提出：

```text
替换 cer 后系统才有反应，外层 key 可能没有用。
```

实际解密后确认：

1. `pangus.cer` 解开整个外层。
2. 它还负责解开外层 `key`。
3. `key` 得到第二把客户公钥。
4. 客户公钥解开 `data/limit/device`。
5. 客户公钥验证 `sign/clientSign`。

结论：

```text
根公钥和客户公钥是两层链路，缺一不可。
```

团队经验：

> 现场现象能帮助定位入口，但不能代替完整调用链分析。

---

## 4. 第三阶段：检查服务器 pangus.key

服务器下载的 `pangus.key`：

- 实际为 JKS 二进制；
- 不是源码预期的 Base64 PKCS#8；
- 存在替换字符和异常换行；
- `keytool` 报 `EOFException`。

结论：

1. 当前副本已被文本方式转码损坏。
2. 它可能不是 License 签发私钥。
3. 不能从现有证书或 License 反推出 RSA 私钥。

技术路线改为：

```text
生成新的根密钥和客户密钥
→ 建立新的 License 信任根
```

团队经验：

> 二进制密钥必须原文件压缩传输；知道算法不等于能够逆推出私钥。

---

## 5. 第四阶段：第一版离线工具

第一版实现：

- 读取配置；
- 生成两套 RSA 密钥；
- 生成证书和双 License；
- 使用 Java 解密验签；
- 输出私钥和验证报告。

算法链能够跑通，但操作方式不符合现场习惯。

用户真正需要的是：

```text
导入现有 IMS/PGPG
→ 自动展示原配置
→ 修改必要字段
→ 重新生成
```

因此从命令行工具转为 GUI 编辑器。

团队经验：

> 工具是否可用，不只取决于算法，也取决于是否符合实际变更流程。

---

## 6. 第五阶段：明确只参考界面，不参考错误算法

用户提供了参考界面和另一份生成程序，并明确：

```text
只参考操作逻辑；
文件和加密逻辑必须按原系统源码推断；
不要被参考程序影响。
```

检查参考程序后发现：

- 根密钥与客户密钥混用；
- `sign` 原文错误；
- `clientSign` 原文错误；
- 旧 `device` 密文被直接复制到新客户公钥环境。

这些做法会导致服务器无法解密或验签。

GUI 后续设计为：

```text
界面只是配置编辑器；
所有生成统一进入同一核心路径。
```

团队经验：

> 可以复用交互设计，但不能因为界面相似就复用未经验证的核心算法。

---

## 7. 第六阶段：第一次服务器部署失败

第一次将新：

```text
pangus.cer
ims.license
pgpg.license
```

全部覆盖后：

1. Tomcat 启动后自行关闭。
2. 恢复原 `pangus.cer` 后进程不再退出。
3. 但新 License 提示非法授权。
4. 恢复原两份 License 后系统恢复正常。

形成了非常清楚的对照：

| 文件组合 | 结果 |
|---|---|
| 新 CER + 新 License | JVM 退出 |
| 旧 CER + 新 License | JVM 存活，但授权非法 |
| 旧 CER + 旧 License | 正常 |

这说明问题至少有两层：

- 新 CER 影响启动；
- CER 与 License 又必须相互配套。

团队经验：

> 故障时每次只恢复一个变量，能快速区分启动层和业务层。

---

## 8. 第七阶段：排除操作系统杀进程

现场检查：

```text
/var/log/messages
dmesg
hs_err_pid
core
OOM Killer
Segfault
```

均没有证据。

`mesps` 显示 Java 进程出现后消失。

因此方向从：

```text
Linux 或 JVM 崩溃
```

转向：

```text
应用主动结束 JVM
```

团队经验：

> “进程消失”不等于 OOM；必须同时检查系统日志、JVM 崩溃文件和应用退出逻辑。

---

## 9. 第八阶段：发现 PGFA 启动保护

继续检查 JAR 后发现：

- PageHelper；
- MapperHelper；
- OrderByHelper；

固定读取 `classpath:pangus.cer` 解开内置保护值。

不配套时可能：

```text
BadPaddingException
→ System.exit(0)
```

最终确认：

```text
原 pangus.cer 不能被替换。
```

团队经验：

> 一个文件可能被多个框架组件使用，不能只搜索业务 License 包中的引用。

---

## 10. 第九阶段：找到真实 properties 路径

`WEB-INF/classes` 中找不到：

```text
ims.properties
saas.properties
```

通过 `find` 找到：

```text
tomcat/war/configprod/ims.properties
tomcat/war/configprod/saas.properties
```

再检查 `catalina.properties`，确认 `configprod` 被加入 `common.loader`。

读取到真实值：

```properties
license.file.name=ims.license
licensor.name=www.pangus-ims.com
licensor.file.name=pangus.cer
```

团队经验：

> Java Web 应用要检查实际 ClassLoader，不应默认所有配置都在 WEB-INF/classes。

---

## 11. 第十阶段：形成双证书方案

最终方案：

```text
原 pangus.cer
    → 保持不变，供 PGFA 启动保护使用

pangus-license-v2.cer
    → 新增，供 License 解密使用

ims.properties
    → licensor.file.name 改为 pangus-license-v2.cer
```

不修改：

```text
JAR
Class
saas.properties
license.file.name
```

团队经验：

> 当同一个旧文件承担两个职责时，可利用已有配置入口拆分职责，而不必修改程序。

---

## 12. 第十一阶段：加入 Java 生成和启动保护门禁

本地曾遇到：

```text
NoSuchFileException
BadPaddingException
```

分别确认：

- `NoSuchFileException` 是路径问题；
- `BadPaddingException` 是证书不配套。

工具增加：

1. Java 原生启动保护验证。
2. Java 原生生成。
3. Java 原生回读。
4. Python 独立反向解析。
5. 字段逐项比对。

只有全部通过才允许输出部署包。

团队经验：

> “自己生成、自己验证”不够，必须引入与生产环境相同的实现进行交叉验收。

---

## 13. 第十二阶段：双证书部署成功

调整部署为：

1. 保留原 `pangus.cer`。
2. 新增 `pangus-license-v2.cer`。
3. 替换 IMS/PGPG 两份 License。
4. 修改真实 `configprod/ims.properties`。
5. 完整重启目标 JVM。

结果：

- Tomcat 不再自行退出；
- 前端正常打开；
- 新产线授权开始生效；
- 可以成功新增产线。

这证明双证书结构和 License 生成链正确。

---

## 14. 第十三阶段：解决日期和用户数显示旧值

发现：

- License 外层有 `userTotalNum`；
- 每个产品又有 `userLimitNum`；
- 全局有结束时间；
- 每个产品又有 `endDate`。

只改顶层字段会造成授权页面仍显示产品旧值。

v4.1 增加：

```text
结束时间回车同步
用户总数回车同步
同步日期/人数按钮
```

同步：

```text
整体结束时间 → 所有产品 endDate
整体用户总数 → 所有产品 userLimitNum
```

团队经验：

> 数据结构中存在全局和明细两层字段时，必须明确页面读取的是哪一层。

---

## 15. 第十四阶段：补全仓库及高级字段

测试环境 License 没有显示仓库数量。

正式环境 License 确认：

```text
SYSTEM_IMS_WMS.clientNum=93
```

同时确认产品还有：

```text
totalAmount
amountPreGroup
recordPreGroup
productDetailLicenses
```

工具改为：

```text
显示常用字段
保留所有原始字段
只覆盖用户明确修改的字段
```

团队经验：

> 正式编辑器必须“未知字段不丢失”，不能按测试样例重新拼装一个简化对象。

---

## 16. 第十五阶段：新增产线一分钟后被禁用

现象：

- 前端新增成功；
- 约一分钟后变成未启用。

数据库：

```text
普通产线最终 2 条
SMT 最终 2 条
```

新授权：

```text
普通产线 4
SMT 3
```

继续反编译发现：

```text
FaLicenseClientNumInit
```

只在：

```text
SYSTEM_IMS_BS_V5
```

运行，每十分钟检查产线和仓库。

当时：

- `ims-cust` 已读取新授权，所以保存成功；
- `ims-bs` 仍读取旧授权 2/2；
- 定时任务把最新产线禁用；
- 数据库精确回落到 2/2。

团队经验：

> 前端成功不代表最终成功；共享数据库环境必须排查其他服务的定时任务。

---

## 17. 第十六阶段：确认 DATA_SIGN

源码确认：

```text
BS_PL.DATA_SIGN
BS_STORE.DATA_SIGN
```

都包含 `isValid`。

如果直接 SQL 修改 `IS_VALID`：

- 状态变了；
- 签名没有同步变化；
- 后台检查仍会再次禁用。

正确做法：

1. 先让 `ims-bs` 加载正确 License。
2. 重启清除缓存。
3. 通过前端重新启用并保存。
4. 等待一个完整定时周期。

团队经验：

> 授权数量和业务数据签名是两层问题；恢复状态时必须同时恢复可信签名。

---

## 18. 本项目形成的标准排查方法

### 18.1 按层拆分

```text
启动保护层
License 加载层
密码学解析层
登录校验层
业务数量层
数据签名层
后台任务层
多 JVM 部署层
```

### 18.2 保存证据

每次记录：

```text
文件 SHA256
文件大小
修改时间
属主和权限
配置路径
JAR 版本
进程 PID
日志时间
数据库状态
```

### 18.3 最小变量测试

每次只改变：

```text
证书
License
配置
服务
```

中的一个因素。

### 18.4 区分当前状态和最终状态

验证不仅包括：

```text
能启动
能登录
能保存
```

还包括：

```text
等待后台周期后仍保持正确
```

---

## 19. 最终项目成果

本次最终获得：

1. 原系统 License 加载、解密、验签和业务消费逻辑。
2. PGFA JAR 启动保护逻辑。
3. 双证书无侵入部署方案。
4. 可视化 v4.1 编辑器。
5. Java 8 原生生成和验证核心。
6. 独立只读验证器。
7. 密钥续签方案。
8. 按服务/JVM 部署和回滚方法。
9. 产线、仓库上限及 `DATA_SIGN` 逻辑。
10. 一套可复用的源码取证和生产故障排查方法。

---

## 20. 团队最应记住的结论

```text
1. 原 pangus.cer 不能覆盖。
2. 新 License 使用 pangus-license-v2.cer。
3. IMS 与 PGPG 是一套公共配置、两个租户签名。
4. 私钥不能从证书或 License 反推。
5. 数据库授权优先于文件授权。
6. 每个 JVM 有独立 License 缓存。
7. 每个服务必须使用自己的 ims.properties。
8. ims-bs 会每十分钟检查产线、仓库和 DATA_SIGN。
9. 不要直接 SQL 修改带 DATA_SIGN 的 IS_VALID。
10. 部署验证必须覆盖至少一个完整后台定时周期。
```

---

## 21. 本复盘对应的代码和 JAR 位置

复盘中的每个结论可回到以下原代码定位。完整方法级说明见
《01_原系统_License运行逻辑》。

| 复盘主题 | 服务器 JAR 或配置位置 | 类和方法 |
|---|---|---|
| RSA、签名与密钥格式 | `WEB-INF/lib/pgfa-v5.0.20211202.jar` | `CryptoUtils.genKeyPair/sign/verify/encryptByPrivateKey/decryptByPublicKey` |
| 原签发器缺失 | `WEB-INF/lib/pgfa-v5.0.20211202.jar` | `LicenseUtils.genLicense`，实际返回空字符串 |
| PGFA 启动后 JVM 退出 | `WEB-INF/lib/pgfa-v5.0.20211202.jar` | `MapperHelper.setProperties`、`OrderByHelper.setProperties`、`PageHelper.setProperties` |
| 两层 License 解密 | `WEB-INF/lib/pgfa-web-v5.0.20211202.jar` | `FaLicenseUtils.decodeLicense` |
| 数据库/文件/缓存优先级 | `WEB-INF/lib/pgfa-web-v5.0.20211202.jar` | `FaLicenseLoader.getLicense/loadLicense/loadFileLicense/addLicense` |
| 登录 MAC、签名和日期 | `WEB-INF/lib/pgfa-web-v5.0.20211202.jar` | `LoginControlFilter.isLicenseValid(boolean)` |
| 授权信息页面 | `WEB-INF/lib/ims-sysm-v5.0.7.0-20211218.jar` | `LoginController.licenseInfoQuery` |
| 总用户数 | 同上 | `UserService` 读取 `FaLicense.getUserTotalNum()` |
| 产品用户数 | 同上 | `RoleSystemService` 读取 `ProductLicenseDto.getUserLimitNum()` |
| 产线保存和数量 | `WEB-INF/lib/ims-bs-v5.0.7.0-20211218.jar` 或 `ims-bs-v5.0.11.0-20220228.jar` | `BsPlService.commonValidate/getLineNum/getPlCount` |
| 仓库保存和数量 | 同上 | `BsStoreService.validateData/getStoreNum/getStoreCount` |
| 产线/仓库 DATA_SIGN | 同上 | `DataSignatureUtils.sign/storeSign` |
| 十分钟自动修复 | 同上 | `FaLicenseClientNumInit.afterPropertiesSet/checkAndRepairDataSign` |
| 真实 properties | `/home/app/<服务名>/tomcat/war/configprod/ims.properties` | `licensor.name`、`licensor.file.name`、`license.file.name`、`host.system.id` |
| Shiro 授权入口 | `WEB-INF/classes/spring-context-shiro-cas.xml` | `loginControlFilter` Bean 及 `/login`、`/`、`/index` 过滤链 |

v4.1 工具代码位置和 Java 核心方法见
《02_v4.1授权编辑器_软件逻辑》，不要把工具代码当成原系统源码。
