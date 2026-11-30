# 原系统 License 运行逻辑

文档版本：1.2  
范围：服务器原 Java/JAR 的真实运行逻辑  
说明：本文件不描述 v4.1 编辑器如何生成文件，只解释原系统收到证书和 License 后如何运行

---

## 1. 原系统中实际存在的三套校验

原系统不是只有一条 License 校验链，而是三套相互独立的机制。

| 机制 | 使用的数据 | 作用 |
|---|---|---|
| PGFA JAR 启动保护 | `classpath:pangus.cer` 和 JAR 内置密文 | 决定部分核心组件是否允许启动 |
| License 授权校验 | `licensor.file.name` 指定的证书及 `.license` | 校验租户、MAC、日期、产品、人数等授权 |
| 业务数据签名 | `BS_PL.DATA_SIGN`、`BS_STORE.DATA_SIGN` | 检查产线、仓库记录是否被非业务方式修改 |

这三套机制不能混为一谈。

- 新 License 解密成功，不代表 PGFA 启动保护一定成功。
- License 数量足够，不代表产线或仓库的 `DATA_SIGN` 一定正确。
- 前端保存成功，不代表其他 JVM 的后台任务不会再次修改数据。

---

## 1.1 原系统代码、JAR 与服务器位置总索引

以下位置均来自已提供的完整 `WEB-INF`、上传 JAR 和现场服务器输出。  
JAR 内类路径使用 `/` 表示，Java 完整类名使用 `.` 表示。

### 1.1.1 PGFA 基础密码与启动保护

服务器 JAR 路径模板：

```text
/home/app/<服务名>/tomcat/war/webapp/WEB-INF/lib/pgfa-v5.0.20211202.jar
```

现场已确认的实际版本哈希：

```text
SHA256 b7eeb489bb96f59b82ad39d9467dbc51d523d9b20567758e16fa0f27c3fe1064
```

| JAR 内位置 | Java 完整类名 | 关键方法 | 作用 |
|---|---|---|---|
| `com/pangus/fa/util/CryptoUtils.class` | `com.pangus.fa.util.CryptoUtils` | `genKeyPair`、`sign`、`verify`、`encryptByPrivateKey`、`decryptByPublicKey` | License 所用 RSA 与 MD5withRSA 基础实现 |
| `com/pangus/fa/util/AESUtils.class` | `com.pangus.fa.util.AESUtils` | `initKey`、`encrypt`、`decrypt` | 资源、产线、仓库 `DATA_SIGN` 使用的 AES 基础实现 |
| `com/pangus/fa/util/LicenseUtils.class` | `com.pangus.fa.util.LicenseUtils` | `genLicense`、`genKeys`、`genPangusKeys` | 生成密钥；其中 `genLicense` 是空实现 |
| `com/pangus/fa/dto/LicenseDto.class` | `com.pangus.fa.dto.LicenseDto` | getter/setter | 总体 License 数据对象 |
| `com/pangus/fa/dto/ProductLicenseDto.class` | `com.pangus.fa.dto.ProductLicenseDto` | getter/setter | 产品授权对象 |
| `com/pangus/fa/dto/DeviceLicenseDto.class` | `com.pangus.fa.dto.DeviceLicenseDto` | getter/setter | 设备授权对象 |
| `com/pangus/fa/dto/ProductDetailLicenseDto.class` | `com.pangus.fa.dto.ProductDetailLicenseDto` | getter/setter | 产品明细授权对象 |
| `com/pangus/fa/mybatis/mapper/helper/MapperHelper.class` | `com.pangus.fa.mybatis.mapper.helper.MapperHelper` | `setProperties` | 固定读取 `classpath:pangus.cer` 做启动保护 |
| `com/pangus/fa/mybatis/orderbyhelper/OrderByHelper.class` | `com.pangus.fa.mybatis.orderbyhelper.OrderByHelper` | `setProperties` | 固定读取 `classpath:pangus.cer` 做启动保护 |
| `com/pangus/fa/mybatis/pagehelper/PageHelper.class` | `com.pangus.fa.mybatis.pagehelper.PageHelper` | `setProperties` | 固定读取 `classpath:pangus.cer` 做启动保护 |

### 1.1.2 PGFA Web 授权加载、解码与登录校验

服务器 JAR 路径模板：

```text
/home/app/<服务名>/tomcat/war/webapp/WEB-INF/lib/pgfa-web-v5.0.20211202.jar
```

现场已确认的实际版本哈希：

```text
SHA256 914146229a7bc448b19fd4129f50412b8cfe4bc0a6dc90b40c81dece8575b381
```

| JAR 内位置 | Java 完整类名 | 关键方法 | 作用 |
|---|---|---|---|
| `com/pangus/fa/license/FaLicenseUtils.class` | `com.pangus.fa.license.FaLicenseUtils` | `loadLicense`、`decodeLicense`、`getLicensorFileName` | 找 License 文件并执行两层 RSA 公钥解密 |
| `com/pangus/fa/license/FaLicenseLoader.class` | `com.pangus.fa.license.FaLicenseLoader` | `getLicense`、`loadLicense`、`loadFileLicense`、`addLicense` | 缓存、数据库优先、文件回退 |
| `com/pangus/common/shiro/filter/LoginControlFilter.class` | `com.pangus.common.shiro.filter.LoginControlFilter` | `isLicenseValid(boolean)` | MAC、`sign`、`clientSign`、总体日期校验 |
| `com/pangus/fa/license/FaLicenseVersionInit.class` | `com.pangus.fa.license.FaLicenseVersionInit` | `afterPropertiesSet`、`checkAndRepairResourceDataSign` | SYSM 资源签名修复；不是 License 续期器 |
| `com/pangus/fa/util/ResourceDataSignUtils.class` | `com.pangus.fa.util.ResourceDataSignUtils` | `sign`、`verify`、`unsign` | 资源 `DATA_SIGN` 的 AES 处理 |

### 1.1.3 系统管理侧用户数与授权信息页面

服务器 JAR 路径模板：

```text
/home/app/<服务名>/tomcat/war/webapp/WEB-INF/lib/ims-sysm-v5.0.7.0-20211218.jar
```

| JAR 内位置 | Java 完整类名 | 关键方法或用途 |
|---|---|---|
| `com/pangus/common/sys/controller/LoginController.class` | `com.pangus.common.sys.controller.LoginController` | `/licenseInfoQuery` 组装产品用户数、日期、客户端数、产线数、仓库数 |
| `com/pangus/common/sys/service/UserService.class` | `com.pangus.common.sys.service.UserService` | 读取 `FaLicense.getUserTotalNum()` 控制总体启用用户数 |
| `com/pangus/common/sys/service/RoleSystemService.class` | `com.pangus.common.sys.service.RoleSystemService` | 读取 `ProductLicenseDto.getUserLimitNum()` 控制产品用户数 |
| `com/pangus/common/console/controller/ConsoleIndexController.class` | `com.pangus.common.console.controller.ConsoleIndexController` | 读取当前 `host.system.id` 对应产品和产品日期 |

### 1.1.4 产线、仓库授权与业务数据签名

已确认的两个版本：

```text
/home/app/ims-mes/tomcat/war/webapp/WEB-INF/lib/ims-bs-v5.0.7.0-20211218.jar
SHA256 c841b1bb95e153dac47b5641c5424626c52c9005fb28afea4690c64763d9d772

/home/app/ims-cust/tomcat/war/webapp/WEB-INF/lib/ims-bs-v5.0.11.0-20220228.jar
SHA256 c9bc808e1c7e0d37128ce09aa9188c4e13b4a312f994f5b3530c3c400535aab8
```

下列关键类在这两个上传版本中的逻辑一致；定时器类和签名类的字节也已比对一致。

| JAR 内位置 | Java 完整类名 | 关键方法 | 作用 |
|---|---|---|---|
| `com/pangus/ims/bs/service/BsPlService.class` | `com.pangus.ims.bs.service.BsPlService` | `commonValidate`、`getLineNum`、`getPlCount` | 保存产线时检查 MES/MES-SMT `clientNum` 并生成 `BS_PL.DATA_SIGN` |
| `com/pangus/ims/bs/service/BsStoreService.class` | `com.pangus.ims.bs.service.BsStoreService` | `validateData`、`getStoreNum`、`getStoreCount` | 保存仓库时检查 WMS `clientNum` 并生成 `BS_STORE.DATA_SIGN` |
| `com/pangus/ims/bs/utils/DataSignatureUtils.class` | `com.pangus.ims.bs.utils.DataSignatureUtils` | `sign`、`storeSign` | 使用 AES 生成产线和仓库业务签名 |
| `com/pangus/ims/bs/license/FaLicenseClientNumInit.class` | `com.pangus.ims.bs.license.FaLicenseClientNumInit` | `afterPropertiesSet`、`checkAndRepairDataSign` | `SYSTEM_IMS_BS_V5` 中每十分钟检查授权数量和业务签名 |
| `com/pangus/ims/bs/license/FaLicenseClientNumInit$1.class` | `com.pangus.ims.bs.license.FaLicenseClientNumInit$1` | `TimerTask.run` | 调用 `checkAndRepairDataSign` |

`/home/app/ims-bs` 当前运行目录中到底由哪个物理 JAR 承载
`FaLicenseClientNumInit.class`，不能仅凭其他服务的同名 JAR 路径猜测。服务器可用下面的只读命令精确定位：

```bash
for j in /home/app/ims-bs/tomcat/war/webapp/WEB-INF/lib/*.jar; do
  unzip -l "$j" 2>/dev/null |
    grep -q 'com/pangus/ims/bs/license/FaLicenseClientNumInit.class' &&
    echo "$j"
done
```

如果类被直接解压在 `WEB-INF/classes`，再执行：

```bash
find /home/app/ims-bs/tomcat/war/webapp/WEB-INF/classes \
  -path '*/com/pangus/ims/bs/license/FaLicenseClientNumInit.class' \
  -print 2>/dev/null
```

### 1.1.5 配置、证书、License 和 Shiro XML

| 内容 | 服务器位置 |
|---|---|
| 服务实际配置 | `/home/app/<服务名>/tomcat/war/configprod/ims.properties` |
| SaaS 配置 | `/home/app/<服务名>/tomcat/war/configprod/saas.properties` |
| Tomcat 公共加载配置 | `/home/app/<服务名>/tomcat/conf/catalina.properties` |
| 登录过滤器 Spring 配置 | `/home/app/<服务名>/tomcat/war/webapp/WEB-INF/classes/spring-context-shiro-cas.xml` |
| 原启动保护证书 | `/home/app/<服务名>/tomcat/war/webapp/WEB-INF/classes/pangus.cer` |
| 分离后的 License 证书 | `/home/app/<服务名>/tomcat/war/webapp/WEB-INF/classes/pangus-license-v2.cer` |
| IMS License | `/home/app/<服务名>/tomcat/war/webapp/WEB-INF/classes/ims.license` |
| PGPG License | `/home/app/<服务名>/tomcat/war/webapp/WEB-INF/classes/pgpg.license` |

`spring-context-shiro-cas.xml` 中：

```xml
<bean id="loginControlFilter"
      class="com.pangus.common.shiro.filter.LoginControlFilter">
    <property name="licensorName" value="${licensor.name}" />
    <property name="licensorFileName" value="${licensor.file.name}" />
</bean>
```

过滤链只在这些入口直接挂载 `authl`：

```text
/login
/
/index
```

`ims.properties` 由 Tomcat `common.loader` 中的：

```text
${catalina.home}/war/configprod
```

加入公共 Classpath，而不是必须放在 `WEB-INF/classes`。

---

## 1.2 原系统哪些代码执行哪些加密或解密

### 1.2.1 密码基础类：CryptoUtils

位置：

```text
JAR：pgfa-v5.0.20211202.jar
类：com.pangus.fa.util.CryptoUtils
JAR 内：com/pangus/fa/util/CryptoUtils.class
```

精确映射：

| 方法 | 输入密钥格式 | 算法/API | 块大小 | 输出或作用 |
|---|---|---|---|---|
| `genKeyPair()` | 无 | `KeyPairGenerator.getInstance("RSA")`，1024 位 | 不适用 | 生成 RSA 公私钥对 |
| `sign(String, String)` | Base64 PKCS#8 私钥 | `Signature.getInstance("MD5withRSA")` | 不适用 | Base64 签名 |
| `verify(String, String, String)` | Base64 X.509 公钥 | `MD5withRSA` | 不适用 | 验证签名 |
| `encryptByPrivateKey(String, String)` | Base64 PKCS#8 私钥 | `Cipher.getInstance("RSA")`，私钥加密模式 | 明文每块 117 字节 | Base64 密文 |
| `decryptByPublicKey(String, String)` | Base64 X.509 公钥 | `Cipher.getInstance("RSA")`，公钥解密模式 | 密文每块 128 字节 | 恢复字符串 |
| `encryptByPublicKey` / `decryptByPrivateKey` | X.509 公钥 / PKCS#8 私钥 | RSA | 117 / 128 | 类中存在，但当前 License 解码链不用这组方向 |

代码传给 `Cipher` 的 transformation 字符串精确是：

```text
RSA
```

在现场 Java 8 的 SunJCE 中对应兼容的：

```text
RSA/ECB/PKCS1Padding
```

不是 OAEP。1024 位 RSA 加 PKCS#1 v1.5 填充，正好解释：

```text
128 字节模数 - 11 字节填充 = 117 字节最大明文块
```

`CryptoUtils.sign(String, ...)`、`verify(String, ...)` 和 RSA 字符串方法调用的是无参数
`String.getBytes()` / `new String(byte[])`，因此使用 JVM 默认编码。现场 JVM 启动参数已经确认：

```text
-Dfile.encoding=UTF-8
```

所以兼容签发时必须使用 UTF-8。

虽然文件扩展名是 `.cer`，这里的 `pangus.cer` 并不是带主体、签发者和有效期的标准
X.509 证书对象；它实际保存的是：

```text
RSA SubjectPublicKeyInfo（X.509 编码）DER 字节的 Base64 文本
```

对应私钥文本是：

```text
RSA PKCS#8 DER 字节的 Base64 文本
```

### 1.2.2 License 运行时解密类：FaLicenseUtils

位置：

```text
JAR：pgfa-web-v5.0.20211202.jar
类：com.pangus.fa.license.FaLicenseUtils
方法：decodeLicense(String)
```

这个方法只做“公钥解密”，不持有也不调用私钥。

| `decodeLicense` 中的动作 | 实际调用 |
|---|---|
| 读取证书文件名 | `getLicensorFileName()` |
| 读取根公钥 | `CryptoUtils.getFileText(certFile)` |
| 解开整个 License | `CryptoUtils.decryptByPublicKey(license, rootPublicKey)` |
| 解开外层 `key` | `CryptoUtils.decryptByPublicKey(key, rootPublicKey)` |
| 解开 `data` | `CryptoUtils.decryptByPublicKey(data, clientPublicKey)` |
| 解开 `limit` | `CryptoUtils.decryptByPublicKey(limit, clientPublicKey)` |
| 解开 `device` | `CryptoUtils.decryptByPublicKey(device, clientPublicKey)` |

`getLicensorFileName()` 的原代码语义是：

```java
FaImsProperties.getProperty("licensor.file.name", "pangus.cer")
```

因此 License 解码证书可以由 `ims.properties` 改为：

```properties
licensor.file.name=pangus-license-v2.cer
```

### 1.2.3 登录签名验证类：LoginControlFilter

位置：

```text
JAR：pgfa-web-v5.0.20211202.jar
类：com.pangus.common.shiro.filter.LoginControlFilter
方法：isLicenseValid(boolean)
```

它再次用根公钥解开 `LicenseDto.key`，取得客户公钥，然后调用：

```java
CryptoUtils.verify(licensorName, clientPublicKey, sign)
CryptoUtils.verify(partnerCode, clientPublicKey, clientSign)
```

因此：

| 字段 | 签名原文 | 签名私钥 | 运行时验证公钥 |
|---|---|---|---|
| `sign` | `ims.properties` 中逐字符完全一致的 `licensor.name` | 客户私钥 | 外层 `key` 得到的客户公钥 |
| `clientSign` | 当前租户编码，实际为 `IMS` 或 `PGPG` | 客户私钥 | 同一客户公钥 |

### 1.2.4 原 JAR 是否包含完整签发器

位置：

```text
JAR：pgfa-v5.0.20211202.jar
类：com.pangus.fa.util.LicenseUtils
方法：genLicense(LicenseDto)
```

这个方法的实际字节码等价于：

```java
String license = "";
return license;
```

也就是说：

- 原 JAR 有 `CryptoUtils.encryptByPrivateKey(...)` 和 `CryptoUtils.sign(...)` 这些密码原语。
- 原 JAR 有完整运行时解密器和验签器。
- 但已提供的运行 JAR 中没有“逐字段组装并签发 License”的有效实现。

所以后文所述“兼容签发顺序”是根据原解密器、验签器和现有有效 License
唯一反向确定并经原 Java 类验证的流程，不是声称找到了原厂签发工具源码。

### 1.2.5 可兼容原解密器的字段处理方向

| 内容 | 签发端必须执行 | 原系统恢复/验证代码 |
|---|---|---|
| `data` JSON | 客户私钥 RSA 分块处理 | `FaLicenseUtils.decodeLicense` 用客户公钥解密 |
| `limit` JSON | 客户私钥 RSA 分块处理 | 同上 |
| `device` JSON | 客户私钥 RSA 分块处理 | 同上 |
| 客户公钥 Base64，即外层 `key` | 根私钥 RSA 分块处理 | `FaLicenseUtils.decodeLicense` 用根公钥解密 |
| `licensor.name` | 客户私钥做 `MD5withRSA` | `LoginControlFilter` 用客户公钥验证 `sign` |
| `IMS` / `PGPG` | 客户私钥做 `MD5withRSA` | `LoginControlFilter` 用客户公钥验证 `clientSign` |
| 完整外层 JSON | 根私钥 RSA 分块处理 | `FaLicenseUtils.decodeLicense` 用根公钥解密整个文件 |

其中 `date`、`userTotalNum`、`sign` 和 `clientSign` 没有各自再做一次 RSA；
它们位于外层 JSON 内，随完整外层一起受到根层保护。

签发方向：

```mermaid
flowchart TD
    A["data / limit / device JSON"] --> B["客户私钥 RSA"]
    B --> C["外层 data / limit / device 密文"]
    D["客户公钥 Base64"] --> E["根私钥 RSA"]
    E --> F["外层 key 密文"]
    C --> G["组装外层 JSON"]
    F --> G
    G --> H["根私钥 RSA"]
    H --> I["最终 .license"]
```

原系统解密方向：

```mermaid
flowchart TD
    A["最终 .license"] --> B["根公钥解开外层"]
    B --> C["根公钥解开 key"]
    C --> D["取得客户公钥"]
    D --> E["解开 data / limit / device"]
    D --> F["验证 sign / clientSign"]
```

### 1.2.6 PGFA 启动保护使用的 RSA

位置都在：

```text
pgfa-v5.0.20211202.jar
```

| 类 | 执行保护的方法 | 固定读取文件 | 比较内容 | 失败动作 |
|---|---|---|---|---|
| `MapperHelper` | `setProperties(Properties)` | `classpath:pangus.cer` | 解密值是否等于该完整类名的 Java `hashCode()` 十进制字符串 | `System.exit(0)` |
| `OrderByHelper` | `setProperties(Properties)` | `classpath:pangus.cer` | 同上 | `System.exit(0)` |
| `PageHelper` | `setProperties(Properties)` | `classpath:pangus.cer` | 同上 | `System.exit(0)` |

每个类内部字段 `hashCode` 保存的是一段不同的 RSA 密文。运行时调用：

```java
CryptoUtils.decryptByPublicKey(embeddedCiphertext, pangusPublicKey)
```

这里不读取：

```properties
licensor.file.name
```

所以改配置只能切换 License 解密证书，不能切换这三个启动保护类读取的
`classpath:pangus.cer`。这正是双证书方案必须保留原 `pangus.cer` 的源码依据。

### 1.2.7 产线、仓库与资源 DATA_SIGN 使用的 AES

基础实现位置：

```text
JAR：pgfa-v5.0.20211202.jar
类：com.pangus.fa.util.AESUtils
```

原代码调用：

```java
Cipher.getInstance("AES")
```

字符串方法明确使用 UTF-8，并把 AES 密钥和结果做 Base64 编解码。  
在现场 Java 8 SunJCE 中，`"AES"` 通常解析为 `AES/ECB/PKCS5Padding`。

业务调用位置：

| 业务签名 | JAR / 类 / 方法 | 加密原文 |
|---|---|---|
| `BS_PL.DATA_SIGN` | `ims-bs-*.jar` / `DataSignatureUtils.sign(BsPlDto)` | `pangus_<partnerCode>_<plCode>_<isValid>` |
| `BS_STORE.DATA_SIGN` | `ims-bs-*.jar` / `DataSignatureUtils.storeSign(BsStoreDto)` | `pangus_<partnerCode>_<storeCode>_<isValid>` |
| 资源 `DATA_SIGN` | `pgfa-web-v5.0.20211202.jar` / `ResourceDataSignUtils.sign(ResourceDto)` | `pangus_<partnerCode>_<resourceCode>_<productVersion>` |

这三类业务签名使用代码内固定的专用 AES 密钥。密钥值没有必要部署或输入到
License 编辑器；编辑器也不会生成、修改这些数据库字段。

---

## 2. 原始部署状态

原始系统通常配置为：

```properties
license.file.name=ims.license
licensor.name=www.pangus-ims.com
licensor.file.name=pangus.cer
```

原始文件位于：

```text
WEB-INF/classes/pangus.cer
WEB-INF/classes/ims.license
WEB-INF/classes/pgpg.license
```

因此原始部署中，同一个物理文件 `pangus.cer` 同时被两条代码路径使用：

1. PGFA JAR 启动保护固定读取它。
2. License 解码器通过 `licensor.file.name` 读取它。

这只是“原始配置让两个逻辑共用同一个文件”，不代表两个逻辑本身是同一套校验。

---

## 3. 配置文件是怎样被加载的

真实配置不在 `WEB-INF/classes`，而在各服务自己的：

```text
/home/app/<服务名>/tomcat/war/configprod/ims.properties
/home/app/<服务名>/tomcat/war/configprod/saas.properties
```

Tomcat 的 `conf/catalina.properties` 将 `configprod` 加入公共 ClassLoader：

```properties
common.loader="${catalina.base}/lib",
              "${catalina.base}/lib/*.jar",
              "${catalina.home}/lib",
              "${catalina.home}/lib/*.jar",
              "${catalina.home}/war/configprod"
```

所以应用通过 `ResourceBundle` 等方式读取的是 `configprod/ims.properties`。

不同服务有各自的配置，例如：

```text
ims-mes      → host.system.id=SYSTEM_IMS_MES
ims-cust     → host.system.id=SYSTEM_IMS_CUST
ims-bs       → host.system.id=SYSTEM_IMS_BS_V5
ims-wms      → host.system.id=SYSTEM_IMS_WMS
ims-mes-smt  → host.system.id=SYSTEM_IMS_MES_SMT
```

这些服务虽然可能连接同一数据库，但属于不同 JVM、不同 ClassLoader、不同内存缓存。

---

## 4. Tomcat 启动时的 PGFA JAR 保护

### 4.1 证书读取方式

`pgfa-v5.0.20211202.jar` 中的部分核心组件固定读取：

```text
classpath:pangus.cer
```

相关保护路径包括 PageHelper、MapperHelper、OrderByHelper 等组件。

这里的证书文件名不是通过 `licensor.file.name` 动态选择的。

### 4.2 校验方式

JAR 内部保存有使用原私钥处理过的保护密文。

启动时：

1. 从 Classpath 读取 `pangus.cer`。
2. 取得 RSA 公钥。
3. 使用公钥解开 JAR 内置保护值。
4. 比较解密结果是否为预期内容。

如果把原证书替换为另一套公钥：

```text
旧内置密文 + 新公钥
```

会出现 RSA 填充错误，典型异常为：

```text
javax.crypto.BadPaddingException
```

### 4.3 为什么 Java 进程会直接消失

部分保护失败路径会结束 JVM，而不只是抛出一个普通业务异常。

现场表现为：

1. `startup.sh` 显示启动。
2. `mesps` 短时间能看到 Java PID。
3. 数秒或几十秒后 PID 消失。
4. `/var/log/messages` 没有 OOM Killer。
5. `dmesg` 没有 Segfault。
6. 没有 `hs_err_pid` 或 Core Dump。

这不是内存不足，而是应用启动保护主动终止。

### 4.4 原系统结论

原始 `pangus.cer` 与 PGFA JAR 内置保护值绑定。

在不修改 JAR 的前提下：

```text
原 pangus.cer 不能被新证书覆盖。
```

---

## 5. License 加载入口

核心类：

```text
JAR：pgfa-web-v5.0.20211202.jar
JAR 内：com/pangus/fa/license/FaLicenseLoader.class
类：com.pangus.fa.license.FaLicenseLoader
```

主要入口：

```java
getLicense()
getLicense(String partnerCode)
getBaseLicense()
addLicense(...)
```

### 5.1 当前租户

`getLicense()` 先从 `PartnerCodeHolder` 获取当前租户。

- 没有当前租户时，使用基础租户 `ims`。
- 有当前租户时，按该 `partnerCode` 加载。

### 5.2 加载优先级

顺序为：

1. Caffeine 内存缓存。
2. 数据库授权。
3. Classpath 下的 License 文件。
4. IMS 内置默认授权。

可表示为：

```mermaid
flowchart TD
    A["请求 partnerCode"] --> B{"Caffeine 有缓存？"}
    B -->|"有"| C["直接返回缓存对象"]
    B -->|"无"| D{"数据库有有效授权？"}
    D -->|"有"| E["解码 ims_partner_auth.partner_auth"]
    D -->|"无或无效"| F{"Classpath 有匹配 .license？"}
    F -->|"有"| G["读取并解码文件"]
    F -->|"IMS 仍无授权"| H["使用内置默认 License"]
    E --> I["写入 JVM 缓存"]
    G --> I
    H --> I
```

---

## 6. 数据库授权逻辑

数据库表：

```text
ims_partner_auth
```

关键字段：

```text
partner_code
valid_flag
partner_auth
updated_date
```

有效授权通常要求：

```text
partner_code = 当前租户
valid_flag = 'Y'
```

授权正文来自：

```text
partner_auth
```

数据库授权优先于文件授权。

因此：

- 数据库存在有效记录时，替换 `.license` 文件可能没有任何效果。
- 本次现场查询结果为空，所以实际走文件授权。

---

## 7. 文件授权逻辑

数据库没有可用授权时，系统搜索 Classpath 下的：

```text
*.license
```

当前主要文件：

```text
ims.license
pgpg.license
```

系统根据租户编码匹配文件，解码成功后放入缓存。

`ims` 在数据库和文件都不可用时，还有 JAR 内置默认授权作为最终回退。

这个默认授权不是正式续期文件，只是系统保底逻辑。

---

## 8. License 缓存逻辑

`FaLicenseLoader` 使用 Caffeine：

```java
Caffeine.newBuilder()
    .initialCapacity(10)
    .build();
```

当前代码没有配置：

```text
expireAfterWrite
expireAfterAccess
refreshAfterWrite
```

因此可以把它理解为当前 JVM 生命周期内长期缓存。

影响：

1. 只替换服务器文件，运行中的 JVM 仍可能继续使用旧授权。
2. 每个 Tomcat/JVM 都有自己的缓存。
3. 重启 `ims-mes` 不会刷新 `ims-cust`。
4. 重启 `ims-cust` 不会刷新 `ims-bs`。

安全做法是：

```text
停止目标 Tomcat
→ 确认对应 Java PID 消失
→ 替换文件和配置
→ 启动目标 Tomcat
```

---

## 9. 原 License 的两层 RSA 结构

原系统使用两套公钥。

| 层次 | 公钥来源 | 作用 |
|---|---|---|
| 根公钥 | `licensor.file.name` 指定的 CER | 解开整个 License 外层及外层 `key` |
| 客户公钥 | 外层 `key` 解开后得到 | 解开业务字段并验证签名 |

### 9.1 外层字段

外层 JSON 至少包含：

```text
sign
data
limit
date
key
clientSign
userTotalNum
device
```

### 9.2 解密顺序

核心类：

```text
JAR：pgfa-web-v5.0.20211202.jar
JAR 内：com/pangus/fa/license/FaLicenseUtils.class
类：com.pangus.fa.license.FaLicenseUtils
方法：decodeLicense(String)
```

解密过程：

1. 读取 `licensor.file.name` 指定的证书。
2. 得到根公钥。
3. 用根公钥解开整个 `.license` 正文。
4. 得到外层 JSON。
5. 用根公钥解开外层 `key`。
6. 得到客户公钥。
7. 用客户公钥解开 `data`。
8. 用客户公钥解开 `limit`。
9. 如果存在，用客户公钥解开 `device`。
10. 组装 `FaLicense`、`LicenseDto`、`ProductLicenseDto` 和 `DeviceLicenseDto`。

`key` 不是冗余字段，它是第二层客户公钥。

---

## 10. 原系统使用的密码参数

从 Java 代码确认：

```text
RSA 位数：1024
加密明文块：117 字节
解密密文块：128 字节
Cipher：RSA
签名算法：MD5withRSA
```

原实现的正文处理方向是：

```text
私钥处理正文
→ 公钥恢复正文
```

这是旧系统的兼容要求，不代表现代新系统推荐继续采用该设计。

---

## 11. License 内部对象

### 11.1 data

解密后的公共客户数据主要包括：

```text
clientName
clientMac
startDate
endDate
```

其中：

- `clientName` 最终参与租户身份。
- IMS 文件应为 `IMS`。
- PGPG 文件应为 `PGPG`。
- 多个 MAC 使用冒号分隔。

示例：

```text
AA-BB-CC-DD-EE-FF:11-22-33-44-55-66
```

### 11.2 limit

`limit` 解开后是产品授权数组。

每个 `ProductLicenseDto` 主要字段：

```text
productCode
userLimitNum
startDate
endDate
productVersion
clientNum
totalAmount
amountPreGroup
recordPreGroup
productDetailLicenses
```

### 11.3 device

设备授权主要字段：

```text
deviceIds
uncontrolledDeviceBrands
cameraControlMode
controlMode
```

### 11.4 外层非加密业务字段

```text
userTotalNum
date
sign
clientSign
```

`date` 被读取为生成时间信息，但目前看到的登录校验不依赖它判断有效期。

---

## 12. 两类签名

两类签名都使用客户公钥验证。

### 12.1 licensor sign

签名原文：

```text
ims.properties 中精确的 licensor.name
```

当前值：

```text
www.pangus-ims.com
```

验证逻辑：

```java
CryptoUtils.verify(licensorName, clientPublicKey, sign)
```

### 12.2 clientSign

签名原文是租户编码：

```text
IMS
PGPG
```

验证逻辑：

```java
CryptoUtils.verify(partnerCode, clientPublicKey, clientSign)
```

大小写和字符必须完全一致。

---

## 13. 登录授权检查

核心类：

```text
JAR：pgfa-web-v5.0.20211202.jar
JAR 内：com/pangus/common/shiro/filter/LoginControlFilter.class
类：com.pangus.common.shiro.filter.LoginControlFilter
方法：isLicenseValid(boolean)
```

登录时按以下顺序检查：

1. 读取当前租户。
2. 从 `FaLicenseLoader` 取得 License。
3. 判断 License 和 `LicenseDto` 是否存在。
4. 从 License 中取得：
   - `sign`
   - `key`
   - `clientSign`
   - `partnerCode`
5. 用根公钥解开 `key`，取得客户公钥。
6. 获取 License MAC 列表。
7. 获取服务器本机 MAC 列表。
8. 判断至少一个本机 MAC 与 License 匹配。
9. 验证 `licensor.name` 的 `sign`。
10. 验证租户编码的 `clientSign`。
11. 读取全局 `startDate`、`endDate`。
12. 判断当前时间位于有效期内。

任一步失败，登录会返回非法授权或对应校验错误。

---

## 14. 产品字段怎样被业务使用

### 14.1 userTotalNum

`userTotalNum` 是 License 级全局用户总数。

它与每个产品的 `userLimitNum` 是两个字段。

只修改全局值而不修改产品值，授权信息页面仍可能显示产品旧人数。

确认的消费代码：

```text
JAR：ims-sysm-v5.0.7.0-20211218.jar
类：com.pangus.common.sys.service.UserService
调用：FaLicense.getUserTotalNum()
```

### 14.2 userLimitNum

每个产品自己的用户上限。

授权页面的“用户数”通常来自该产品：

```text
userLimitNum
```

确认的消费代码：

```text
JAR：ims-sysm-v5.0.7.0-20211218.jar
类：com.pangus.common.sys.service.RoleSystemService
调用：ProductLicenseDto.getUserLimitNum()
```

### 14.3 clientNum

`clientNum` 的业务意义由产品代码决定。

| 产品 | `clientNum` 的确认用途 |
|---|---|
| `SYSTEM_IMS_MES` | 普通产线数 |
| `SYSTEM_IMS_MES_SMT` | SMT 产线数 |
| `SYSTEM_IMS_WMS` | 仓库数 |
| `SYSTEM_IMS_IOT` | IOT 侧客户端/设备数量 |
| 其他产品 | 由各产品业务代码解释 |

### 14.4 产品日期

全局 `data.startDate/endDate` 用于总体登录有效期。

每个产品又有：

```text
ProductLicenseDto.startDate
ProductLicenseDto.endDate
```

产品授权页面展示的是产品自己的日期。

因此续期时通常需要同时更新：

```text
全局结束时间
全部产品结束时间
```

授权信息页面的后端组装位置：

```text
JAR：ims-sysm-v5.0.7.0-20211218.jar
JAR 内：com/pangus/common/sys/controller/LoginController.class
类：com.pangus.common.sys.controller.LoginController
方法：licenseInfoQuery(...)
URL：POST /licenseInfoQuery
```

---

## 15. 前端保存产线的原系统逻辑

核心类：

```text
JAR：ims-bs-v5.0.7.0-20211218.jar
    或 ims-bs-v5.0.11.0-20220228.jar
JAR 内：com/pangus/ims/bs/service/BsPlService.class
类：com.pangus.ims.bs.service.BsPlService
主要方法：commonValidate(...)、getLineNum(...)、getPlCount(...)
```

保存一条启用产线时：

1. 判断该产线所属阶段类型。
2. 取得当前租户。
3. 读取当前 JVM 的 License。
4. 根据阶段类型选择产品。
5. 读取对应 `clientNum`。
6. 查询当前启用产线数量。
7. 新增时，如果当前数量已达到授权数量，则拒绝保存。
8. 编辑时，如果从禁用改为启用且已经达到上限，则拒绝保存。
9. 校验通过后计算 `BS_PL.DATA_SIGN`。
10. 保存数据。

阶段映射：

```text
phaseType=1 → SYSTEM_IMS_MES.clientNum
phaseType=2 → SYSTEM_IMS_MES_SMT.clientNum
```

前端保存成功说明：

```text
处理该请求的 JVM 当时读取到的授权允许保存。
```

它不能证明其他 JVM 也读取了同一授权。

---

## 16. 前端保存仓库的原系统逻辑

核心类：

```text
JAR：ims-bs-v5.0.7.0-20211218.jar
    或 ims-bs-v5.0.11.0-20220228.jar
JAR 内：com/pangus/ims/bs/service/BsStoreService.class
类：com.pangus.ims.bs.service.BsStoreService
主要方法：validateData(...)、getStoreNum(...)、getStoreCount(...)
```

保存启用仓库时：

1. 取得当前租户。
2. 读取当前 JVM 的 License。
3. 读取：

```text
SYSTEM_IMS_WMS.clientNum
```

4. 查询当前租户已启用仓库数量。
5. 达到上限时拒绝新增或重新启用。
6. 校验通过后计算 `BS_STORE.DATA_SIGN`。
7. 保存仓库。

---

## 17. 产线与仓库 DATA_SIGN

业务数据签名与 License 的 RSA/MD5withRSA 无关。

代码位置：

```text
JAR：ims-bs-v5.0.7.0-20211218.jar
    或 ims-bs-v5.0.11.0-20220228.jar
JAR 内：com/pangus/ims/bs/utils/DataSignatureUtils.class
类：com.pangus.ims.bs.utils.DataSignatureUtils
```

### 17.1 产线签名字段

产线签名原文由以下字段组合：

```text
partnerCode
plCode
isValid
```

### 17.2 仓库签名字段

仓库签名原文由以下字段组合：

```text
partnerCode
storeCode
isValid
```

### 17.3 为什么不能直接 SQL 修改 IS_VALID

如果只执行：

```sql
UPDATE BS_PL SET IS_VALID='Y' ...
```

原 `DATA_SIGN` 仍对应旧状态 `N`。

下一次校验时：

```text
重新计算的 Y 签名 != 数据库中的 N 签名
```

系统会再次判定数据异常。

正确方式是通过业务前端或正式业务接口保存，让系统同时更新状态和签名。

---

## 18. ims-bs 后台定时任务

核心类：

```text
JAR：ims-bs-v5.0.7.0-20211218.jar
    或 ims-bs-v5.0.11.0-20220228.jar
JAR 内：com/pangus/ims/bs/license/FaLicenseClientNumInit.class
类：com.pangus.ims.bs.license.FaLicenseClientNumInit
调度入口：afterPropertiesSet()
执行方法：checkAndRepairDataSign()
```

上传的两个 JAR：

```text
ims-bs-v5.0.7.0-20211218.jar
ims-bs-v5.0.11.0-20220228.jar
```

其中以下类的字节完全一致：

```text
FaLicenseClientNumInit.class
FaLicenseClientNumInit$1.class
DataSignatureUtils.class
```

### 18.1 生效服务

任务只在：

```properties
host.system.id=SYSTEM_IMS_BS_V5
```

时运行。

现场对应：

```text
/home/app/ims-bs
```

### 18.2 调度周期

```text
首次延迟：600000 毫秒
重复周期：600000 毫秒
```

即 JVM 启动十分钟后执行，以后每十分钟执行一次。

“新增一分钟后被禁用”并不代表周期是一分钟，只代表新增发生在下一次定时检查前一分钟。

### 18.3 产线超额处理

任务对每个租户依次检查：

```text
phaseType=1
phaseType=2
```

过程：

1. 读取 License 上限。
2. 统计当前启用数量。
3. 如果实际数量大于上限，计算超出数量。
4. 按 `CREATED_DATE DESC` 排序。
5. 选择最新的超出记录。
6. 设置 `IS_VALID='N'`。

### 18.4 产线签名检查

任务随后扫描全部产线：

1. 重新计算签名。
2. 与 `DATA_SIGN` 比较。
3. 不一致时设置 `IS_VALID='N'`。
4. 按最终状态重新计算并保存签名。

### 18.5 仓库超额处理

任务读取：

```text
SYSTEM_IMS_WMS.clientNum
```

如果启用仓库数量超出上限：

1. 计算超出数量。
2. 按创建时间倒序选择最新仓库。
3. 将超出的仓库设置为 `N`。

### 18.6 仓库签名检查

任务扫描全部仓库：

1. 重新计算 `BS_STORE.DATA_SIGN`。
2. 不一致时将仓库设置为 `N`。
3. 重新保存最终状态的签名。

### 18.7 已发现的原系统风险

仓库超额时用于选择最新仓库的 SQL 没有完整包含 `partner_code` 条件。

如果数据库同时存在多个租户，可能选中其他租户的最新仓库。

这是原 JAR 逻辑风险，不是 License 编辑器产生的问题。

### 18.8 不要与 FaLicenseVersionInit 混淆

另一个名称相近的类位于：

```text
JAR：pgfa-web-v5.0.20211202.jar
JAR 内：com/pangus/fa/license/FaLicenseVersionInit.class
类：com.pangus.fa.license.FaLicenseVersionInit
```

它同样在生产环境每十分钟执行，但只在：

```text
host.system.id=SYSTEM_IMS_SYSM
```

时处理系统资源数据。它调用：

```text
com.pangus.fa.util.ResourceDataSignUtils.sign(...)
com.pangus.fa.util.ResourceDataSignUtils.unsign(...)
```

检查并修复资源 `dataSign` 与 `productVersion`。它不生成 License、不续期、
不检查产线数，也不是本次产线自动禁用的执行者。

---

## 19. 本次产线自动禁用的完整原系统因果链

现场新授权：

```text
SYSTEM_IMS_MES.clientNum=4
SYSTEM_IMS_MES_SMT.clientNum=3
```

前端所在服务已加载新授权，所以新增成功。

但 `ims-bs` 当时仍读取旧授权：

```text
SYSTEM_IMS_MES.clientNum=2
SYSTEM_IMS_MES_SMT.clientNum=2
```

于是：

```mermaid
flowchart TD
    A["前端服务读取新授权 4/3"] --> B["允许保存新产线"]
    B --> C["共享数据库出现 3/3"]
    C --> D["ims-bs 定时任务读取旧授权 2/2"]
    D --> E["禁用最新普通产线和 SMT 产线"]
    E --> F["数据库回到 2/2"]
```

数据库最终恰好回到旧上限，是判断该根因的关键证据。

---

## 20. 原系统逻辑总结

原系统真实运行顺序可以概括为：

```text
Tomcat 启动
→ 原 pangus.cer 通过 PGFA 启动保护
→ 各服务读取自己的 ims.properties
→ LicenseLoader 按缓存/数据库/文件/默认授权加载
→ FaLicenseUtils 执行两层 RSA 解码
→ LoginControlFilter 校验 MAC、双签名和全局日期
→ 各业务 Service 使用产品 userLimitNum/clientNum
→ ims-bs 每十分钟检查产线、仓库上限和 DATA_SIGN
```

分析原系统时必须同时考虑：

```text
证书用途
License 来源
JVM 缓存
租户
host.system.id
业务字段消费
后台任务
DATA_SIGN
```
