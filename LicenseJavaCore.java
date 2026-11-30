//
// Source code recreated from a .class file by IntelliJ IDEA
// (powered by Fernflower decompiler)
//

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.io.ByteArrayOutputStream;
import java.nio.charset.Charset;
import java.nio.file.Files;
import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.Key;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.interfaces.RSAPrivateCrtKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.RSAPublicKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.text.SimpleDateFormat;
import java.util.Base64;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.Map;
import javax.crypto.Cipher;

public final class LicenseJavaCore {
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final Base64.Encoder B64E = Base64.getEncoder();
    private static final Base64.Decoder B64D = Base64.getDecoder();
    private static final int ENCRYPT_BLOCK = 117;
    private static final int DECRYPT_BLOCK = 128;

    private LicenseJavaCore() {
    }

    public static void main(String[] var0) throws Exception {
        if (var0.length < 1) {
            usage();
        }

        if ("generate".equals(var0[0]) && var0.length == 3) {
            generate(Paths.get(var0[1]), Paths.get(var0[2]));
        } else if ("verify".equals(var0[0]) && var0.length >= 4 && var0.length <= 5) {
            verifyCommand(Paths.get(var0[1]), Paths.get(var0[2]), var0[3], var0.length == 5 ? var0[4] : null);
        } else if ("verify-guard".equals(var0[0]) && var0.length == 2) {
            verifyGuard(Paths.get(var0[1]));
        } else {
            usage();
        }
    }

    private static void usage() {
        throw new IllegalArgumentException("Usage: generate <request.json> <output-dir> | verify <cer> <license> <partner> [licensor.name] | verify-guard <pangus.cer>");
    }

    private static void verifyGuard(Path var0) throws Exception {
        PublicKey var1 = publicKey(readCompact(var0));
        String[] var2 = new String[]{"com.pangus.fa.mybatis.mapper.helper.MapperHelper", "com.pangus.fa.mybatis.orderbyhelper.OrderByHelper", "com.pangus.fa.mybatis.pagehelper.PageHelper"};
        String[] var3 = new String[]{"d+7nA5vhFM1rmWfO9o0nUXGBoOIeUcyB1C6tnpuJNznGXC15T/bLHHvTsn/0GXreUNaNZuZQamsQp0RqG7WSsOYURwdStc62/bJJAZbYiY433Wl4PRaYO8pUy5xlgyvsq1ijMK0JwR6naYUsoUDebYRSJG2O3cnkYGzoSOxNdK8=", "IoC9v1pXrYe6mdiF1CrzrLliUQuHPKJYb1ab5Qs7HmzwSw86wDRTNbwHSn1FSIpdk1wrPjTO7GNF6Vr8eEoVbM9dT1tWpzzkSczVURyl8cPM9iLJtwIBMC1mgTCeZnu4w5sCQ/5+aHKDJVcXzeI3O+w3BlmJ4kDtDaTQ+ZIUnUk=", "WczT3pPA3egdMnrVLMH6y2trLf3OjSYkLRFXMKWGWMChkDX8JXx0ktgGAWtZvJcxV6o/iJ84Smo/+9wKA02/EJAGgvzs4vftfB7ZNcSCvH1LKS6R72Ul4ZJx69/wEEdvov21jhf6LCzStEelM5T6G5MnLKLaWbqEJEz2+kP0iq8="};
        Charset var4 = Charset.forName("UTF-8");

        for(int var5 = 0; var5 < var2.length; ++var5) {
            String var6 = String.valueOf(var2[var5].hashCode());
            String var7 = decrypt(var3[var5], var1, var4);
            if (!var6.equals(var7)) {
                fail("PGFA guard mismatch for " + var2[var5]);
            }
        }

        System.out.println("JAVA_PGFA_GUARD_VERIFY_OK checks=" + var2.length);
    }

    private static void generate(Path var0, Path var1) throws Exception {
        JsonNode var2 = JSON.readTree(var0.toFile());
        Charset var3 = Charset.forName(text(var2, "encoding", "UTF-8"));
        String var4 = requiredText(var2, "licensorName");
        PrivateKey var5 = privateKey(requiredText(var2, "rootPrivateKey"));
        PrivateKey var6 = privateKey(requiredText(var2, "clientPrivateKey"));
        PublicKey var7 = publicFromPrivate(var5);
        PublicKey var8 = publicFromPrivate(var6);
        JsonNode var9 = required(var2, "commonData");
        JsonNode var10 = required(var2, "products");
        JsonNode var11 = required(var2, "device");
        int var12 = required(var2, "userTotalNum").asInt();
        if (!var10.isArray() || var10.size() == 0) {
            fail("products must be a non-empty array");
        }

        Files.createDirectories(var1);
        writeAscii(var1.resolve("pangus.cer"), b64(var7.getEncoded()));
        String var13 = (new SimpleDateFormat("yyyy-MM-dd HH:mm:ss")).format(new Date());
        String var14 = sign(var4, var6, var3);
        String var15 = encrypt(b64(var8.getEncoded()), var5, var3);
        String var16 = encrypt(JSON.writeValueAsString(var10), var6, var3);
        String var17 = encrypt(JSON.writeValueAsString(var11), var6, var3);
        LinkedHashMap var18 = new LinkedHashMap();

        for(String var22 : new String[]{"IMS", "PGPG"}) {
            ObjectNode var23 = (ObjectNode)var9.deepCopy();
            var23.put("clientName", var22);
            ObjectNode var24 = JSON.createObjectNode();
            var24.put("sign", var14);
            var24.put("data", encrypt(JSON.writeValueAsString(var23), var6, var3));
            var24.put("limit", var16);
            var24.put("date", var13);
            var24.put("key", var15);
            var24.put("clientSign", sign(var22, var6, var3));
            var24.put("userTotalNum", var12);
            var24.put("device", var17);
            String var25 = encrypt(JSON.writeValueAsString(var24), var5, var3);
            Path var26 = var1.resolve(var22.toLowerCase() + ".license");
            writeAscii(var26, var25);
            var18.put(var22, verify(var7, var25, var22, var4, var3));
        }

        JSON.writerWithDefaultPrettyPrinter().writeValue(var1.resolve("java-verification.json").toFile(), var18);
        System.out.println("JAVA_GENERATE_AND_VERIFY_OK " + var1.toAbsolutePath());
    }

    private static void verifyCommand(Path var0, Path var1, String var2, String var3) throws Exception {
        PublicKey var4 = publicKey(readCompact(var0));
        Map var5 = verify(var4, readCompact(var1), var2, var3, Charset.forName("UTF-8"));
        JSON.writerWithDefaultPrettyPrinter().writeValue(System.out, var5);
        System.out.println();
    }

    private static Map<String, Object> verify(PublicKey var0, String var1, String var2, String var3, Charset var4) throws Exception {
        JsonNode var5 = JSON.readTree(decrypt(var1, var0, var4));
        PublicKey var6 = publicKey(decrypt(requiredText(var5, "key"), var0, var4));
        JsonNode var7 = JSON.readTree(decrypt(requiredText(var5, "data"), var6, var4));
        JsonNode var8 = JSON.readTree(decrypt(requiredText(var5, "limit"), var6, var4));
        JsonNode var9 = JSON.readTree(decrypt(requiredText(var5, "device"), var6, var4));
        String var10 = requiredText(var7, "clientName");
        if (!var2.equals(var10)) {
            fail("partner mismatch: expected " + var2 + ", got " + var10);
        }

        if (!verifySignature(var2, requiredText(var5, "clientSign"), var6, var4)) {
            fail(var2 + " clientSign invalid");
        }

        Boolean var11 = null;
        if (var3 != null && !var3.trim().isEmpty()) {
            var11 = verifySignature(var3, requiredText(var5, "sign"), var6, var4);
            if (!var11) {
                fail("licensor sign invalid");
            }
        }

        LinkedHashMap var12 = new LinkedHashMap();
        var12.put("partner", var10);
        var12.put("outerDecrypt", true);
        var12.put("keyDecrypt", true);
        var12.put("dataDecrypt", true);
        var12.put("limitDecrypt", true);
        var12.put("deviceDecrypt", true);
        var12.put("clientSign", true);
        var12.put("licensorSign", var11);
        var12.put("userTotalNum", required(var5, "userTotalNum").asInt());
        var12.put("productCount", var8.size());
        var12.put("data", var7);
        var12.put("device", var9);
        return var12;
    }

    private static String encrypt(String var0, PrivateKey var1, Charset var2) throws Exception {
        return b64(transform(var0.getBytes(var2), var1, 1, 117));
    }

    private static String decrypt(String var0, PublicKey var1, Charset var2) throws Exception {
        return new String(transform(B64D.decode(compact(var0)), var1, 2, 128), var2);
    }

    private static byte[] transform(byte[] var0, Key var1, int var2, int var3) throws Exception {
        Cipher var4 = Cipher.getInstance("RSA");
        var4.init(var2, var1);
        ByteArrayOutputStream var5 = new ByteArrayOutputStream();

        for(int var6 = 0; var6 < var0.length; var6 += var3) {
            int var7 = Math.min(var3, var0.length - var6);
            byte[] var8 = var4.doFinal(var0, var6, var7);
            var5.write(var8, 0, var8.length);
        }

        return var5.toByteArray();
    }

    private static String sign(String var0, PrivateKey var1, Charset var2) throws Exception {
        Signature var3 = Signature.getInstance("MD5withRSA");
        var3.initSign(var1);
        var3.update(var0.getBytes(var2));
        return b64(var3.sign());
    }

    private static boolean verifySignature(String var0, String var1, PublicKey var2, Charset var3) throws Exception {
        Signature var4 = Signature.getInstance("MD5withRSA");
        var4.initVerify(var2);
        var4.update(var0.getBytes(var3));
        return var4.verify(B64D.decode(compact(var1)));
    }

    private static PrivateKey privateKey(String var0) throws Exception {
        return KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(B64D.decode(compact(var0))));
    }

    private static PublicKey publicKey(String var0) throws Exception {
        return KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(B64D.decode(compact(var0))));
    }

    private static PublicKey publicFromPrivate(PrivateKey var0) throws Exception {
        if (!(var0 instanceof RSAPrivateCrtKey)) {
            fail("private key is not an RSA CRT key");
        }

        RSAPrivateCrtKey var1 = (RSAPrivateCrtKey)var0;
        return KeyFactory.getInstance("RSA").generatePublic(new RSAPublicKeySpec(var1.getModulus(), var1.getPublicExponent()));
    }

    private static JsonNode required(JsonNode var0, String var1) {
        JsonNode var2 = var0.get(var1);
        if (var2 == null || var2.isNull()) {
            fail("missing field: " + var1);
        }

        return var2;
    }

    private static String requiredText(JsonNode var0, String var1) {
        String var2 = required(var0, var1).asText();
        if (var2 == null || var2.trim().isEmpty()) {
            fail("empty field: " + var1);
        }

        return var2;
    }

    private static String text(JsonNode var0, String var1, String var2) {
        JsonNode var3 = var0.get(var1);
        return var3 != null && !var3.isNull() ? var3.asText() : var2;
    }

    private static String compact(String var0) {
        return var0.replaceAll("\\s+", "");
    }

    private static String b64(byte[] var0) {
        return B64E.encodeToString(var0);
    }

    private static String readCompact(Path var0) throws Exception {
        return compact(new String(Files.readAllBytes(var0), "US-ASCII"));
    }

    private static void writeAscii(Path var0, String var1) throws Exception {
        Files.write(var0, var1.getBytes("US-ASCII"), new OpenOption[0]);
    }

    private static void fail(String var0) {
        throw new IllegalArgumentException(var0);
    }
}
