package com.jackkd.hooktools.data

import android.content.Context
import com.google.gson.Gson
import com.google.gson.reflect.TypeToken
import com.jackkd.hooktools.model.HookScript
import com.jackkd.hooktools.model.InjectMode
import java.io.File

class ScriptRepository(private val ctx: Context) {
    private val gson = Gson()
    private val file: File get() = File(ctx.filesDir, "scripts.json")

    fun load(): MutableList<HookScript> {
        val stored = try {
            if (file.exists()) {
                val type = object : TypeToken<MutableList<HookScript>>() {}.type
                gson.fromJson<MutableList<HookScript>>(file.readText(), type) ?: mutableListOf()
            } else mutableListOf()
        } catch (e: Exception) { mutableListOf() }

        // 首次启动注入内置模板
        if (stored.none { it.builtin }) {
            stored.addAll(builtinTemplates())
            save(stored)
        }
        return stored
    }

    fun save(list: List<HookScript>) {
        file.writeText(gson.toJson(list))
    }

    fun add(script: HookScript, list: List<HookScript>): MutableList<HookScript> {
        val newList = list.toMutableList(); newList.add(script); save(newList); return newList
    }

    fun delete(id: String, list: List<HookScript>): MutableList<HookScript> {
        val newList = list.toMutableList(); newList.removeAll { it.id == id }; save(newList); return newList
    }

    fun update(list: MutableList<HookScript>) { save(list) }

    companion object {
        fun builtinTemplates(): List<HookScript> = listOf(
            HookScript(
                name = "【通用】Java层方法Hook模板",
                code = """// 通用 Java 层 Hook 模板
// 修改目标类名与方法名即可使用
Java.perform(function () {
    var TargetClass = Java.use("com.example.TargetClass");
    TargetClass.targetMethod.implementation = function (arg) {
        console.log("[Hook] targetMethod called, arg=" + arg);
        var ret = this.targetMethod(arg);
        console.log("[Hook] ret=" + ret);
        return ret;  // 可改为返回值实现破解
    };
    console.log("[Hook] Java层Hook已安装");
});
""".trimIndent(),
                builtin = true
            ),
            HookScript(
                name = "【Flutter】Dart层探测模板",
                code = """// Flutter/Dart AOT 层 Hook 模板
// 需先用 blutter 定位函数地址，填入 addr
var libapp = Process.findModuleByName("libapp.so");
if (libapp) {
    var addr = 0x00000000; // TODO: 填 blutter 定位的地址
    Interceptor.attach(libapp.base.add(addr), {
        onEnter: function (args) {
            console.log("[DartHook] onEnter");
        },
        onLeave: function (retval) {
            console.log("[DartHook] retval=" + retval);
        }
    });
    console.log("[DartHook] installed @ " + libapp.base.add(addr));
} else {
    console.log("[DartHook] libapp.so not found");
}
""".trimIndent(),
                builtin = true
            ),
            HookScript(
                name = "【证书】SSL Pinning 绕过",
                code = """// SSL Pinning 绕过（Java层 OkHttp/TrustManager）
var DOLLAR = String.fromCharCode(36);
Java.perform(function () {
    try {
        var X509TrustManager = Java.use("javax.net.ssl.X509TrustManager");
        var SSLContext = Java.use("javax.net.ssl.SSLContext");
        var TM = Java.registerClass({
            name: "com.hook.TrustManager",
            implements: [X509TrustManager],
            methods: {
                checkClientTrusted: function () {},
                checkServerTrusted: function () {},
                getAcceptedIssuers: function () { return []; }
            }
        });
        SSLContext.init.overload("[Ljavax.net.ssl.TrustManager;", "java.security.SecureRandom")
            .implementation = function (tms, sr) {
                this.init.call(this, [TM[DOLLAR + "new"]()], sr);
            };
        console.log("[SSL] TrustManager bypassed");
    } catch (e) { console.log("[SSL] " + e); }

    try {
        var CP = Java.use("okhttp3.CertificatePinner");
        CP.check.overload("java.lang.String", "java.util.List").implementation = function () {};
        console.log("[SSL] CertificatePinner bypassed");
    } catch (e) {}
});
""".trimIndent(),
                builtin = true
            )
        )
    }
}
