package com.jackkd.hooktools.engine

import android.content.Context
import android.content.pm.ApplicationInfo
import com.jackkd.hooktools.model.TargetApp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.util.zip.ZipFile

/** 应用探测结果 */
data class ProbeResult(
    val packageName: String,
    val label: String,
    val arch: String,           // arm64 / arm / x86_64 / x86 / unknown
    val isFlutter: Boolean,
    val isPacked: Boolean,      // 是否加固
    val packerName: String?,    // 加固厂商
    val hasSo: Boolean,
    val soCount: Int,
    val verdict: String,        // 可hook结论
    val verdictLevel: Int       // 0=好 1=中 2=难
)

/**
 * 快速探测目标应用是否可 hook（静态分析 APK，无需运行）
 */
class ProbeEngine(private val ctx: Context) {

    suspend fun probe(app: TargetApp): ProbeResult = withContext(Dispatchers.IO) {
        try {
            val pm = ctx.packageManager
            val appInfo = pm.getApplicationInfo(app.packageName, 0)
            val apkPath = appInfo.sourceDir
            val apk = File(apkPath)

            var arch = "unknown"
            var isFlutter = false
            var hasSo = false
            var soCount = 0
            var isPacked = false
            var packerName: String? = null

            ZipFile(apk).use { zip ->
                val entries = zip.entries().toList()
                val libEntries = entries.filter { it.name.startsWith("lib/") && it.name.endsWith(".so") }
                soCount = libEntries.size
                hasSo = soCount > 0

                // 架构判断
                arch = when {
                    libEntries.any { it.name.contains("/arm64-v8a/") } -> "arm64"
                    libEntries.any { it.name.contains("/x86_64/") } -> "x86_64"
                    libEntries.any { it.name.contains("/armeabi-v7a/") } -> "arm"
                    libEntries.any { it.name.contains("/x86/") } -> "x86"
                    else -> "unknown"
                }

                // Flutter 检测
                isFlutter = libEntries.any {
                    it.name.contains("libflutter.so") || it.name.contains("libapp.so")
                }

                // 加固检测（常见加固特征 so / 文件）
                val packerSignatures = mapOf(
                    "libjiagu.so" to "360加固",
                    "libjiagu_art.so" to "360加固",
                    "libshella-" to "梆梆加固",
                    "libshellx-" to "梆梆加固",
                    "libdexjni.so" to "爱加密",
                    "libDexHelper.so" to "爱加密",
                    "libtreasure.so" to "腾讯加固",
                    "libtup.so" to "腾讯加固",
                    "libbugly.so" to "腾讯Bugly",
                    "libAlipayJNI.so" to "阿里/支付宝",
                    "libm-thincloud.so" to "移动安全"
                )
                for (entry in libEntries) {
                    val name = entry.name.substringAfterLast("/")
                    for ((sig, vendor) in packerSignatures) {
                        if (name.startsWith(sig)) {
                            isPacked = true
                            packerName = vendor
                            break
                        }
                    }
                    if (isPacked) break
                }
            }

            // 结论
            val (verdict, level) = when {
                isPacked -> "需先脱壳（$packerName），hook 难度高" to 2
                isFlutter -> "Flutter 应用，需 blutter 定位 Dart 地址后可 hook" to 1
                arch == "unknown" -> "纯 Java 应用，Frida 可直接 hook ✓" to 0
                else -> "可 hook ✓ (${arch}, ${soCount} 个 so)" to 0
            }

            ProbeResult(
                packageName = app.packageName, label = app.label,
                arch = arch, isFlutter = isFlutter, isPacked = isPacked,
                packerName = packerName, hasSo = hasSo, soCount = soCount,
                verdict = verdict, verdictLevel = level
            )
        } catch (e: Exception) {
            ProbeResult(app.packageName, app.label, "unknown", false, false, null,
                false, 0, "探测失败: ${e.message}", 2)
        }
    }
}
