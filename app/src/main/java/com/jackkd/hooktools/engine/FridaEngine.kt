package com.jackkd.hooktools.engine

import android.content.Context
import com.jackkd.hooktools.model.HookScript
import com.jackkd.hooktools.model.InjectMode
import com.jackkd.hooktools.model.LogEntry
import com.jackkd.hooktools.model.LogSource
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.GlobalScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.withContext
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.text.SimpleDateFormat
import java.util.Date

/**
 * Frida 注入引擎（全链路日志版）
 *
 * 解决的核心问题：frida-inject -e 模式下 stdout 不回传脚本 console.log，
 * 导致"注入成功但看不到脚本内部发生了什么"。
 *
 * 方案：注入时自动在用户脚本前拼一段【探针头】，它：
 *  1. 重定向 console.log → 统一 trace 文件（/sdcard/Download/hooktools_trace.log）
 *  2. 自动记录目标 App 的每一步：进程信息、模块加载、SSL/HTTP 明文、
 *     VIP/金币/解锁响应全文、hook 命中细节
 *  3. 软件侧后台实时 tail 该 trace 文件，按 [软件]/[脚本]/[目标] 分类转成日志条目
 *
 * 二进制 patch 说明(2026-12-19)：frida-inject 的 save_terminal_config() 只容忍 ENOTTY(25)，
 * Android bionic 下 /dev/null 返回 EINVAL(22)。构建时把 "cmp w0,#0x19" patch 为
 * "cmp x0,x0"(恒相等)，任何 errno 都被容忍。
 */
class FridaEngine(private val ctx: Context) {

    private val _logs = MutableSharedFlow<LogEntry>(extraBufferCapacity = 2048)
    val logs: SharedFlow<LogEntry> = _logs

    private val injectBin: File get() = File(ctx.filesDir, "frida-inject")
    private val scriptsDir: File get() = File(ctx.filesDir, "scripts").apply { mkdirs() }
    private val df = SimpleDateFormat("HH:mm:ss.SSS")
    val traceFile: File get() = File("/sdcard/Download/hooktools_trace.log")

    fun isEngineReady(): Boolean = injectBin.exists()

    /** 从 assets 释放 frida-inject 到内部目录 */
    fun prepareEngine(assetName: String = "frida-inject"): Result<String> = runCatching {
        ctx.assets.open(assetName).use { input ->
            injectBin.outputStream().use { output -> input.copyTo(output) }
        }
        injectBin.setExecutable(true)
        "引擎就绪: ${injectBin.absolutePath} (${injectBin.length() / 1024 / 1024}MB)"
    }

    fun hasRoot(): Boolean = runCatching {
        val p = Runtime.getRuntime().exec(arrayOf("su", "-c", "id"))
        val out = p.inputStream.bufferedReader().readText()
        p.waitFor()
        out.contains("uid=0")
    }.getOrDefault(false)

    private suspend fun emit(
        script: String, pkg: String, level: LogEntry.Level, msg: String,
        source: LogSource = LogSource.SOFTWARE
    ) {
        _logs.emit(LogEntry(
            scriptName = script, packageName = pkg, level = level,
            message = msg, time = df.format(Date()), source = source
        ))
    }

    /** 探针式环境诊断 */
    suspend fun diagnose(scriptName: String = "系统诊断"): String = withContext(Dispatchers.IO) {
        val sb = StringBuilder()
        fun sh(cmd: String): String = runCatching {
            val p = Runtime.getRuntime().exec(arrayOf("su", "-c", cmd))
            val o = p.inputStream.bufferedReader().readText().trim()
            val e = p.errorStream.bufferedReader().readText().trim()
            p.waitFor()
            if (o.isNotEmpty()) o else "stderr: $e"
        }.getOrDefault("执行失败")

        emit(scriptName, "—", LogEntry.Level.INFO, "========== 环境诊断开始 ==========")
        val lines = listOf(
            "引擎路径" to injectBin.absolutePath,
            "引擎存在" to injectBin.exists().toString(),
            "引擎大小" to "${injectBin.length()} bytes",
            "引擎可执行" to injectBin.canExecute().toString(),
            "su 路径" to sh("command -v su"),
            "whoami" to sh("id"),
            "内核" to sh("uname -a"),
            "ABI" to android.os.Build.CPU_ABI,
            "SDK" to android.os.Build.VERSION.SDK_INT.toString(),
            "frida版本" to sh("${injectBin.absolutePath} --version 2>&1"),
            "trace文件" to traceFile.absolutePath
        )
        for ((k, v) in lines) {
            val line = "$k: $v"
            sb.appendLine(line)
            emit(scriptName, "—", LogEntry.Level.INFO, line)
        }
        emit(scriptName, "—", LogEntry.Level.INFO, "========== 环境诊断结束 ==========")
        sb.toString()
    }

    /**
     * 通用探针头：自动注入到每个用户脚本前面。
     * 行格式： <SOURCE>| <LEVEL>| <message>
     * 软件侧 tail 时按 SOURCE 分类。
     */
    private fun probeHeader(pkg: String): String = """
// ===== HookTools 自动探针头（记录目标App每一步）=====
(function(){
  var TRACE = '${traceFile.absolutePath}';
  try { new File(TRACE, 'wb').write(''); } catch(e) {}
  function W(src, lvl, msg){
    try {
      var f = new File(TRACE, 'ab');
      f.write(src + '|' + lvl + '|' + String(msg).replace(/\r?\n/g,' ') + '\n');
      f.close();
    } catch(e){}
  }
  // 重定向 console.log -> 脚本日志
  var _origLog = console.log;
  console.log = function(){
    var a = [];
    for (var i=0;i<arguments.length;i++) a.push(String(arguments[i]));
    var s = a.join(' ');
    W('SCRIPT', 'INFO', s);
    try { _origLog(s); } catch(e){}
  };
  W('TARGET','INFO','进程启动 PID=' + Process.id + ' arch=' + Process.arch + ' 目标=' + '$pkg');

  var HOOK_SUMMARY = [];
  function safeStr(p, n){
    try { return p.readUtf8String(Math.min(n, 600)); } catch(e){ return '<不可读>'; }
  }
  var seenAddr = {}, sslCount = 0;
  setTimeout(function(){
    var mods = Process.enumerateModules();
    W('TARGET','INFO','模块加载完成 共 ' + mods.length + ' 个');
    mods.forEach(function(m){
      if (/libapp\.so|libflutter\.so|libssl|libcrypto|boringssl/i.test(m.name))
        W('TARGET','INFO','关键模块: ' + m.name + ' @' + m.base + ' size=' + m.size);
      var a = null;
      try { a = Module.findExportByName(m.name, 'SSL_read'); } catch(e){}
      if (a && !seenAddr[a.toString()]){
        seenAddr[a.toString()] = true;
        sslCount++;
        var tag = m.name;
        W('TARGET','INFO','发现SSL_read #' + sslCount + ' @ ' + tag + '!' + a);
        try {
          Interceptor.attach(a, {
            onEnter: function(args){ this.buf = args[1]; this.tag = tag; },
            onLeave: function(rv){
              var n = rv.toInt32();
              if (n > 2 && n < 4194304){
                var s = safeStr(this.buf, n);
                if (/is_vip|vip_level|vip_expired|is_unlocked|can_buy|coin|gold|balance|episode|auth_status|expired_str/.test(s)){
                  W('TARGET','OK','[VIP响应] ' + tag + ' len=' + n + ' | ' + s.substring(0,500));
                } else if (/^\s*[\{\[]/.test(s) && HOOK_SUMMARY.length < 30){
                  HOOK_SUMMARY.push(s.substring(0,200));
                  W('TARGET','INFO','[JSON响应] ' + tag + ' len=' + n + ' | ' + s.substring(0,200));
                }
              }
            }
          });
        } catch(e){ W('TARGET','ERROR','SSL_read attach失败 ' + tag + ': ' + e); }
      }
    });
    W('TARGET','INFO','SSL_read 共hook ' + sslCount + ' 处');

    // libc recv 兜底（明文HTTP）
    var recv = Module.findExportByName('libc.so','recv');
    if (recv){
      try {
        Interceptor.attach(recv, {
          onEnter: function(args){ this.buf = args[1]; },
          onLeave: function(rv){
            var n = rv.toInt32();
            if (n > 20 && n < 65536){
              var s = safeStr(this.buf, n);
              if (/is_vip|is_unlocked|coin|balance|episode/.test(s))
                W('TARGET','OK','[明文VIP响应] len=' + n + ' | ' + s.substring(0,500));
            }
          }
        });
        W('TARGET','INFO','libc.recv 监控已装');
      } catch(e){}
    }
  }, 1200);
})();
// ===== 探针头结束，以下为用户脚本 =====
""".trimIndent()

    /** 实时 tail trace 文件，把探针头/用户脚本输出按来源转成日志 */
    private suspend fun tailTrace(
        script: HookScript, pkg: String, stopSignal: () -> Boolean
    ) = withContext(Dispatchers.IO) {
        var offset = 0L
        val deadline = System.currentTimeMillis() + 90000L // 最多跟 90 秒
        while (!stopSignal() && System.currentTimeMillis() < deadline) {
            try {
                if (traceFile.exists()) {
                    val len = traceFile.length()
                    if (len < offset) offset = 0 // 文件被重写
                    if (len > offset) {
                        val bytes = traceFile.readBytes()
                        val start = offset.toInt().coerceAtMost(bytes.size)
                        val chunk = String(bytes, start, bytes.size - start)
                        offset = len
                        chunk.lines().filter { it.isNotBlank() }.forEach { line ->
                            val parts = line.split("|", limit = 3)
                            if (parts.size == 3) {
                                val src = when (parts[0]) {
                                    "SCRIPT" -> LogSource.SCRIPT
                                    "TARGET" -> LogSource.TARGET
                                    else -> LogSource.SOFTWARE
                                }
                                val lvl = when (parts[1]) {
                                    "OK" -> LogEntry.Level.OK
                                    "ERROR" -> LogEntry.Level.ERROR
                                    "WARN" -> LogEntry.Level.WARN
                                    else -> LogEntry.Level.INFO
                                }
                                emit(script.name, pkg, lvl, parts[2], src)
                            } else {
                                emit(script.name, pkg, LogEntry.Level.INFO, line, LogSource.SCRIPT)
                            }
                        }
                    }
                }
            } catch (e: Exception) { /* 忽略瞬时读失败 */ }
            kotlinx.coroutines.delay(250)
        }
    }

    /**
     * 注入脚本（自动拼探针头 + 实时日志分流）
     */
    suspend fun inject(script: HookScript, packageName: String): Result<String> = withContext(Dispatchers.IO) {
        runCatching {
            if (!isEngineReady()) throw IllegalStateException("引擎未就绪，请先点【启动引擎】")
            if (!hasRoot()) throw IllegalStateException("未获取 root 权限，请在 Magisk 中授权本 App")

            // 合成脚本 = 探针头 + 用户脚本
            val fullCode = probeHeader(packageName) + "\n" + script.effectiveCode()
            val scriptFile = File(scriptsDir, "${script.id}.js")
            scriptFile.writeText(fullCode)

            val targetArg = when (script.mode) {
                InjectMode.SPAWN -> "-f '$packageName'"
                InjectMode.ATTACH -> {
                    val pid = runCatching {
                        val p = Runtime.getRuntime().exec(arrayOf("su", "-c", "pidof $packageName"))
                        val o = p.inputStream.bufferedReader().readText().trim()
                        p.waitFor()
                        o.split(Regex("\\s+")).firstOrNull()?.takeIf { it.all(Char::isDigit) }
                    }.getOrNull()
                    if (pid == null) {
                        emit(script.name, packageName, LogEntry.Level.ERROR,
                            "未找到运行中的进程！请先手动打开【$packageName】，再点注入。")
                        throw IllegalStateException("目标应用未运行，请先打开应用")
                    }
                    emit(script.name, packageName, LogEntry.Level.INFO, "目标 PID: $pid")
                    "-p $pid"
                }
            }
            val injectCmd = "${injectBin.absolutePath} $targetArg -s '${scriptFile.absolutePath}' -e"
            val debugLog = File(ctx.filesDir, "inject_debug.log")
            if (debugLog.exists()) debugLog.delete()
            val cmd = "setenforce 0 2>/dev/null; FRIDA_DEBUG=* $injectCmd > ${debugLog.absolutePath} 2>&1"

            emit(script.name, packageName, LogEntry.Level.INFO, "========== 注入诊断 ==========")
            emit(script.name, packageName, LogEntry.Level.INFO, "目标应用: $packageName")
            emit(script.name, packageName, LogEntry.Level.INFO, "注入模式: ${script.mode}")
            emit(script.name, packageName, LogEntry.Level.INFO, "脚本名称: ${script.name}")
            emit(script.name, packageName, LogEntry.Level.INFO,
                "脚本文件: ${scriptFile.absolutePath} (${scriptFile.length()} bytes, 含自动探针头)")
            emit(script.name, packageName, LogEntry.Level.INFO, "trace文件: ${traceFile.absolutePath}")
            val engineVer = runCatching {
                val p = Runtime.getRuntime().exec(arrayOf(injectBin.absolutePath, "--version"))
                p.inputStream.bufferedReader().readText().trim().takeLast(20)
            }.getOrDefault("?")
            emit(script.name, packageName, LogEntry.Level.INFO, "引擎版本: $engineVer (期望 17.23.1)")
            emit(script.name, packageName, LogEntry.Level.INFO, "执行命令: $cmd")
            emit(script.name, packageName, LogEntry.Level.INFO, "引擎已patch: tcgetattr EINVAL 恒容忍")
            val selinuxBefore = runCatching {
                val p = Runtime.getRuntime().exec(arrayOf("su", "-c", "getenforce"))
                p.inputStream.bufferedReader().readText().trim()
            }.getOrDefault("?")
            emit(script.name, packageName, LogEntry.Level.INFO, "SELinux(注入前): $selinuxBefore")

            // 启动后台 tail（注入期间持续收集目标App事件）
            var running = true
            val tailJob = kotlinx.coroutines.GlobalScope.launch { tailTrace(script, packageName) { !running } }

            val process = Runtime.getRuntime().exec(arrayOf("su", "-c", cmd))
            val output = StringBuilder()
            var line: String?
            val reader = BufferedReader(InputStreamReader(process.inputStream))
            while (reader.readLine().also { line = it } != null) {
                val text = line ?: continue
                output.appendLine(text)
                emit(script.name, packageName, levelOf(text), text, LogSource.SOFTWARE)
            }
            val exitCode = process.waitFor()
            emit(script.name, packageName, LogEntry.Level.INFO, "========== 注入结束 ==========")
            emit(script.name, packageName, LogEntry.Level.INFO, "退出码: $exitCode")

            if (debugLog.exists()) {
                val dbg = debugLog.readText()
                dbg.lines()
                    .filter { it.contains("error", true) || it.contains("fail", true) ||
                        it.contains("agent", true) || it.contains("memfd", true) ||
                        it.contains("dlopen", true) || it.contains("ptrace", true) }
                    .takeLast(40)
                    .forEach { emit(script.name, packageName, LogEntry.Level.INFO, "DBG| $it", LogSource.SOFTWARE) }
            }

            if (exitCode != 0) {
                val detail = output.toString().ifEmpty { "(无输出)" }
                emit(script.name, packageName, LogEntry.Level.ERROR, "注入失败 (exit=$exitCode)\n$detail")
                running = false; tailJob.cancel()
                throw RuntimeException("注入失败 exit=$exitCode: ${output.toString().take(200)}")
            }
            val ok = "注入成功: $packageName [${script.mode}] —— 正在持续记录目标App事件(90秒)"
            emit(script.name, packageName, LogEntry.Level.OK, ok)
            // 不取消 tailJob，让它在后台继续记录 90 秒目标App每一步
            ok
        }
    }

    private fun levelOf(text: String): LogEntry.Level = when {
        text.contains("error", true) || text.contains("failed", true) -> LogEntry.Level.ERROR
        text.contains("warning", true) -> LogEntry.Level.WARN
        else -> LogEntry.Level.INFO
    }
}
