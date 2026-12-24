package com.jackkd.hooktools.model

import java.util.UUID

/** 注入模式 */
enum class InjectMode { SPAWN, ATTACH }

/** 脚本片段：一个 Hook 脚本可包含多个片段，每个独立启用/停用/编辑 */
data class Snippet(
    val id: String = UUID.randomUUID().toString(),
    var name: String,
    var code: String,
    var enabled: Boolean = true
)

/** 一个 Hook 脚本 */
data class HookScript(
    val id: String = UUID.randomUUID().toString(),
    var name: String,
    var code: String,
    var packageTargets: MutableList<String> = mutableListOf(),
    var enabled: Boolean = true,
    var mode: InjectMode = InjectMode.ATTACH,
    var builtin: Boolean = false,
    var snippets: MutableList<Snippet> = mutableListOf(),
    /** 是否使用片段列表模式（长脚本/导入脚本用 true，单输入框用 false） */
    var useSnippets: Boolean = false
) {
    /** 注入时实际使用的代码：片段模式拼接所有启用片段，否则用 code */
    fun effectiveCode(): String =
        if (useSnippets && snippets.isNotEmpty())
            snippets.filter { it.enabled }.joinToString("\n;\n") { it.code }
        else code
}

/** 日志来源分类：软件=HookTools自身；脚本=Frida脚本输出；目标=目标App运行时事件 */
enum class LogSource { SOFTWARE, SCRIPT, TARGET }

/** 一条日志 */
data class LogEntry(
    val id: Long = System.currentTimeMillis(),
    val scriptName: String,
    val packageName: String,
    val level: Level,
    val message: String,
    val time: String,
    val source: LogSource = LogSource.SOFTWARE
) {
    enum class Level { INFO, OK, ERROR, WARN }

    val sourceTag: String get() = when (source) {
        LogSource.SOFTWARE -> "软件"
        LogSource.SCRIPT -> "脚本"
        LogSource.TARGET -> "目标"
    }

    fun toExportLine(): String = "[$time] [$sourceTag][$level] $scriptName -> $packageName | $message"
}

/** 目标应用 */
data class TargetApp(
    val label: String,
    val packageName: String
)
