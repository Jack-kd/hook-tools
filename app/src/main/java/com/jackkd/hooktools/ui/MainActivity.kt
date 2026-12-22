package com.jackkd.hooktools.ui

import android.Manifest
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.content.ClipData
import android.content.ClipboardManager
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.*
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.ui.window.Dialog
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.TextFieldValue
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat
import com.jackkd.hooktools.data.AppManager
import com.jackkd.hooktools.data.ScriptRepository
import com.jackkd.hooktools.engine.FridaEngine
import com.jackkd.hooktools.engine.ProbeEngine
import com.jackkd.hooktools.model.*
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.launch

class MainActivity : ComponentActivity() {
    private lateinit var repo: ScriptRepository
    private lateinit var engine: FridaEngine
    private lateinit var appManager: AppManager
    private lateinit var probeEngine: ProbeEngine
    private val appScope = CoroutineScope(Dispatchers.Main)
    private var onScriptImported: ((String, String) -> Unit)? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        repo = ScriptRepository(this)
        engine = FridaEngine(this)
        appManager = AppManager(this)
        probeEngine = ProbeEngine(this)

        // 通知权限
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            if (ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS)
                != PackageManager.PERMISSION_GRANTED) {
                requestPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }

        setContent {
            MaterialTheme(colorScheme = darkColorScheme()) {
                HookToolsApp(
                    repo = repo, engine = engine, probeEngine = probeEngine,
                    appManager = appManager, scope = appScope,
                    onPickFile = { importFileLauncher.launch(arrayOf("*/*")) },
                    onImportCallback = { cb -> onScriptImported = cb }
                )
            }
        }
    }

    private val requestPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { /* ignore */ }

    private val importFileLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri == null) return@registerForActivityResult
        try {
            val name = contentResolver.query(uri, null, null, null, null)?.use { c ->
                val idx = c.getColumnIndex(android.provider.OpenableColumns.DISPLAY_NAME)
                if (idx >= 0 && c.moveToFirst()) c.getString(idx) else null
            } ?: "导入脚本.js"
            val code = contentResolver.openInputStream(uri)?.use { it.bufferedReader().readText() } ?: ""
            onScriptImported?.invoke(name, code)
        } catch (e: Exception) {
            Toast.makeText(this, "读取文件失败: ${e.message}", Toast.LENGTH_LONG).show()
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun HookToolsApp(
    repo: ScriptRepository,
    engine: FridaEngine,
    probeEngine: ProbeEngine,
    appManager: AppManager,
    scope: CoroutineScope,
    onPickFile: () -> Unit,
    onImportCallback: ((String, String) -> Unit) -> Unit
) {
    val ctx = LocalContext.current
    var scripts by remember { mutableStateOf<List<HookScript>>(repo.load()) }
    var logs by remember { mutableStateOf(listOf<LogEntry>()) }
    var engineReady by remember { mutableStateOf(engine.isEngineReady()) }
    var selectedTab by remember { mutableIntStateOf(0) }
    var showImportDialog by remember { mutableStateOf(false) }
    var clipboardInput by remember { mutableStateOf("") }

    // 收集日志
    LaunchedEffect(Unit) {
        engine.logs.collectLatest { entry ->
            logs = (logs + entry).takeLast(500)
        }
    }

    // 编辑脚本状态
    var editingScript by remember { mutableStateOf<HookScript?>(null) }
    var showEditor by remember { mutableStateOf(false) }

    // 接收文件导入结果：创建脚本并打开编辑器
    LaunchedEffect(Unit) {
        onImportCallback { name, code ->
            val cleanName = name.substringAfterLast('/').removeSuffix(".js").ifBlank { "导入脚本" }
            val s = ScriptRepository.builtinTemplates().first().copy(
                name = cleanName,
                code = code,
                packageTargets = mutableListOf(),
                builtin = false
            )
            scripts = repo.add(s, scripts)
            editingScript = s
            showEditor = true
            Toast.makeText(ctx, "已导入脚本: $cleanName (${code.lines().size} 行)", Toast.LENGTH_LONG).show()
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("HookTools") },
                actions = {
                    IconButton(onClick = { showImportDialog = true }) {
                        Icon(Icons.Default.FileDownload, "导入脚本")
                    }
                    IconButton(onClick = {
                        scripts = repo.add(ScriptRepository.builtinTemplates().first().copy(
                            name = "新脚本", code = "// 在此编写 Frida 脚本\n", builtin = false
                        ), scripts)
                    }) { Icon(Icons.Default.Add, "添加") }
                }
            )
        },
        bottomBar = {
            NavigationBar {
                NavigationBarItem(
                    selected = selectedTab == 0,
                    onClick = { selectedTab = 0 },
                    icon = { Icon(Icons.Default.Code, null) },
                    label = { Text("脚本") }
                )
                NavigationBarItem(
                    selected = selectedTab == 1,
                    onClick = { selectedTab = 1 },
                    icon = { Icon(Icons.Default.Article, null) },
                    label = { Text("日志") }
                )
                NavigationBarItem(
                    selected = selectedTab == 2,
                    onClick = { selectedTab = 2 },
                    icon = { Icon(Icons.Default.Search, null) },
                    label = { Text("探测") }
                )
                NavigationBarItem(
                    selected = selectedTab == 3,
                    onClick = { selectedTab = 3 },
                    icon = { Icon(Icons.Default.Settings, null) },
                    label = { Text("引擎") }
                )
            }
        }
    ) { padding ->
        when (selectedTab) {
            0 -> ScriptsTab(
                scripts = scripts,
                onScriptsChange = { scripts = it },
                onEdit = { s -> editingScript = s; showEditor = true },
                engine = engine,
                appManager = appManager,
                ctx = ctx,
                scope = scope
            )
            1 -> LogsTab(
                logs = logs,
                onClear = { logs = emptyList() },
                onExport = {
                    val text = logs.joinToString("\n") { it.toExportLine() }
                    scope.launch {
                        val r = exportLogs(ctx, text)
                        Toast.makeText(ctx, r, Toast.LENGTH_LONG).show()
                    }
                },
                onCopy = {
                    val text = logs.joinToString("\n") { it.toExportLine() }
                    val cb = ctx.getSystemService(ClipboardManager::class.java)
                    cb.setPrimaryClip(ClipData.newPlainText("HookTools日志", text))
                    Toast.makeText(ctx, "日志已复制，共 ${logs.size} 条，可直接粘贴发送", Toast.LENGTH_LONG).show()
                },
                onDiagnose = {
                    scope.launch { engine.diagnose() }
                }
            )
            2 -> ProbeScreen(appManager, probeEngine, scope)
            3 -> EngineTab(engineReady, { engineReady = it }, engine, ctx, scope)
        }
    }

    if (showImportDialog) {
        ImportScriptDialog(
            clipboardText = clipboardInput,
            onClipboardChange = { clipboardInput = it },
            onPickFile = {
                showImportDialog = false
                onPickFile()
            },
            onImportClipboard = {
                val code = clipboardInput
                val s = ScriptRepository.builtinTemplates().first().copy(
                    name = "粘贴导入_${java.text.SimpleDateFormat("HHmmss").format(java.util.Date())}",
                    code = code,
                    packageTargets = mutableListOf(),
                    builtin = false
                )
                scripts = repo.add(s, scripts)
                editingScript = s
                showEditor = true
                showImportDialog = false
                clipboardInput = ""
                Toast.makeText(ctx, "已从剪贴板导入 (${code.lines().size} 行)", Toast.LENGTH_LONG).show()
            },
            onDismiss = { showImportDialog = false }
        )
    }

    if (showEditor && editingScript != null) {
        ScriptEditorDialog(
            script = editingScript!!,
            apps = appManager.listInstalledApps(),
            onSave = { updated ->
                val idx = scripts.indexOfFirst { it.id == updated.id }
                if (idx >= 0) {
                    val newList = scripts.toMutableList()
                    newList[idx] = updated
                    scripts = newList
                    repo.update(newList)
                }
                showEditor = false
            },
            onDelete = { id ->
                scripts = repo.delete(id, scripts)
                showEditor = false
            },
            onDismiss = { showEditor = false }
        )
    }
}

@Composable
fun ScriptsTab(
    scripts: List<HookScript>,
    onScriptsChange: (List<HookScript>) -> Unit,
    onEdit: (HookScript) -> Unit,
    engine: FridaEngine,
    appManager: AppManager,
    ctx: android.content.Context,
    scope: CoroutineScope
) {
    val toastText = remember { mutableStateOf<String?>(null) }
    LazyColumn(modifier = Modifier.fillMaxSize().padding(8.dp)) {
        items(scripts) { script ->
            Card(
                modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp)
                    .clickable { onEdit(script) },
                colors = CardDefaults.cardColors(
                    containerColor = if (script.enabled) MaterialTheme.colorScheme.surfaceVariant
                                     else MaterialTheme.colorScheme.surface.copy(alpha = 0.5f)
                )
            ) {
                Column(Modifier.padding(12.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(script.name, fontSize = 16.sp, modifier = Modifier.weight(1f))
                        Switch(
                            checked = script.enabled,
                            onCheckedChange = {
                                val newList = scripts.map { if (it.id == script.id) it.copy(enabled = it.enabled.not()) else it }
                                onScriptsChange(newList)
                            }
                        )
                    }
                    Spacer(Modifier.height(4.dp))
                    Text(
                        "模式: ${script.mode} | 目标: ${if (script.packageTargets.isEmpty()) "未绑定" else script.packageTargets.joinToString(", ")}",
                        fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Spacer(Modifier.height(8.dp))
                    Row {
                        Button(onClick = {
                            if (script.packageTargets.isEmpty()) {
                                toastText.value = "请先编辑脚本，绑定目标应用"
                            } else {
                                scope.launch {
                                    var lastMsg = ""
                                    script.packageTargets.forEach { pkg ->
                                        val r = engine.inject(script, pkg)
                                        lastMsg = r.getOrElse { "失败: ${it.message}" }
                                    }
                                    toastText.value = lastMsg
                                }
                            }
                        }, enabled = script.enabled) {
                            Icon(Icons.Default.PlayArrow, null, Modifier.size(18.dp))
                            Spacer(Modifier.width(4.dp)); Text("注入")
                        }
                    }
                }
            }
        }
    }
    toastText.value?.let { msg ->
        LaunchedEffect(msg) {
            Toast.makeText(ctx, msg, Toast.LENGTH_LONG).show()
            toastText.value = null
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ScriptEditorDialog(
    script: HookScript,
    apps: List<TargetApp>,
    onSave: (HookScript) -> Unit,
    onDelete: (String) -> Unit,
    onDismiss: () -> Unit
) {
    var name by remember { mutableStateOf(script.name) }
    var code by remember { mutableStateOf(TextFieldValue(script.code)) }
    var targets by remember { mutableStateOf(script.packageTargets.toMutableList()) }
    var mode by remember { mutableStateOf(script.mode) }
    var search by remember { mutableStateOf("") }

    val filteredApps = apps.filter {
        it.label.contains(search, true) || it.packageName.contains(search, true)
    }.take(100)

    Dialog(onDismissRequest = onDismiss) {
        Surface(
            shape = MaterialTheme.shapes.medium,
            color = MaterialTheme.colorScheme.surface,
            modifier = Modifier.fillMaxWidth().fillMaxHeight(0.9f)
        ) {
            Column(Modifier.padding(16.dp)) {
                Text("编辑脚本", fontSize = 20.sp)
                Spacer(Modifier.height(8.dp))

                OutlinedTextField(
                    value = name, onValueChange = { name = it },
                    label = { Text("脚本名称") },
                    modifier = Modifier.fillMaxWidth(), singleLine = true
                )
                Spacer(Modifier.height(8.dp))

                // 注入模式
                Text("注入模式", fontSize = 14.sp)
                Row {
                    FilterChip(
                        selected = mode == InjectMode.SPAWN,
                        onClick = { mode = InjectMode.SPAWN },
                        label = { Text("Spawn (重启注入)") }
                    )
                    Spacer(Modifier.width(8.dp))
                    FilterChip(
                        selected = mode == InjectMode.ATTACH,
                        onClick = { mode = InjectMode.ATTACH },
                        label = { Text("Attach (附着)") }
                    )
                }
                Spacer(Modifier.height(8.dp))

                // 目标应用
                Text("目标应用 (已选 ${targets.size})", fontSize = 14.sp)
                OutlinedTextField(
                    value = search, onValueChange = { search = it },
                    label = { Text("搜索应用") },
                    modifier = Modifier.fillMaxWidth(), singleLine = true
                )
                Column(Modifier.height(120.dp).verticalScroll(rememberScrollState())) {
                    filteredApps.forEach { app ->
                        val checked = targets.contains(app.packageName)
                        Row(
                            Modifier.fillMaxWidth().clickable {
                                targets = if (checked) {
                                    targets - app.packageName
                                } else {
                                    targets + app.packageName
                                }.toMutableList()
                            }.padding(8.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Checkbox(checked = checked, onCheckedChange = null)
                            Spacer(Modifier.width(8.dp))
                            Column {
                                Text(app.label, fontSize = 14.sp)
                                Text(app.packageName, fontSize = 11.sp,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                        }
                    }
                }
                Spacer(Modifier.height(8.dp))

                // 代码编辑
                Text("脚本代码", fontSize = 14.sp)
                OutlinedTextField(
                    value = code, onValueChange = { code = it },
                    modifier = Modifier.fillMaxWidth().weight(1f),
                    label = { Text("Frida JavaScript") },
                    maxLines = 20
                )
                Spacer(Modifier.height(8.dp))

                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                    TextButton(onClick = { onDelete(script.id) }) {
                        Text("删除", color = MaterialTheme.colorScheme.error)
                    }
                    Row {
                        TextButton(onClick = onDismiss) { Text("取消") }
                        Button(onClick = {
                            onSave(script.copy(
                                name = name, code = code.text,
                                packageTargets = targets, mode = mode
                            ))
                        }) { Text("保存") }
                    }
                }
            }
        }
    }
}

@Composable
fun LogsTab(
    logs: List<LogEntry>,
    onClear: () -> Unit,
    onExport: () -> Unit,
    onCopy: () -> Unit,
    onDiagnose: () -> Unit
) {
    Column(Modifier.fillMaxSize().padding(8.dp)) {
        Text("注入日志 (${logs.size})", fontSize = 18.sp)
        Spacer(Modifier.height(6.dp))
        // 按钮独占一行，避免被日志列表挤掉
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            Button(onClick = onCopy, modifier = Modifier.weight(1f)) {
                Icon(Icons.Default.ContentCopy, null, Modifier.size(16.dp))
                Spacer(Modifier.width(4.dp)); Text("复制", fontSize = 12.sp)
            }
            Button(onClick = onExport, modifier = Modifier.weight(1f)) {
                Icon(Icons.Default.Save, null, Modifier.size(16.dp))
                Spacer(Modifier.width(4.dp)); Text("导出", fontSize = 12.sp)
            }
            Button(onClick = onDiagnose, modifier = Modifier.weight(1f)) {
                Icon(Icons.Default.HealthAndSafety, null, Modifier.size(16.dp))
                Spacer(Modifier.width(4.dp)); Text("诊断", fontSize = 12.sp)
            }
            Button(onClick = onClear, modifier = Modifier.weight(1f)) {
                Icon(Icons.Default.Delete, null, Modifier.size(16.dp))
                Spacer(Modifier.width(4.dp)); Text("清空", fontSize = 12.sp)
            }
        }
        Spacer(Modifier.height(8.dp))
        LazyColumn(Modifier.fillMaxSize()) {
            items(logs.reversed()) { log ->
                val color = when (log.level) {
                    LogEntry.Level.ERROR -> Color(0xFFFF6B6B)
                    LogEntry.Level.OK -> Color(0xFF69DB7C)
                    LogEntry.Level.WARN -> Color(0xFFFFD43B)
                    else -> MaterialTheme.colorScheme.onSurface
                }
                Column(Modifier.fillMaxWidth().padding(vertical = 3.dp)) {
                    Text(
                        "[${log.time}] [${log.level}] ${log.scriptName} → ${log.packageName}",
                        fontSize = 11.sp, color = color
                    )
                    Text(log.message, fontSize = 12.sp, color = color)
                }
                HorizontalDivider(color = MaterialTheme.colorScheme.outline.copy(alpha = 0.2f))
            }
        }
    }
}

/** 导出日志到应用外部文件目录（无需权限），返回提示文本 */
private suspend fun exportLogs(ctx: android.content.Context, text: String): String = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
    try {
        val dir = ctx.getExternalFilesDir(null) ?: ctx.filesDir
        val name = "hooktools_log_${java.text.SimpleDateFormat("yyyyMMdd_HHmmss").format(java.util.Date())}.txt"
        val file = java.io.File(dir, name)
        file.writeText("HookTools 日志导出\n时间: ${java.text.SimpleDateFormat("yyyy-MM-dd HH:mm:ss").format(java.util.Date())}\n\n$text")
        "已导出: ${file.absolutePath}"
    } catch (e: Exception) {
        "导出失败: ${e.message}"
    }
}

@Composable
fun EngineTab(
    engineReady: Boolean,
    onReadyChange: (Boolean) -> Unit,
    engine: FridaEngine,
    ctx: android.content.Context,
    scope: CoroutineScope
) {
    var status by remember { mutableStateOf(if (engineReady) "引擎就绪" else "引擎未启动") }
    var rootStatus by remember { mutableStateOf("未检测") }

    Column(Modifier.fillMaxSize().padding(16.dp)) {
        Text("引擎管理", fontSize = 22.sp)
        Spacer(Modifier.height(16.dp))

        Card(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp)) {
                Text("状态: $status", fontSize = 16.sp)
                Spacer(Modifier.height(4.dp))
                Text("Root: $rootStatus", fontSize = 14.sp)
                Spacer(Modifier.height(4.dp))
                Text("引擎路径: ${ctx.filesDir}/frida-inject", fontSize = 12.sp,
                    color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
        Spacer(Modifier.height(16.dp))

        Button(onClick = {
            scope.launch {
                val r = engine.prepareEngine()
                status = r.getOrElse { "释放失败: ${it.message}" }
                onReadyChange(r.isSuccess)
                Toast.makeText(ctx, status, Toast.LENGTH_SHORT).show()
            }
        }, Modifier.fillMaxWidth()) {
            Text("启动引擎 (释放 frida-inject)")
        }
        Spacer(Modifier.height(8.dp))

        Button(onClick = {
            rootStatus = if (engine.hasRoot()) "已授权 ✓" else "未授权 ✗ (请在 Magisk 授权)"
        }, Modifier.fillMaxWidth()) {
            Text("检测 Root 权限")
        }
        Spacer(Modifier.height(16.dp))

        Text("使用说明", fontSize = 16.sp)
        Text(
            "1. 先点【启动引擎】释放 frida-inject\n" +
            "2. 点【检测 Root】确认 Magisk 已授权本 App\n" +
            "3. 到【脚本】页编辑脚本、绑定目标应用、点注入\n" +
            "4. 成功/失败详情到【日志】页查看",
            fontSize = 13.sp, color = MaterialTheme.colorScheme.onSurfaceVariant
        )
    }
}

@Composable
fun ImportScriptDialog(
    clipboardText: String,
    onClipboardChange: (String) -> Unit,
    onPickFile: () -> Unit,
    onImportClipboard: () -> Unit,
    onDismiss: () -> Unit
) {
    Dialog(onDismissRequest = onDismiss) {
        Surface(shape = MaterialTheme.shapes.medium, color = MaterialTheme.colorScheme.surface,
            modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.padding(20.dp)) {
                Text("导入脚本", fontSize = 20.sp)
                Spacer(Modifier.height(12.dp))
                Button(onClick = onPickFile, Modifier.fillMaxWidth()) {
                    Icon(Icons.Default.FolderOpen, null)
                    Spacer(Modifier.width(8.dp)); Text("从文件导入 (.js / .txt)")
                }
                Spacer(Modifier.height(12.dp))
                Text("或从剪贴板粘贴：", fontSize = 14.sp)
                Spacer(Modifier.height(6.dp))
                OutlinedTextField(
                    value = clipboardText, onValueChange = onClipboardChange,
                    label = { Text("粘贴 Frida JavaScript 代码") },
                    modifier = Modifier.fillMaxWidth().heightIn(min = 120.dp, max = 260.dp),
                    maxLines = 20
                )
                Spacer(Modifier.height(12.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    TextButton(onClick = onDismiss, Modifier.weight(1f)) { Text("取消") }
                    Button(onClick = onImportClipboard, Modifier.weight(1f),
                        enabled = clipboardText.isNotBlank()) { Text("导入粘贴内容") }
                }
            }
        }
    }
}
