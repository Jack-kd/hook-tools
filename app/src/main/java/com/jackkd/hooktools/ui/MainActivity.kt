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
    private lateinit var engineManager: com.jackkd.hooktools.engine.EngineManager
    private val appScope = CoroutineScope(Dispatchers.Main)
    private var onScriptImported: ((String, String) -> Unit)? = null
    private var onEngineFilePicked: ((android.net.Uri) -> Unit)? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        repo = ScriptRepository(this)
        engine = FridaEngine(this)
        appManager = AppManager(this)
        probeEngine = ProbeEngine(this)
        engineManager = com.jackkd.hooktools.engine.EngineManager(this)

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
                    engineManager = engineManager,
                    appManager = appManager, scope = appScope,
                    onPickFile = {
                        val pick = android.content.Intent(android.content.Intent.ACTION_GET_CONTENT).apply {
                            type = "*/*"
                            addCategory(android.content.Intent.CATEGORY_OPENABLE)
                            putExtra(android.content.Intent.EXTRA_TITLE, "选择 Frida JS 脚本")
                        }
                        importFileLauncher.launch(
                            android.content.Intent.createChooser(pick, "选择脚本文件")
                        )
                    },
                    onImportCallback = { cb -> onScriptImported = cb },
                    onPickEngineFile = {
                        val pick = android.content.Intent(android.content.Intent.ACTION_GET_CONTENT).apply {
                            type = "*/*"
                            addCategory(android.content.Intent.CATEGORY_OPENABLE)
                            putExtra(android.content.Intent.EXTRA_TITLE, "选择 frida-inject 引擎文件")
                        }
                        pickEngineLauncher.launch(
                            android.content.Intent.createChooser(pick, "选择引擎文件 (可用任意文件管理器)")
                        )
                    },
                    onEngineFileCallback = { cb -> onEngineFilePicked = cb }
                )
            }
        }
    }

    private val requestPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { /* ignore */ }

    // 用 ACTION_GET_CONTENT 而非 OPEN_DOCUMENT：让系统文件、MT管理器、ZArchiver 等
    // 所有具备选文件能力的 App 都出现在选择列表中
    private val pickEngineLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { res ->
        val uri = res.data?.data
        if (uri != null) {
            runCatching {
                contentResolver.takePersistableUriPermission(
                    uri, android.content.Intent.FLAG_GRANT_READ_URI_PERMISSION
                )
            }
            onEngineFilePicked?.invoke(uri)
        }
    }

    private val importFileLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { res ->
        val uri = res.data?.data
        if (uri == null) return@registerForActivityResult
        runCatching {
            contentResolver.takePersistableUriPermission(
                uri, android.content.Intent.FLAG_GRANT_READ_URI_PERMISSION
            )
        }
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
    engineManager: com.jackkd.hooktools.engine.EngineManager,
    appManager: AppManager,
    scope: CoroutineScope,
    onPickFile: () -> Unit,
    onImportCallback: ((String, String) -> Unit) -> Unit,
    onPickEngineFile: () -> Unit,
    onEngineFileCallback: ((android.net.Uri) -> Unit) -> Unit
) {
    val ctx = LocalContext.current
    var scripts by remember { mutableStateOf<List<HookScript>>(repo.load()) }
    var logs by remember { mutableStateOf(listOf<LogEntry>()) }
    var engineReady by remember { mutableStateOf(engineManager.isReady()) }
    var selectedTab by remember { mutableIntStateOf(0) }

    // 收集日志
    LaunchedEffect(Unit) {
        engine.logs.collectLatest { entry ->
            logs = (logs + entry).takeLast(500)
        }
    }

    // 编辑脚本状态
    var editingScript by remember { mutableStateOf<HookScript?>(null) }
    var showEditor by remember { mutableStateOf(false) }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("HookTools") },
                actions = {
                    IconButton(onClick = {
                        scripts = repo.add(ScriptRepository.builtinTemplates().first().copy(
                            name = "新脚本", code = "// 在此编写 Frida 脚本\n",
                            packageTargets = mutableListOf(), builtin = false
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
        Box(Modifier.fillMaxSize().padding(padding)) {
        when (selectedTab) {
            0 -> ScriptsTab(
                scripts = scripts,
                onScriptsChange = { scripts = it },
                onEdit = { s -> editingScript = s; showEditor = true },
                onDelete = { id ->
                    scripts = repo.delete(id, scripts)
                    Toast.makeText(ctx, "已删除脚本", Toast.LENGTH_SHORT).show()
                },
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
                },
                ctx = ctx,
                scope = scope
            )
            2 -> ProbeScreen(appManager, probeEngine, scope)
            3 -> EngineTab(engineManager, engine, ctx, scope,
                onPickEngineFile = onPickEngineFile,
                onEngineFileCallback = onEngineFileCallback,
                onReadyChange = { engineReady = it })
        }
        }
    }

    if (showEditor && editingScript != null) {
        ScriptEditorDialog(
            script = editingScript!!,
            apps = appManager.listInstalledApps(),
            onPickImportFile = onPickFile,
            onImportCallback = onImportCallback,
            ctx = ctx,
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
    onDelete: (String) -> Unit,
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
                        "模式: ${script.mode} | 目标: ${if (script.packageTargets.isEmpty()) "未绑定" else script.packageTargets.joinToString(", ")}" +
                            if (script.useSnippets) " | 片段: ${script.snippets.count { it.enabled }}/${script.snippets.size}" else "",
                        fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Spacer(Modifier.height(8.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalAlignment = Alignment.CenterVertically) {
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
                        OutlinedButton(onClick = { onDelete(script.id) }) {
                            Icon(Icons.Default.Delete, null, Modifier.size(16.dp))
                            Spacer(Modifier.width(4.dp)); Text("删除")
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
    onPickImportFile: () -> Unit,
    onImportCallback: ((String, String) -> Unit) -> Unit,
    ctx: android.content.Context,
    onSave: (HookScript) -> Unit,
    onDelete: (String) -> Unit,
    onDismiss: () -> Unit
) {
    var name by remember { mutableStateOf(script.name) }
    var code by remember { mutableStateOf(TextFieldValue(script.code)) }
    var targets by remember { mutableStateOf(script.packageTargets.toMutableList()) }
    var mode by remember { mutableStateOf(script.mode) }
    var search by remember { mutableStateOf("") }
    var showPasteDialog by remember { mutableStateOf(false) }
    var pasteText by remember { mutableStateOf("") }

    // 脚本列表模式状态
    var useList by remember { mutableStateOf(script.useSnippets) }
    var snippets by remember { mutableStateOf(script.snippets.toMutableList()) }
    var editingSnippetId by remember { mutableStateOf<String?>(null) }
    var snippetCode by remember { mutableStateOf(TextFieldValue("")) }

    fun addImportedSnippet(importedName: String, importedCode: String) {
        if (importedCode.length > 4000 || useList) {
            // 长脚本：加入片段列表，绝不塞进输入框
            val sn = Snippet(name = importedName, code = importedCode, enabled = true)
            snippets = (snippets + sn).toMutableList()
            useList = true
            editingSnippetId = null
            Toast.makeText(ctx, "已加入片段列表: $importedName (${importedCode.lines().size} 行)，点击「编辑」查看代码", Toast.LENGTH_LONG).show()
        } else {
            code = TextFieldValue(importedCode)
            Toast.makeText(ctx, "已导入 ${importedCode.lines().size} 行代码", Toast.LENGTH_LONG).show()
        }
    }

    // 接收文件选择器读到的代码
    LaunchedEffect(Unit) {
        onImportCallback { importedName, importedCode ->
            addImportedSnippet(importedName, importedCode)
        }
    }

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

                // 代码模式切换 + 导入按钮
                Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                    FilterChip(
                        selected = !useList,
                        onClick = { useList = false },
                        label = { Text("单输入框", fontSize = 12.sp) }
                    )
                    Spacer(Modifier.width(6.dp))
                    FilterChip(
                        selected = useList,
                        onClick = { useList = true },
                        label = { Text("脚本列表 (${snippets.size})", fontSize = 12.sp) }
                    )
                    Spacer(Modifier.weight(1f))
                    TextButton(onClick = onPickImportFile) {
                        Icon(Icons.Default.FolderOpen, null, Modifier.size(16.dp))
                        Spacer(Modifier.width(4.dp)); Text("导入文件", fontSize = 12.sp)
                    }
                    TextButton(onClick = { showPasteDialog = true }) {
                        Icon(Icons.Default.ContentPaste, null, Modifier.size(16.dp))
                        Spacer(Modifier.width(4.dp)); Text("粘贴", fontSize = 12.sp)
                    }
                }
                Spacer(Modifier.height(6.dp))

                if (!useList) {
                    // 单输入框模式（原有方式）
                    OutlinedTextField(
                        value = code, onValueChange = { code = it },
                        modifier = Modifier.fillMaxWidth().weight(1f),
                        label = { Text("Frida JavaScript") },
                        maxLines = 20
                    )
                } else {
                    // 脚本列表模式：片段开关 + 编辑按钮
                    Text("已导入脚本片段（开关控制注入时是否启用）", fontSize = 12.sp,
                        color = MaterialTheme.colorScheme.onSurfaceVariant)
                    Column(Modifier.fillMaxWidth().weight(1f).verticalScroll(rememberScrollState())) {
                        if (snippets.isEmpty()) {
                            Text("暂无片段，点上方「导入文件」或「粘贴」添加",
                                fontSize = 13.sp, color = MaterialTheme.colorScheme.onSurfaceVariant,
                                modifier = Modifier.padding(8.dp))
                        }
                        snippets.forEach { sn ->
                            Card(
                                Modifier.fillMaxWidth().padding(vertical = 3.dp),
                                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
                            ) {
                                Row(Modifier.fillMaxWidth().padding(horizontal = 8.dp, vertical = 4.dp),
                                    verticalAlignment = Alignment.CenterVertically) {
                                    Switch(
                                        checked = sn.enabled,
                                        onCheckedChange = { v ->
                                            snippets = snippets.map {
                                                if (it.id == sn.id) it.copy(enabled = v) else it
                                            }.toMutableList()
                                        }
                                    )
                                    Column(Modifier.weight(1f)) {
                                        Text(sn.name, fontSize = 13.sp, maxLines = 1)
                                        Text("${sn.code.lines().size} 行 · ${sn.code.length} 字符",
                                            fontSize = 11.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                    }
                                    TextButton(onClick = {
                                        editingSnippetId = sn.id
                                        snippetCode = TextFieldValue(sn.code)
                                    }) { Text("编辑", fontSize = 12.sp) }
                                    IconButton(onClick = {
                                        snippets = snippets.filter { it.id != sn.id }.toMutableList()
                                        if (editingSnippetId == sn.id) editingSnippetId = null
                                    }) { Icon(Icons.Default.Delete, "删除片段", Modifier.size(16.dp)) }
                                }
                            }
                        }
                        // 编辑某个片段的代码框（只显示当前片段，不加载全部）
                        val cur = snippets.find { it.id == editingSnippetId }
                        if (cur != null) {
                            Spacer(Modifier.height(8.dp))
                            Text("编辑片段: ${cur.name}", fontSize = 13.sp)
                            OutlinedTextField(
                                value = snippetCode, onValueChange = { snippetCode = it },
                                modifier = Modifier.fillMaxWidth().height(180.dp),
                                label = { Text("片段代码") }, maxLines = 15
                            )
                            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                                TextButton(onClick = { editingSnippetId = null }) { Text("收起") }
                                Button(onClick = {
                                    snippets = snippets.map {
                                        if (it.id == cur.id) it.copy(code = snippetCode.text) else it
                                    }.toMutableList()
                                    editingSnippetId = null
                                    Toast.makeText(ctx, "片段已更新", Toast.LENGTH_SHORT).show()
                                }) { Text("应用到片段") }
                            }
                        }
                    }
                }
                Spacer(Modifier.height(8.dp))

                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                    TextButton(onClick = { onDelete(script.id) }) {
                        Text("删除", color = MaterialTheme.colorScheme.error)
                    }
                    Row {
                        TextButton(onClick = onDismiss) { Text("取消") }
                        Button(onClick = {
                            onSave(script.copy(
                                name = name,
                                code = if (useList) "" else code.text,
                                packageTargets = targets, mode = mode,
                                snippets = snippets, useSnippets = useList
                            ))
                        }) { Text("保存") }
                    }
                }
            }
        }
    }

    if (showPasteDialog) {
        Dialog(onDismissRequest = { showPasteDialog = false }) {
            Surface(shape = MaterialTheme.shapes.medium, color = MaterialTheme.colorScheme.surface,
                modifier = Modifier.fillMaxWidth()) {
                Column(Modifier.padding(16.dp)) {
                    Text("粘贴脚本代码", fontSize = 18.sp)
                    Spacer(Modifier.height(8.dp))
                    OutlinedTextField(
                        value = pasteText, onValueChange = { pasteText = it },
                        label = { Text("Frida JavaScript") },
                        modifier = Modifier.fillMaxWidth().heightIn(min = 140.dp, max = 280.dp),
                        maxLines = 20
                    )
                    Spacer(Modifier.height(8.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        TextButton(onClick = { showPasteDialog = false }, Modifier.weight(1f)) { Text("取消") }
                        Button(onClick = {
                            val txt = pasteText
                            showPasteDialog = false
                            pasteText = ""
                            addImportedSnippet("粘贴片段_${java.text.SimpleDateFormat("HHmmss").format(java.util.Date())}", txt)
                        }, Modifier.weight(1f), enabled = pasteText.isNotBlank()) { Text("导入") }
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
    onDiagnose: () -> Unit,
    ctx: android.content.Context,
    scope: CoroutineScope
) {
    // 按包名分组（曾经注入过的软件）
    var selectedPkg by remember { mutableStateOf<String?>(null) }
    var sourceFilter by remember { mutableStateOf<LogSource?>(null) }

    val pkgGroups = remember(logs) {
        logs.groupBy { it.packageName }
            .mapValues { (_, list) -> list }
            .toList()
            .sortedByDescending { (_, list) -> list.maxOfOrNull { it.id } ?: 0L }
    }

    if (selectedPkg == null) {
        // ===== 第一级：注入过的软件卡片 =====
        Column(Modifier.fillMaxSize().padding(8.dp)) {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                Text("注入过的软件 (${pkgGroups.size})", fontSize = 18.sp, modifier = Modifier.weight(1f))
                OutlinedButton(onClick = onDiagnose,
                    contentPadding = PaddingValues(horizontal = 8.dp, vertical = 4.dp)) { Text("诊断", fontSize = 12.sp) }
                OutlinedButton(onClick = onClear,
                    contentPadding = PaddingValues(horizontal = 8.dp, vertical = 4.dp)) { Text("清空", fontSize = 12.sp) }
            }
            Spacer(Modifier.height(8.dp))
            if (pkgGroups.isEmpty()) {
                Text("还没有日志。先去【脚本】页注入一次，这里会出现目标软件卡片。", fontSize = 13.sp,
                    color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.6f))
            }
            LazyColumn(Modifier.fillMaxSize(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                items(pkgGroups) { (pkg, entries) ->
                    val errs = entries.count { it.level == LogEntry.Level.ERROR }
                    val oks = entries.count { it.level == LogEntry.Level.OK }
                    val last = entries.maxOfOrNull { it.id } ?: 0L
                    val lastTime = entries.maxByOrNull { it.id }?.time ?: ""
                    val targetCnt = entries.count { it.source == LogSource.TARGET }
                    val scriptCnt = entries.count { it.source == LogSource.SCRIPT }
                    Card(
                        modifier = Modifier.fillMaxWidth().clickable { selectedPkg = pkg },
                        colors = CardDefaults.cardColors(
                            containerColor = if (errs > 0) Color(0xFF3A2020) else MaterialTheme.colorScheme.surfaceVariant
                        )
                    ) {
                        Column(Modifier.fillMaxWidth().padding(12.dp)) {
                            Text(pkg, fontSize = 16.sp, color = if (errs > 0) Color(0xFFFF8A8A) else MaterialTheme.colorScheme.onSurface)
                            Spacer(Modifier.height(4.dp))
                            Text(
                                "日志 ${entries.size} 条 · 目标 $targetCnt · 脚本 $scriptCnt · 成功 $oks · 错误 $errs",
                                fontSize = 12.sp
                            )
                            Text("最近: $lastTime", fontSize = 11.sp,
                                color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.6f))
                        }
                    }
                }
            }
        }
    } else {
        // ===== 第二级：该软件的详细日志 =====
        val allForPkg = logs.filter { it.packageName == selectedPkg }
        val shown = if (sourceFilter == null) allForPkg else allForPkg.filter { it.source == sourceFilter }
        Column(Modifier.fillMaxSize().padding(8.dp)) {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                TextButton(onClick = { selectedPkg = null; sourceFilter = null },
                    contentPadding = PaddingValues(horizontal = 6.dp, vertical = 4.dp)) { Text("← 返回", fontSize = 13.sp) }
                Text("$selectedPkg (${shown.size}/${allForPkg.size})", fontSize = 15.sp,
                    modifier = Modifier.weight(1f))
            }
            Spacer(Modifier.height(4.dp))
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                FilterChip(selected = sourceFilter == null, onClick = { sourceFilter = null },
                    label = { Text("全部", fontSize = 12.sp) })
                for (s in LogSource.values()) {
                    FilterChip(selected = sourceFilter == s, onClick = { sourceFilter = s },
                        label = { Text(s.name.lowercase().replaceFirstChar { it.uppercase() }, fontSize = 12.sp) })
                }
            }
            Spacer(Modifier.height(4.dp))
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                OutlinedButton(onClick = {
                    val text = shown.joinToString("\n") { it.toExportLine() }
                    val cb = ctx.getSystemService(ClipboardManager::class.java)
                    cb.setPrimaryClip(ClipData.newPlainText("HookTools日志", text))
                    Toast.makeText(ctx, "已复制 ${shown.size} 条", Toast.LENGTH_LONG).show()
                }, modifier = Modifier.weight(1f),
                    contentPadding = PaddingValues(horizontal = 4.dp, vertical = 6.dp)) { Text("复制", fontSize = 13.sp) }
                OutlinedButton(onClick = {
                    val text = shown.joinToString("\n") { it.toExportLine() }
                    scope.launch {
                        val r = exportLogs(ctx, text)
                        Toast.makeText(ctx, r, Toast.LENGTH_LONG).show()
                    }
                }, modifier = Modifier.weight(1f),
                    contentPadding = PaddingValues(horizontal = 4.dp, vertical = 6.dp)) { Text("导出", fontSize = 13.sp) }
            }
            Spacer(Modifier.height(8.dp))
            LazyColumn(Modifier.fillMaxSize()) {
                items(shown.reversed()) { log ->
                    val color = when (log.level) {
                        LogEntry.Level.ERROR -> Color(0xFFFF6B6B)
                        LogEntry.Level.OK -> Color(0xFF69DB7C)
                        LogEntry.Level.WARN -> Color(0xFFFFD43B)
                        else -> MaterialTheme.colorScheme.onSurface
                    }
                    Column(Modifier.fillMaxWidth().padding(vertical = 3.dp)) {
                        Text(
                            "[${log.time}] [${log.sourceTag}][${log.level}] ${log.scriptName}",
                            fontSize = 11.sp, color = color
                        )
                        Text(log.message, fontSize = 12.sp, color = color)
                    }
                    HorizontalDivider(color = MaterialTheme.colorScheme.outline.copy(alpha = 0.2f))
                }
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

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun EngineTab(
    engineManager: com.jackkd.hooktools.engine.EngineManager,
    engine: FridaEngine,
    ctx: android.content.Context,
    scope: CoroutineScope,
    onPickEngineFile: () -> Unit,
    onEngineFileCallback: ((android.net.Uri) -> Unit) -> Unit,
    onReadyChange: (Boolean) -> Unit
) {
    var ready by remember { mutableStateOf(engineManager.isReady()) }
    var version by remember { mutableStateOf(if (ready) engineManager.engineVersion() else "未安装") }
    var rootStatus by remember { mutableStateOf("未检测") }
    var verInput by remember { mutableStateOf("17.23.1") }
    var busy by remember { mutableStateOf(false) }
    var progress by remember { mutableStateOf(com.jackkd.hooktools.engine.EngineManager.Progress()) }
    var notes by remember { mutableStateOf(listOf<String>()) }
    var showPicker by remember { mutableStateOf(false) }
    var candidates by remember { mutableStateOf(listOf<String>()) }

    LaunchedEffect(Unit) {
        onEngineFileCallback { uri ->
            scope.launch {
                busy = true
                notes = emptyList()
                progress = com.jackkd.hooktools.engine.EngineManager.Progress(text = "正在读取引擎文件...")
                val r = engineManager.importFromFile(uri) { t ->
                    progress = progress.copy(text = t)
                }
                busy = false
                notes = r.detail
                ready = engineManager.isReady()
                version = if (ready) engineManager.engineVersion() else "未安装"
                onReadyChange(ready)
                Toast.makeText(ctx, r.message, Toast.LENGTH_LONG).show()
            }
        }
    }

    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp)) {
        Text("引擎管理", fontSize = 22.sp)
        Spacer(Modifier.height(12.dp))

        // 当前状态卡
        Card(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(14.dp)) {
                Text("状态: ${if (ready) "已就绪 ✓" else "未安装引擎"}", fontSize = 16.sp,
                    color = if (ready) Color(0xFF69DB7C) else Color(0xFFFFD43B))
                Spacer(Modifier.height(4.dp))
                Text("当前版本: $version", fontSize = 14.sp)
                Text("Root: $rootStatus", fontSize = 14.sp)
                Text("引擎路径: ${ctx.filesDir}/frida-inject", fontSize = 11.sp,
                    color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
        Spacer(Modifier.height(12.dp))

        Button(onClick = {
            rootStatus = if (engine.hasRoot()) "已授权 ✓" else "未授权 ✗ (请在 Magisk 授权)"
        }, Modifier.fillMaxWidth()) { Text("检测 Root 权限") }
        Spacer(Modifier.height(16.dp))

        // ===== 来源 1：导入本地引擎 =====
        Text("方式一：导入本地引擎", fontSize = 16.sp)
        Text("内置选择器直接读取 /sdcard（无需系统文件 App），自动解压并 patch", fontSize = 12.sp,
            color = MaterialTheme.colorScheme.onSurfaceVariant)
        Spacer(Modifier.height(6.dp))
        Button(onClick = {
            scope.launch {
                busy = true
                candidates = emptyList()
                progress = com.jackkd.hooktools.engine.EngineManager.Progress(text = "正在扫描 /sdcard 引擎文件...")
                candidates = engineManager.listEngineCandidates()
                busy = false
                showPicker = true
                if (candidates.isEmpty())
                    Toast.makeText(ctx, "未找到引擎文件，可用下方系统选择器或云端下载", Toast.LENGTH_LONG).show()
            }
        }, Modifier.fillMaxWidth(), enabled = !busy) {
            Icon(Icons.Default.FolderOpen, null)
            Spacer(Modifier.width(8.dp)); Text("从手机存储选择引擎（内置）")
        }
        Spacer(Modifier.height(6.dp))
        OutlinedButton(onClick = onPickEngineFile, Modifier.fillMaxWidth(), enabled = !busy) {
            Text("备用：调用系统/第三方文件选择器", fontSize = 12.sp)
        }
        Spacer(Modifier.height(16.dp))

        // ===== 来源 2：云端镜像加速下载 =====
        Text("方式二：云端下载（镜像测速选路）", fontSize = 16.sp)
        Spacer(Modifier.height(6.dp))
        OutlinedTextField(
            value = verInput, onValueChange = { verInput = it },
            label = { Text("Frida 版本 (如 17.23.1 / 16.1.0 / 15.2.2)") },
            modifier = Modifier.fillMaxWidth(), singleLine = true, enabled = !busy
        )
        Spacer(Modifier.height(8.dp))
        Button(onClick = {
            busy = true
            notes = emptyList()
            progress = com.jackkd.hooktools.engine.EngineManager.Progress(text = "启动镜像测速...", phase = "probing")
            scope.launch {
                val r = engineManager.downloadFromCloud(verInput) { p -> progress = p }
                busy = false
                notes = r.detail
                ready = engineManager.isReady()
                version = if (ready) engineManager.engineVersion() else "未安装"
                onReadyChange(ready)
                Toast.makeText(ctx, r.message, Toast.LENGTH_LONG).show()
            }
        }, Modifier.fillMaxWidth(), enabled = !busy) {
            Icon(Icons.Default.CloudDownload, null)
            Spacer(Modifier.width(8.dp)); Text(if (busy) "下载中..." else "测速并下载引擎")
        }
        Spacer(Modifier.height(10.dp))

        // ===== 速度 / 进度 UI =====
        if (busy || progress.text.isNotEmpty()) {
            Card(Modifier.fillMaxWidth(), colors = CardDefaults.cardColors(
                containerColor = MaterialTheme.colorScheme.surfaceVariant)) {
                Column(Modifier.padding(12.dp)) {
                    Text(progress.text, fontSize = 13.sp)
                    if (progress.phase == "probing" && progress.lines.isNotEmpty()) {
                        Spacer(Modifier.height(8.dp))
                        val maxSpd = progress.lines.maxOfOrNull { it.kbPerSec.coerceAtLeast(0.0) } ?: 1.0
                        progress.lines.sortedByDescending { it.kbPerSec }.forEach { ln ->
                            Row(Modifier.fillMaxWidth().padding(vertical = 2.dp),
                                verticalAlignment = Alignment.CenterVertically) {
                                Text(ln.label, fontSize = 11.sp, modifier = Modifier.weight(1f), maxLines = 1)
                                Text(if (ln.ok) String.format("%.0f KB/s", ln.kbPerSec) else "不可用",
                                    fontSize = 11.sp,
                                    color = if (ln.ok) Color(0xFF69DB7C) else Color(0xFFFF8A8A))
                            }
                            LinearProgressIndicator(
                                progress = { (ln.kbPerSec.coerceAtLeast(0.0) / maxOf(maxSpd, 1.0)).toFloat() },
                                modifier = Modifier.fillMaxWidth().height(4.dp),
                                color = if (ln.ok) Color(0xFF69DB7C) else Color(0xFFFF8A8A)
                            )
                        }
                    }
                    if (progress.phase == "downloading" || progress.phase == "extracting") {
                        Spacer(Modifier.height(8.dp))
                        LinearProgressIndicator(
                            progress = { progress.percent / 100f },
                            modifier = Modifier.fillMaxWidth().height(8.dp)
                        )
                        Spacer(Modifier.height(4.dp))
                        Row(Modifier.fillMaxWidth()) {
                            Text("${progress.percent}%", fontSize = 12.sp, modifier = Modifier.weight(1f))
                            if (progress.speedKBps > 0)
                                Text(String.format("%.0f KB/s", progress.speedKBps), fontSize = 12.sp)
                        }
                    }
                }
            }
            Spacer(Modifier.height(8.dp))
        }

        // ===== 线路/诊断明细 =====
        if (notes.isNotEmpty()) {
            Text("线路与处理明细:", fontSize = 13.sp)
            Column(Modifier.fillMaxWidth().verticalScroll(rememberScrollState())) {
                notes.forEach { Text("• $it", fontSize = 11.sp,
                    color = MaterialTheme.colorScheme.onSurfaceVariant) }
            }
            Spacer(Modifier.height(12.dp))
        }

        Text("使用说明", fontSize = 15.sp)
        Text(
            "1. 本 App 不内置引擎，先用上面任一方式安装 frida-inject\n" +
            "2. 点【检测 Root】确认 Magisk 已授权本 App\n" +
            "3. 到【脚本】页编辑脚本、绑定目标应用、点注入\n" +
            "4. 云端下载自动并行测速 8 条线路选最快，下载后自动解压+patch tcgetattr",
            fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant
        )
    }

    if (showPicker) {
        Dialog(onDismissRequest = { showPicker = false }) {
            Surface(shape = MaterialTheme.shapes.medium, color = MaterialTheme.colorScheme.surface,
                modifier = Modifier.fillMaxWidth().fillMaxHeight(0.8f)) {
                Column(Modifier.padding(16.dp)) {
                    Text("选择引擎文件", fontSize = 18.sp)
                    Text("扫描 /sdcard 下的 frida-inject / .xz 文件", fontSize = 12.sp,
                        color = MaterialTheme.colorScheme.onSurfaceVariant)
                    Spacer(Modifier.height(8.dp))
                    LazyColumn(Modifier.fillMaxSize().weight(1f)) {
                        items(candidates) { path ->
                            Card(Modifier.fillMaxWidth().padding(vertical = 3.dp)
                                .clickable {
                                    showPicker = false
                                    scope.launch {
                                        busy = true
                                        notes = emptyList()
                                        progress = com.jackkd.hooktools.engine.EngineManager.Progress(text = "正在导入: $path")
                                        val r = engineManager.importFromPath(path) { t ->
                                            progress = progress.copy(text = t)
                                        }
                                        busy = false
                                        notes = r.detail
                                        ready = engineManager.isReady()
                                        version = if (ready) engineManager.engineVersion() else "未安装"
                                        onReadyChange(ready)
                                        Toast.makeText(ctx, r.message, Toast.LENGTH_LONG).show()
                                    }
                                },
                                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)) {
                                Column(Modifier.padding(10.dp)) {
                                    Text(path.substringAfterLast('/'), fontSize = 14.sp)
                                    Text(path, fontSize = 10.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                }
                            }
                        }
                    }
                    Spacer(Modifier.height(8.dp))
                    TextButton(onClick = { showPicker = false }, Modifier.fillMaxWidth()) { Text("关闭") }
                }
            }
        }
    }
}
