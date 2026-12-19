package com.jackkd.hooktools.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.jackkd.hooktools.data.AppManager
import com.jackkd.hooktools.engine.ProbeEngine
import com.jackkd.hooktools.engine.ProbeResult
import com.jackkd.hooktools.model.TargetApp
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.launch

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ProbeScreen(
    appManager: AppManager,
    probeEngine: ProbeEngine,
    scope: CoroutineScope
) {
    var search by remember { mutableStateOf("") }
    var results by remember { mutableStateOf<Map<String, ProbeResult>>(emptyMap()) }
    var probing by remember { mutableStateOf(false) }
    var probeTargets by remember { mutableStateOf<Set<String>>(emptySet()) }

    val apps = remember { appManager.listInstalledApps() }
    val filtered = apps.filter {
        it.label.contains(search, true) || it.packageName.contains(search, true)
    }

    Column(Modifier.fillMaxSize().padding(8.dp)) {
        Text("快速探测目标应用", fontSize = 20.sp)
        Text("勾选应用后探测其架构/类型/加固情况，判断能否 hook", fontSize = 12.sp,
            color = MaterialTheme.colorScheme.onSurfaceVariant)
        Spacer(Modifier.height(8.dp))

        OutlinedTextField(
            value = search, onValueChange = { search = it },
            label = { Text("搜索应用") },
            modifier = Modifier.fillMaxWidth(), singleLine = true,
            leadingIcon = { Icon(Icons.Default.Search, null) }
        )
        Spacer(Modifier.height(8.dp))

        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(onClick = {
                probeTargets = filtered.map { it.packageName }.toSet()
            }, Modifier.weight(1f)) {
                Text("全选当前列表")
            }
            Button(onClick = {
                if (probeTargets.isEmpty()) return@Button
                probing = true
                scope.launch {
                    val newResults = mutableMapOf<String, ProbeResult>()
                    probeTargets.forEach { pkg ->
                        val app = apps.first { it.packageName == pkg }
                        newResults[pkg] = probeEngine.probe(app)
                    }
                    results = results + newResults
                    probing = false
                }
            }, Modifier.weight(1f), enabled = !probing && probeTargets.isNotEmpty()) {
                if (probing) CircularProgressIndicator(Modifier.size(18.dp))
                else Text("探测 (${probeTargets.size})")
            }
        }
        Spacer(Modifier.height(8.dp))

        LazyColumn(Modifier.fillMaxSize()) {
            items(filtered) { app ->
                val result = results[app.packageName]
                Card(
                    Modifier.fillMaxWidth().padding(vertical = 3.dp)
                        .clickable {
                            probeTargets = if (app.packageName in probeTargets)
                                probeTargets - app.packageName
                            else probeTargets + app.packageName
                        },
                    colors = CardDefaults.cardColors(
                        containerColor = if (app.packageName in probeTargets)
                            MaterialTheme.colorScheme.primaryContainer
                        else MaterialTheme.colorScheme.surfaceVariant
                    )
                ) {
                    Column(Modifier.padding(10.dp)) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Text(app.label, fontSize = 14.sp, modifier = Modifier.weight(1f))
                            if (app.packageName in probeTargets) {
                                Text("✓已选", fontSize = 11.sp, color = MaterialTheme.colorScheme.primary)
                            }
                        }
                        Text(app.packageName, fontSize = 10.sp,
                            color = MaterialTheme.colorScheme.onSurfaceVariant)
                        if (result != null) {
                            Spacer(Modifier.height(6.dp))
                            val verdictColor = when (result.verdictLevel) {
                                0 -> Color(0xFF69DB7C)
                                1 -> Color(0xFFFFD43B)
                                else -> Color(0xFFFF6B6B)
                            }
                            Text("架构: ${result.arch} | Flutter: ${if (result.isFlutter) "是" else "否"} | " +
                                 "加固: ${result.packerName ?: "无"} | so: ${result.soCount}",
                                fontSize = 11.sp)
                            Text(result.verdict, fontSize = 12.sp, color = verdictColor)
                        }
                    }
                }
            }
        }
    }
}
