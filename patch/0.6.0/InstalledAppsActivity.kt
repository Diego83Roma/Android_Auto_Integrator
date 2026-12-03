package com.androidautointegrator

import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import java.io.File

private data class InstalledEntry(
    val label: String,
    val packageName: String,
    val baseApk: String,
    val splitApks: List<String>
)

class InstalledAppsActivity : ComponentActivity() {
    private var apps by mutableStateOf<List<InstalledEntry>>(emptyList())
    private var query by mutableStateOf("")
    private var selected by mutableStateOf<InstalledEntry?>(null)
    private var status by mutableStateOf("Seleziona un'app installata.")

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        apps = readInstalledApps()
        setContent {
            MaterialTheme {
                val filtered = apps.filter {
                    it.label.contains(query, true) || it.packageName.contains(query, true)
                }
                LazyColumn(
                    modifier = Modifier.fillMaxSize(),
                    contentPadding = PaddingValues(16.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    item {
                        Text("App installate", style = MaterialTheme.typography.headlineSmall)
                        Text("Trovate ${apps.size} app avviabili. Cerca e seleziona quella da analizzare.")
                        OutlinedTextField(
                            value = query,
                            onValueChange = { query = it },
                            label = { Text("Nome app o pacchetto") },
                            modifier = Modifier.fillMaxWidth(),
                            singleLine = true
                        )
                    }
                    items(filtered, key = { it.packageName }) { app ->
                        TextButton(
                            onClick = { selected = app; status = "Selezionata ${app.label}" },
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            androidx.compose.foundation.layout.Column(Modifier.fillMaxWidth()) {
                                Text(app.label, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                Text(app.packageName, style = MaterialTheme.typography.bodySmall,
                                    maxLines = 1, overflow = TextOverflow.Ellipsis)
                            }
                        }
                    }
                    item {
                        selected?.let { app ->
                            Text("Selezionata: ${app.label}")
                            Text("APK principale + ${app.splitApks.size} split disponibili")
                            Button(
                                onClick = { returnApks(app) },
                                modifier = Modifier.fillMaxWidth()
                            ) { Text("Estrai APK per analisi") }
                        }
                        Text(status, style = MaterialTheme.typography.bodySmall)
                        TextButton(onClick = { finish() }) { Text("Annulla") }
                    }
                }
            }
        }
    }

    @Suppress("DEPRECATION")
    private fun readInstalledApps(): List<InstalledEntry> {
        val installed = if (Build.VERSION.SDK_INT >= 33) {
            packageManager.getInstalledApplications(PackageManager.ApplicationInfoFlags.of(0))
        } else {
            packageManager.getInstalledApplications(0)
        }
        return installed.asSequence()
            .filter { it.packageName != packageName }
            .filter { packageManager.getLaunchIntentForPackage(it.packageName) != null }
            .map { info -> InstalledEntry(
                label = packageManager.getApplicationLabel(info).toString(),
                packageName = info.packageName,
                baseApk = info.sourceDir,
                splitApks = info.splitSourceDirs?.toList() ?: emptyList()
            ) }
            .sortedBy { it.label.lowercase() }
            .toList()
    }

    private fun returnApks(app: InstalledEntry) {
        try {
            status = "Estrazione in corso..."
            val sources = listOf(app.baseApk) + app.splitApks
            require(sources.isNotEmpty()) { "Nessun APK trovato per il pacchetto." }
            val dir = File(cacheDir, "installed_apps/${app.packageName}")
            dir.deleteRecursively()
            check(dir.mkdirs() || dir.isDirectory) { "Impossibile creare la cartella temporanea." }
            val copied = sources.mapIndexed { index, path ->
                val source = File(path)
                require(source.isFile && source.canRead()) { "APK non leggibile: $path" }
                val name = if (index == 0) "base.apk" else "split_${index}_${source.name}"
                source.copyTo(File(dir, name), overwrite = true).absolutePath
            }
            setResult(RESULT_OK, Intent().apply {
                putExtra("package_name", app.packageName)
                putExtra("app_label", app.label)
                putStringArrayListExtra("apk_paths", ArrayList(copied))
            })
            Toast.makeText(this, "Estrazione completata: ${copied.size} APK copiati", Toast.LENGTH_LONG).show()
            finish()
        } catch (e: Exception) {
            status = "Estrazione non riuscita: ${e.message}"
            Toast.makeText(this, status, Toast.LENGTH_LONG).show()
        }
    }
}
