package com.androidautointegrator

import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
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
    private var status by mutableStateOf("Tocca il pulsante dell'app da preparare.")

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        apps = readInstalledApps()
        setContent {
            MaterialTheme {
                val filtered = apps.filter {
                    it.label.contains(query, true) || it.packageName.contains(query, true)
                }
                Column(
                    modifier = Modifier
                        .fillMaxSize()
                        .verticalScroll(rememberScrollState())
                        .padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Text("App installate", style = MaterialTheme.typography.headlineSmall)
                    Text("Trovate ${apps.size} app avviabili. Tocca 'Prepara APK' accanto all'app desiderata.")
                    OutlinedTextField(
                        value = query,
                        onValueChange = { query = it },
                        label = { Text("Nome app o pacchetto") },
                        modifier = Modifier.fillMaxWidth(),
                        singleLine = true
                    )
                    Text("Risultati: ${filtered.size}", style = MaterialTheme.typography.labelLarge)
                    filtered.forEach { app ->
                        OutlinedButton(
                            onClick = { returnApks(app) },
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Column(modifier = Modifier.fillMaxWidth()) {
                                Text(
                                    "Prepara APK — ${app.label}",
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                                Text(
                                    "${app.packageName} • ${1 + app.splitApks.size} APK",
                                    style = MaterialTheme.typography.bodySmall,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                        }
                    }
                    Text(status, style = MaterialTheme.typography.bodySmall)
                    OutlinedButton(onClick = { finish() }, modifier = Modifier.fillMaxWidth()) {
                        Text("Annulla")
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
            .map { info ->
                InstalledEntry(
                    label = packageManager.getApplicationLabel(info).toString(),
                    packageName = info.packageName,
                    baseApk = info.sourceDir,
                    splitApks = info.splitSourceDirs?.toList() ?: emptyList()
                )
            }
            .sortedBy { it.label.lowercase() }
            .toList()
    }

    private fun returnApks(app: InstalledEntry) {
        try {
            status = "Preparazione di ${app.label} in corso..."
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
            Toast.makeText(this, "Preparati ${copied.size} APK di ${app.label}", Toast.LENGTH_LONG).show()
            finish()
        } catch (e: Exception) {
            status = "Preparazione non riuscita: ${e.message}"
            Toast.makeText(this, status, Toast.LENGTH_LONG).show()
        }
    }
}
