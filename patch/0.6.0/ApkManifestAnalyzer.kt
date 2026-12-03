package com.androidautointegrator

import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import java.io.File

class ApkManifestAnalyzer(private val context: android.content.Context) {
    fun analyze(paths: List<String>): String {
        val flags = PackageManager.GET_ACTIVITIES or PackageManager.GET_SERVICES or
            PackageManager.GET_RECEIVERS or PackageManager.GET_PROVIDERS or
            PackageManager.GET_PERMISSIONS or PackageManager.GET_META_DATA
        val reports = mutableListOf<String>()
        val permissions = linkedSetOf<String>()
        val componentLines = mutableListOf<String>()
        val packages = linkedSetOf<String>()
        val metadata = linkedSetOf<String>()

        paths.forEachIndexed { index, path ->
            val file = File(path)
            if (!file.isFile || !file.canRead()) {
                reports += "FILE \${index + 1}: non leggibile: $path"
                return@forEachIndexed
            }
            val info: PackageInfo? = try {
                @Suppress("DEPRECATION")
                context.packageManager.getPackageArchiveInfo(file.absolutePath, flags)
            } catch (e: Exception) {
                reports += "FILE \${index + 1}: errore lettura: \${e.message}"
                null
            }
            if (info == null) {
                reports += "FILE \${index + 1}: Android non ha riconosciuto un APK valido."
                return@forEachIndexed
            }
            packages += info.packageName ?: "pacchetto sconosciuto"
            info.requestedPermissions?.forEach { permissions += it }
            info.applicationInfo?.metaData?.keySet()?.forEach { metadata += it }

            fun addComponents(kind: String, items: Array<out android.content.pm.ComponentInfo>?) {
                items?.forEach { c ->
                    componentLines += "$kind: \${c.name} | exported=\${c.exported} | enabled=\${c.enabled}" +
                        (c.permission?.let { " | permission=$it" } ?: "")
                }
            }
            addComponents("ACTIVITY", info.activities)
            addComponents("SERVICE", info.services)
            addComponents("RECEIVER", info.receivers)
            addComponents("PROVIDER", info.providers)
        }

        val allText = (componentLines + permissions + metadata).joinToString("\n").lowercase()
        val signals = mutableListOf<String>()
        if (allText.contains("carappservice") || allText.contains("androidx.car.app")) signals += "Riferimenti AndroidX Car App rilevati"
        if (allText.contains("category_projection") || allText.contains("projection")) signals += "Nomi o riferimenti Projection presenti nei componenti/permessi"
        if (allText.contains("mediabrowser") || allText.contains("mediasession") || allText.contains("media")) signals += "Componenti o permessi relativi a Media rilevati"
        if (allText.contains("media_projection")) signals += "Permessi MediaProjection rilevati (cattura schermo, non prova di Projection Android Auto)"
        if (allText.contains("navigation_templates")) signals += "Permesso Navigation Templates rilevato"

        return buildString {
            appendLine("ANDROID AUTO INTEGRATOR — RAPPORTO ANALISI APK")
            appendLine("File analizzati: \${paths.size}")
            appendLine("Dispositivo: Android \${Build.VERSION.RELEASE} (API \${Build.VERSION.SDK_INT})")
            appendLine()
            appendLine("PACCHETTI")
            packages.forEach { appendLine("• $it") }
            reports.forEach { appendLine(it) }
            appendLine()
            appendLine("PERMESSI RICHIESTI (\${permissions.size})")
            permissions.sorted().forEach { appendLine("• $it") }
            appendLine()
            appendLine("METADATA APPLICATION")
            if (metadata.isEmpty()) appendLine("Nessuna metadata esposta dal parser.")
            else metadata.sorted().forEach { appendLine("• $it") }
            appendLine()
            appendLine("COMPONENTI")
            if (componentLines.isEmpty()) appendLine("Nessun componente esposto dal parser.")
            else componentLines.sorted().forEach { appendLine("• $it") }
            appendLine()
            appendLine("INDIZI RILEVATI")
            if (signals.isEmpty()) appendLine("Nessun indizio noto rilevato dai campi disponibili.")
            else signals.distinct().forEach { appendLine("• $it") }
            appendLine()
            appendLine("LIMITI IMPORTANTI")
            appendLine("Questa prima analisi legge i metadati APK esposti da Android: pacchetto, permessi, componenti e metadata.")
            appendLine("Non estrae ancora tutti gli intent-filter, le risorse XML, il contenuto DEX o le librerie native.")
            appendLine("Non dichiara compatibilità Android Auto sulla sola presenza di nomi o permessi.")
            appendLine("Media, Car App, Projection Android Auto e MediaProjection per cattura schermo sono capacità distinte.")
            appendLine("Nessun APK originale è stato modificato.")
        }
    }
}
