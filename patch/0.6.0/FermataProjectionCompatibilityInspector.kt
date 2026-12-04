package com.androidautointegrator

import java.util.Locale
import java.util.zip.ZipFile

/**
 * Read-only, package-agnostic comparison of candidate APKs with the
 * projection architecture mapped from Fermata Auto 2.0.2.
 * Markers are evidence only; missing markers do not prove absence.
 */
class FermataProjectionCompatibilityInspector {
    private data class Signal(val title: String, val markers: List<String>, val role: String, val level: String)

    private val signals = listOf(
        Signal("Android Auto Projection entry points",
            listOf("category_projection", "category_projection_oem", "caractivityservice", "com.google.android.apps.auto.sdk.caractivity"),
            "Servizi CarActivityService e categorie Projection dichiarate nel Manifest.", "CORE"),
        Signal("AndroidX Car App / superficie",
            listOf("androidx.car.app.carappservice", "androidx.car.app.category.navigation", "surfacecallback", "surfacecontainer", "navigationtemplate"),
            "Sessione Car App e superficie fornita dall'host Android Auto.", "CORE"),
        Signal("Mirroring / Surface",
            listOf("mirrordisplay", "mirrorservice", "mirrorservicefs", "mirroractivity", "android.view.surfaceview"),
            "Collega la superficie dell'auto alla visualizzazione e agli eventi sul telefono.", "CORE"),
        Signal("MediaProjection Android",
            listOf("android.media.projection", "mediaprojectionmanager", "foreground_service_media_projection"),
            "Cattura schermo Android; NON equivale alla Android Auto Projection.", "CORE"),
        Signal("Accessibilità / input",
            listOf("accessibilityservice", "bind_accessibility_service", "gesturedescription", "dispatchgesture", "eventdispatcher"),
            "Gestione di gesture, input e alcuni eventi UI; richiede configurazione e consenso.", "CORE"),
        Signal("Hook Xposed su Android Auto",
            listOf("de.robv.android.xposed", "ixposedhookloadpackage", "xc_methodhook", "com.google.android.projection.gearhead", "xposedmodule", "xposedscope"),
            "Hook runtime sul processo Android Auto/Gearhead: prerequisito esterno, non una normale classe dell'app target.", "ESTERNO"),
        Signal("Privilegi / app-ops",
            listOf("appops set", "project_media", "su -c", "requestrootpermission"),
            "Alcuni passaggi di setup richiedono app-ops o root, secondo dispositivo e ambiente.", "ESTERNO")
    )

    fun analyze(paths: List<String>): String = buildString {
        val hits = linkedMapOf<String, MutableSet<String>>()
        val sources = linkedMapOf<String, MutableSet<String>>()
        val notes = mutableListOf<String>()
        var dex = 0
        var native = 0
        var scanned = 0
        var bytesRead = 0L
        val maxTotal = 48L * 1024 * 1024
        paths.forEachIndexed { index, path ->
            try {
                ZipFile(path).use { zip ->
                    val entries = zip.entries().asSequence().toList()
                    entries.take(10000).forEach entryLoop@{ entry ->
                        if (entry.isDirectory || bytesRead >= maxTotal) return@entryLoop
                        val name = entry.name
                        val lower = name.lowercase(Locale.ROOT)
                        if (lower.matches(Regex(".*classes(\\d*)\\.dex"))) dex++
                        if (lower.startsWith("lib/") && lower.endsWith(".so")) native++
                        val cap = minOf(2L * 1024 * 1024, maxTotal - bytesRead,
                            entry.size.takeIf { it >= 0 } ?: 2L * 1024 * 1024).toInt()
                        if (cap <= 0) return@entryLoop
                        val data = zip.getInputStream(entry).use { input ->
                            val out = java.io.ByteArrayOutputStream()
                            val buf = ByteArray(16384)
                            var nTotal = 0
                            while (nTotal < cap) {
                                val n = input.read(buf, 0, minOf(buf.size, cap - nTotal))
                                if (n < 0) break
                                out.write(buf, 0, n)
                                nTotal += n
                            }
                            out.toByteArray()
                        }
                        bytesRead += data.size
                        scanned++
                        if (data.isEmpty()) return@entryLoop
                        val text = (lower + "\n" + data.toString(Charsets.UTF_8) + "\n" +
                            data.toString(Charsets.UTF_16LE)).lowercase(Locale.ROOT)
                        signals.forEach { signal ->
                            val found = signal.markers.filter(text::contains)
                            if (found.isNotEmpty()) {
                                hits.getOrPut(signal.title) { linkedSetOf() }.addAll(found)
                                sources.getOrPut(signal.title) { linkedSetOf() }.add(name)
                            }
                        }
                    }
                    if (entries.size > 10000) notes += "APK ${index + 1}: inventario limitato ai primi 10.000 elementi."
                }
            } catch (e: Exception) {
                notes += "APK ${index + 1}: lettura parziale: ${e.message ?: e.javaClass.simpleName}"
            }
        }

        appendLine("CONFRONTO CON ARCHITETTURA PROJECTION — FERMATA AUTO 2.0.2")
        appendLine("Sola lettura: nessun codice APK viene eseguito.")
        appendLine("Voci esaminate: $scanned | byte: $bytesRead | DEX: $dex | librerie native: $native")
        appendLine()
        appendLine("EVIDENZE NELL'APK SELEZIONATO")
        signals.forEach { signal ->
            val found = hits[signal.title]
            appendLine("• ${signal.title} [${signal.level}]: " +
                if (found.isNullOrEmpty()) "NON RILEVATO nei contenuti esaminati."
                else "INDIZI: ${found.take(10).joinToString(", ")}.")
            appendLine("  Ruolo: ${signal.role}")
            sources[signal.title]?.take(4)?.forEach { appendLine("  File: $it") }
        }
        appendLine()
        appendLine("DIPENDENZE ACCERTATE NEL SORGENTE FERMATA 2.0.2")
        appendLine("• lib/auto/aauto.aar: SDK CarActivity/CarActivityService usato da CarService, MirrorService e MirrorActivity.")
        appendLine("• lib/auto/xposed-api-82.jar: API Xposed usata dalla classe Xposed per hook nel processo Android Auto/Gearhead.")
        appendLine("• AndroidX Car App: CarAppService, Session, Screen, SurfaceCallback e NavigationTemplate in MirrorServiceFS.")
        appendLine("• MediaProjection Android: ProjectionActivity richiede il consenso e avvia ProjectionService.")
        appendLine("• Accessibilità e dispatcher: AccessibilityEventDispatcherService, EventDispatcher e XposedEventDispatcherService cooperano per input/eventi.")
        appendLine("• Privilegi: il setup richiama app-ops PROJECT_MEDIA e può richiedere root.")
        appendLine()
        appendLine("VALUTAZIONE")
        appendLine("I marker sono indizi statici: non provano che il codice sia raggiungibile o funzionante. NON RILEVATO non significa ASSENTE.")
        appendLine("MediaProjection Android, Android Auto Projection e superficie AndroidX Car App sono tre elementi distinti.")
        appendLine("L'hook Xposed è esterno al normale ciclo di vita dell'app target: inserirne la classe nell'APK non attiva l'hook.")
        appendLine("La compatibilità richiede anche verifica di DEX, risorse, dipendenze, package/authority, firma, entry point e test runtime.")
        appendLine("Nessuna patch viene applicata in questa fase: prima si classificano componenti trasferibili, conflitti e prerequisiti esterni.")
        notes.forEach { appendLine("NOTA: $it") }
    }
}
