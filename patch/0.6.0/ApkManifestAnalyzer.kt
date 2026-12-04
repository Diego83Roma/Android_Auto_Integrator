package com.androidautointegrator

import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import java.io.File
import java.util.zip.ZipFile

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
        val componentMetadata = linkedSetOf<String>()
        val dexEntries = linkedSetOf<String>()
        val xmlEntries = linkedSetOf<String>()
        val nativeLibraries = linkedSetOf<String>()
        val archiveNotes = mutableListOf<String>()
        val manifestDetails = linkedSetOf<String>()
        val fileDetails = linkedSetOf<String>()
        val appDetails = linkedSetOf<String>()
        val signals = linkedSetOf<String>()

        paths.forEachIndexed { index, path ->
            val file = File(path)
            if (!file.isFile || !file.canRead()) {
                reports += "FILE ${index + 1}: non leggibile: $path"
                return@forEachIndexed
            }

            val info: PackageInfo? = try {
                @Suppress("DEPRECATION")
                context.packageManager.getPackageArchiveInfo(file.absolutePath, flags)
            } catch (e: Exception) {
                reports += "FILE ${index + 1}: errore lettura Manifest: ${e.message}"
                null
            }

            fileDetails += "${file.name} | dimensione=${file.length()} byte"
            if (info == null) {
                // PackageManager can fail to decode a valid split APK or an archive
                // copied from an installed package. Validate the ZIP/APK structure
                // independently so parser failure is never mislabeled as an invalid APK.
                try {
                    ZipFile(file).use { zip ->
                        val names = zip.entries().asSequence().filterNot { it.isDirectory }
                            .map { it.name }.toList()
                        val hasManifest = names.contains("AndroidManifest.xml")
                        val dex = names.filter { it.matches(Regex("classes(\\d*)\\.dex")) }
                        val hasResources = names.contains("resources.arsc")
                        if (hasManifest) {
                            archiveNotes += "FILE ${index + 1}: archivio APK ZIP leggibile; AndroidManifest.xml presente; DEX=${dex.size}; resources.arsc=$hasResources."
                            archiveNotes += "FILE ${index + 1}: PackageManager non ha esposto i metadati del Manifest. Il file NON viene classificato come APK non valido; possibile split APK o limite del parser."
                            dex.forEach { dexEntries += it }
                            names.filter { it.endsWith(".xml", ignoreCase = true) && (it.startsWith("res/") || it.startsWith("assets/")) }
                                .forEach { xmlEntries += it }
                            names.filter { it.startsWith("lib/") && it.endsWith(".so", ignoreCase = true) }
                                .forEach { nativeLibraries += it }
                        } else {
                            reports += "FILE ${index + 1}: archivio ZIP leggibile ma AndroidManifest.xml non presente; non è stato riconosciuto come APK autonomo."
                        }
                    }
                } catch (zipError: Exception) {
                    reports += "FILE ${index + 1}: non è stato possibile aprire il contenitore come ZIP/APK: ${zipError.message ?: zipError.javaClass.simpleName}"
                }
                return@forEachIndexed
            }

            packages += info.packageName ?: "pacchetto sconosciuto"
            appDetails += "${info.packageName} | versione=${info.versionName ?: "non dichiarata"} | versionCode=${info.versionCode}"
            info.applicationInfo?.let { appInfo ->
                appDetails += "SDK min=${appInfo.minSdkVersion} | target=${appInfo.targetSdkVersion}"
            }
            info.requestedPermissions?.forEach { permissions += it }
            info.applicationInfo?.metaData?.keySet()?.forEach { metadata += it }

            fun addComponents(kind: String, items: Array<out android.content.pm.ComponentInfo>?) {
                items?.forEach { component ->
                    componentLines += "$kind: ${component.name} | exported=${component.exported} | enabled=${component.enabled}"
                    component.metaData?.keySet()?.forEach { key ->
                        componentMetadata += "$kind ${component.name}: $key"
                    }
                }
            }

            addComponents("ACTIVITY", info.activities)
            addComponents("SERVICE", info.services)
            addComponents("RECEIVER", info.receivers)
            addComponents("PROVIDER", info.providers)

            // Decode the binary APK manifest using the public Android 15+ API.
            if (Build.VERSION.SDK_INT >= 35) {
                try {
                    context.packageManager.parseAndroidManifest(file) { parser ->
                        var currentComponent = "componente non specificato"
                        var insideIntentFilter = false
                        var event = parser.eventType
                        while (event != org.xmlpull.v1.XmlPullParser.END_DOCUMENT) {
                            when (event) {
                                org.xmlpull.v1.XmlPullParser.START_TAG -> {
                                    val tag = parser.name
                                    if (tag in setOf("activity", "activity-alias", "service", "receiver", "provider")) {
                                        currentComponent = parser.getAttributeValue("http://schemas.android.com/apk/res/android", "name")
                                            ?: currentComponent
                                    }
                                    if (tag == "intent-filter") {
                                        insideIntentFilter = true
                                        manifestDetails += "INTENT-FILTER — $currentComponent"
                                    } else if (insideIntentFilter && tag in setOf("action", "category", "data")) {
                                        val attrs = (0 until parser.attributeCount).mapNotNull { i ->
                                            val name = parser.getAttributeName(i)
                                            val value = parser.getAttributeValue(i)
                                            if (value != null) "$name=$value" else null
                                        }
                                        manifestDetails += "  $tag: ${attrs.joinToString(", ")}"
                                    }
                                }
                                org.xmlpull.v1.XmlPullParser.END_TAG -> {
                                    if (parser.name == "intent-filter") insideIntentFilter = false
                                }
                            }
                            event = parser.next()
                        }
                    }
                } catch (e: Exception) {
                    archiveNotes += "FILE ${index + 1}: decodifica Manifest/intent-filter non riuscita: ${e.message}"
                }
            } else {
                archiveNotes += "FILE ${index + 1}: decodifica intent-filter disponibile da Android 15/API 35."
            }

            try {
                ZipFile(file).use { zip ->
                    val names = zip.entries().asSequence().map { it.name }.toList()
                    if (names.contains("AndroidManifest.xml")) {
                        archiveNotes += "FILE ${index + 1}: AndroidManifest.xml presente (formato APK/binario)."
                    }
                    names.filter { it.matches(Regex("classes(\\d*)\\.dex")) }
                        .forEach { dexEntries += it }
                    names.filter {
                        it.endsWith(".xml", ignoreCase = true) &&
                            (it.startsWith("res/") || it.startsWith("assets/"))
                    }.forEach { xmlEntries += it }
                    names.filter {
                        it.startsWith("lib/") && it.endsWith(".so", ignoreCase = true)
                    }.forEach { nativeLibraries += it }
                }
            } catch (e: Exception) {
                archiveNotes += "FILE ${index + 1}: inventario ZIP non riuscito: ${e.message}"
            }
        }

        val allText = (componentLines + permissions + metadata + componentMetadata +
            dexEntries + xmlEntries + nativeLibraries).joinToString("\n").lowercase()

        if (allText.contains("carappservice") || allText.contains("androidx.car.app"))
            signals += "Riferimenti AndroidX Car App rilevati"
        if (allText.contains("category_projection") || allText.contains("projection"))
            signals += "Nomi o riferimenti Projection presenti nei dati analizzati"
        if (allText.contains("mediabrowser") || allText.contains("mediasession") || allText.contains("media"))
            signals += "Componenti, permessi o file relativi a Media rilevati"
        if (allText.contains("media_projection"))
            signals += "Riferimenti MediaProjection rilevati: non equivalgono a Projection Android Auto"
        if (allText.contains("navigation_templates"))
            signals += "Riferimento Navigation Templates rilevato"
        if (dexEntries.isNotEmpty())
            signals += "Codice DEX presente: contenuto non ancora decompilato"
        if (nativeLibraries.isNotEmpty())
            signals += "Librerie native .so presenti: contenuto non ancora analizzato"
        if (xmlEntries.isNotEmpty())
            signals += "Risorse XML individuate: contenuto non ancora decodificato"

        return buildString {
            appendLine("ANDROID AUTO INTEGRATOR — RAPPORTO ANALISI APK")
            appendLine("FILE ANALIZZATI")
            appendLine("Numero file: ${paths.size}")
            if (fileDetails.isEmpty()) appendLine("Nessun dettaglio file disponibile.")
            else fileDetails.forEach { appendLine("• $it") }
            appendLine()
            appendLine("DIAGNOSTICA DISPOSITIVO")
            appendLine("Produttore: ${Build.MANUFACTURER}")
            appendLine("Modello: ${Build.MODEL}")
            appendLine("Device: ${Build.DEVICE}")
            appendLine("Android: ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT})")
            if (Build.VERSION.SDK_INT >= 23) appendLine("Patch sicurezza: ${Build.VERSION.SECURITY_PATCH}")
            appendLine("Build: ${Build.DISPLAY}")
            appendLine("ABI: ${Build.SUPPORTED_ABIS.joinToString(", ")}")
            appendLine()
            appendLine("DETTAGLI APPLICAZIONE")
            if (appDetails.isEmpty()) appendLine("Nessun dettaglio applicazione disponibile.")
            else appDetails.forEach { appendLine("• $it") }
            appendLine()
            appendLine("PACCHETTI")
            if (packages.isEmpty()) appendLine("Nessun pacchetto riconosciuto.")
            else packages.forEach { appendLine("• $it") }
            reports.forEach { appendLine(it) }

            appendLine()
            appendLine("PERMESSI RICHIESTI (${permissions.size})")
            if (permissions.isEmpty()) appendLine("Nessun permesso esposto dal parser.")
            else permissions.sorted().forEach { appendLine("• $it") }

            appendLine()
            appendLine("METADATA APPLICATION")
            if (metadata.isEmpty()) appendLine("Nessuna metadata esposta dal parser.")
            else metadata.sorted().forEach { appendLine("• $it") }

            appendLine()
            appendLine("METADATA COMPONENTI")
            if (componentMetadata.isEmpty()) appendLine("Nessuna metadata di componente esposta dal parser.")
            else componentMetadata.sorted().forEach { appendLine("• $it") }

            appendLine()
            appendLine("COMPONENTI")
            if (componentLines.isEmpty()) appendLine("Nessun componente esposto dal parser.")
            else componentLines.sorted().forEach { appendLine("• $it") }

            appendLine()
            appendLine("INTENT-FILTER E DICHIARAZIONI MANIFEST")
            if (manifestDetails.isEmpty()) appendLine("Nessun intent-filter decodificato o API non disponibile.")
            else manifestDetails.forEach { appendLine(it) }

            appendLine()
            appendLine("INVENTARIO ARCHIVIO APK")
            if (dexEntries.isEmpty()) appendLine("DEX: nessun file individuato.")
            else appendLine("DEX (${dexEntries.size}): " + dexEntries.sorted().joinToString(", "))
            if (xmlEntries.isEmpty()) appendLine("Risorse XML: nessun file individuato.")
            else appendLine("Risorse XML (${xmlEntries.size}): " + xmlEntries.sorted().take(80).joinToString(", ") +
                if (xmlEntries.size > 80) " … (elenco limitato a 80)" else "")
            if (nativeLibraries.isEmpty()) appendLine("Librerie native: nessuna individuata.")
            else appendLine("Librerie native (${nativeLibraries.size}): " + nativeLibraries.sorted().joinToString(", "))
            archiveNotes.forEach { appendLine(it) }

            appendLine()
            appendLine("INDIZI RILEVATI")
            if (signals.isEmpty()) appendLine("Nessun indizio noto rilevato dai campi disponibili.")
            else signals.forEach { appendLine("• $it") }

            appendLine()
            appendLine("LIMITI IMPORTANTI")
            appendLine("Questa versione legge i metadati esposti da Android e inventaria i contenuti ZIP dell'APK.")
            appendLine("Gli intent-filter vengono decodificati tramite PackageManager su Android 15/API 35 o superiore.")
            appendLine("Le risorse XML sono elencate ma non interpretate; il DEX non è decompilato.")
            appendLine("Le librerie native sono elencate ma non analizzate.")
            appendLine("Gli indizi sono euristici: non certificano compatibilità o approvazione Android Auto.")
            appendLine("Media, Android Auto Car App, Projection e MediaProjection sono capacità distinte.")
            appendLine("Nessun APK originale è stato modificato.")
            appendLine("PRIVACY DEL REPORT")
            appendLine("Il report contiene metadati tecnici, nomi di file, permessi e dichiarazioni del Manifest.")
            appendLine("Non estrae né copia numeri di carte, CVV, password, token o contenuti privati dell’app.")
            appendLine("La presenza di SDK o componenti di pagamento non dimostra che siano stati letti dati finanziari.")
        }
    }
}
