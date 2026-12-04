package com.androidautointegrator

import java.util.Locale
import java.util.zip.ZipFile

/**
 * Universal, read-only capability assessment for apps that may need an Android Auto
 * companion/adaptation. It deliberately contains no package-name assumptions.
 *
 * A missing marker is reported as "not detected", never as proof that a feature is absent.
 * APK code is never loaded or executed.
 */
class UniversalAutoCapabilityInspector {
    private data class Capability(
        val name: String,
        val markers: List<String>,
        val interpretation: String
    )

    private val capabilities = listOf(
        Capability(
            "Android Auto Media",
            listOf(
                "androidx.media", "android.media.browse.mediabrowserservice",
                "mediabrowserservicecompat", "media3.session", "mediasessionservice",
                "media session", "android.media.session"
            ),
            "Può esporre cataloghi e sessioni multimediali; i soli riferimenti non provano che Android Auto riesca a collegarsi."
        ),
        Capability(
            "AndroidX Car App",
            listOf(
                "androidx.car.app", "carappservice", "androidx.car.app.category"
            ),
            "È la base per un'interfaccia automobilistica tramite template; occorre verificare servizio, manifest e template effettivamente usati."
        ),
        Capability(
            "Navigation",
            listOf(
                "navigationtemplate", "navigation_templates", "navigationmanager",
                "androidx.car.app.navigation", "trip", "maneuver", "destination"
            ),
            "Indizi di navigazione; verificare se esiste un flusso di navigazione reale e non soltanto stringhe o mappe."
        ),
        Capability(
            "POI / punti d'interesse",
            listOf(
                "pointofinterest", "placeListMapTemplate", "placelistmaptemplate",
                "poi", "chargingstation", "charging_station", "evcharging",
                "ev_charging", "charger", "chargingpoint"
            ),
            "Indizi potenzialmente utili per colonnine, parcheggi e luoghi; serve una sorgente dati e un'interfaccia Car App compatibile."
        ),
        Capability(
            "Android Auto Projection",
            listOf(
                "com.google.android.gms.car.category.category_projection",
                "category_projection", "projectionservice", "projectionactivity"
            ),
            "La Projection è distinta da Media, Car App e MediaProjection Android; la presenza di stringhe non dimostra un'integrazione funzionante."
        ),
        Capability(
            "MediaProjection Android",
            listOf(
                "android.media.projection", "mediaprojectionmanager",
                "mediaprojection"
            ),
            "API Android per acquisizione/condivisione schermo; NON equivale alla Projection di Android Auto."
        ),
        Capability(
            "Mappe e posizione",
            listOf(
                "com.google.android.gms.maps", "mapbox", "mapsforge",
                "fusedlocationproviderclient", "locationmanager",
                "android.permission.access_fine_location",
                "android.permission.access_coarse_location"
            ),
            "Può fornire mappe o posizione; non dimostra che l'app disponga di dati POI o di un flusso automobilistico."
        ),
        Capability(
            "Rete e API",
            listOf(
                "retrofit", "okhttp", "ktor.client", "graphql",
                "https://", "websocket", "jsonrpc"
            ),
            "Possibili client di rete/API; non vengono effettuate richieste e non si deducono endpoint o credenziali."
        ),
        Capability(
            "Bluetooth / veicolo / dispositivi",
            listOf(
                "android.bluetooth", "bluetoothgatt", "nfc",
                "usbmanager", "android.hardware.usb"
            ),
            "Indizi di comunicazione con dispositivi; verificare flussi e permessi effettivi."
        )
    )

    fun analyze(paths: List<String>): String = buildString {
        val hits = linkedMapOf<String, MutableSet<String>>()
        val filesByCapability = linkedMapOf<String, MutableSet<String>>()
        val notes = mutableListOf<String>()
        var inspectedEntries = 0
        var inspectedBytes = 0L
        var dexCount = 0
        var xmlCount = 0
        var nativeCount = 0
        val maxEntriesPerApk = 12000
        val maxBytesPerEntry = 4 * 1024 * 1024
        val maxTotalBytes = 64L * 1024L * 1024L

        paths.forEachIndexed { index, path ->
            try {
                ZipFile(path).use { zip ->
                    val entries = zip.entries().asSequence().toList()
                    if (entries.size > maxEntriesPerApk) {
                        notes += "APK ${index + 1}: inventario contenuti limitato ai primi $maxEntriesPerApk elementi."
                    }
                    entries.take(maxEntriesPerApk).forEach entryLoop@{ entry ->
                        if (entry.isDirectory) return@entryLoop
                        inspectedEntries++
                        val name = entry.name
                        val lowerName = name.lowercase(Locale.ROOT)
                        if (lowerName.matches(Regex(".*classes(\\\\d*)\\\\.dex"))) dexCount++
                        if (lowerName.endsWith(".xml")) xmlCount++
                        if (lowerName.startsWith("lib/") && lowerName.endsWith(".so")) nativeCount++

                        val remaining = maxTotalBytes - inspectedBytes
                        if (remaining <= 0L) return@entryLoop
                        val declared = entry.size.takeIf { it >= 0L } ?: maxBytesPerEntry.toLong()
                        val cap = minOf(maxBytesPerEntry.toLong(), remaining, declared).toInt()
                        if (cap <= 0) return@entryLoop
                        val bytes = zip.getInputStream(entry).use { input ->
                            val out = java.io.ByteArrayOutputStream()
                            val buffer = ByteArray(32 * 1024)
                            var readTotal = 0
                            while (readTotal < cap) {
                                val n = input.read(buffer, 0, minOf(buffer.size, cap - readTotal))
                                if (n < 0) break
                                out.write(buffer, 0, n)
                                readTotal += n
                            }
                            out.toByteArray()
                        }
                        inspectedBytes += bytes.size
                        if (bytes.isEmpty()) return@entryLoop

                        // APK resources/manifests can be binary XML. Scan both common encodings
                        // and paths; this is a heuristic inventory, not a full XML decoder.
                        val utf8 = bytes.toString(Charsets.UTF_8)
                        val utf16 = runCatching { bytes.toString(Charsets.UTF_16LE) }.getOrDefault("")
                        val text = (lowerName + "\\n" + utf8 + "\\n" + utf16)
                            .lowercase(Locale.ROOT)
                        capabilities.forEach { capability ->
                            val found = capability.markers.filter { marker -> text.contains(marker) }
                            if (found.isNotEmpty()) {
                                hits.getOrPut(capability.name) { linkedSetOf() }.addAll(found)
                                filesByCapability.getOrPut(capability.name) { linkedSetOf() }.add(name)
                            }
                        }
                    }
                }
            } catch (e: Exception) {
                notes += "APK ${index + 1}: lettura parziale: ${e.message ?: e.javaClass.simpleName}"
            }
        }

        appendLine("VALUTAZIONE UNIVERSALE DELLE CAPACITÀ PER ANDROID AUTO")
        appendLine("Modalità: sola lettura. Nessun codice dell'APK viene caricato o eseguito.")
        appendLine("Questa sezione non è legata a un produttore o a un package specifico.")
        appendLine("Voci ZIP visitate: $inspectedEntries | Byte esaminati: $inspectedBytes")
        appendLine("DEX: $dexCount | XML: $xmlCount | Librerie native: $nativeCount")
        appendLine()
        appendLine("MATRICE DELLE CAPACITÀ")
        capabilities.forEach { capability ->
            val evidence = hits[capability.name]
            appendLine("• ${capability.name}: " + if (evidence.isNullOrEmpty()) {
                "NON RILEVATA nei contenuti esaminati (non significa che sia certamente assente)."
            } else {
                "INDIZI RILEVATI: ${evidence.distinct().take(12).joinToString(", ")}."
            })
            appendLine("  ${capability.interpretation}")
            filesByCapability[capability.name]?.take(6)?.forEach { appendLine("  File: $it") }
        }
        appendLine()
        appendLine("POSSIBILI PERCORSI DI ADATTAMENTO (DA CONFERMARE)")
        appendLine("• App con catalogo audio/video: valutare un'integrazione MediaBrowser/MediaSession compatibile, se i contenuti e i controlli possono essere esposti in modo sicuro.")
        appendLine("• App con colonnine, parcheggi o luoghi: valutare un'app complementare AndroidX Car App nella categoria POI, se i dati sono accessibili tramite API, intent o un'interfaccia autorizzata.")
        appendLine("• App di navigazione: valutare Navigation Car App e i relativi template, se esiste un motore di routing utilizzabile.")
        appendLine("• App senza API o interfacce accessibili: una semplice modifica al Manifest non crea le funzioni mancanti; potrebbe servire un modulo companion separato o non essere tecnicamente fattibile.")
        appendLine()
        appendLine("CLASSIFICAZIONE DEI RISULTATI")
        appendLine("INDIZIO RILEVATO = stringa/percorso individuato; NON prova che il codice sia raggiungibile o funzionante.")
        appendLine("NON RILEVATA = il marker non è stato trovato entro i limiti di scansione; NON è una dichiarazione di componente mancante.")
        appendLine("NON VERIFICATO = richiede decompilazione più completa, analisi del flusso, test sul dispositivo o verifica delle API.")
        appendLine()
        appendLine("LIMITI E SICUREZZA")
        appendLine("La scansione è euristica e limitata per dimensione; non ricostruisce tutte le risorse da resources.arsc, non decompila completamente DEX e non crea un call graph.")
        appendLine("Non esegue l'APK, non effettua login, non intercetta traffico e non estrae credenziali.")
        appendLine("Prima di proporre patch servono il sorgente originale oppure una copia decompilata verificabile, le dipendenze e una strategia di test.")
        appendLine("Le modifiche future dovranno essere applicate a una copia/progetto separato, con approvazione esplicita.")
        notes.forEach { appendLine("NOTA: $it") }
    }
}
