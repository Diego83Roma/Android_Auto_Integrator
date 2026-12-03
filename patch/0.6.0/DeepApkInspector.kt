package com.androidautointegrator

import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.Locale
import java.util.zip.ZipFile

/**
 * Deeper read-only APK inspection. It inventories every ZIP entry and scans
 * bounded textual/binary content and DEX string/type/method tables.
 * It never loads or executes APK code and redacts secret-like values.
 */
class DeepApkInspector {
    private data class Signal(val label: String, val markers: List<String>)

    private val signals = listOf(
        Signal("Android Auto Projection", listOf(
            "com.google.android.gms.car.category.category_projection",
            "category_projection", "projectionactivity", "projectionservice",
            "mediaprojectionmanager"
        )),
        Signal("AndroidX Car App", listOf(
            "androidx.car.app.carappservice", "carappservice",
            "navigation_templates", "navigationtemplates"
        )),
        Signal("Media browser/session", listOf(
            "mediabrowserservice", "mediabrowserservicecompat",
            "mediasession", "media_session", "action_media_button"
        )),
        Signal("MediaProjection Android", listOf(
            "android.media.projection", "mediaprojection"
        )),
        Signal("Intent e collegamenti tra componenti", listOf(
            "startactivity", "startservice", "bindservice",
            "pendingintent", "componentname", "intent-filter"
        )),
        Signal("Rete e servizi locali", listOf(
            "127.0.0.1", "localhost", "jsonrpc", "websocket",
            "https://", "http://", "retrofit", "okhttp"
        )),
        Signal("Librerie e caricamento dinamico", listOf(
            "system.loadlibrary", "dexclassloader", "pathclassloader",
            "loadurl", "libvlc", "libonnxruntime"
        ))
    )

    fun analyze(paths: List<String>): String = buildString {
        val extensionCounts = sortedMapOf<String, Int>()
        val pathFindings = linkedMapOf<String, MutableSet<String>>()
        val contentFindings = linkedMapOf<String, MutableSet<String>>()
        val dexFindings = linkedMapOf<String, MutableSet<String>>()
        val archiveFindings = linkedSetOf<String>()
        val notes = mutableListOf<String>()
        var totalEntries = 0
        var totalInspectedBytes = 0L
        var dexFiles = 0
        var xmlFiles = 0
        var rawFiles = 0
        var databaseFiles = 0
        var nativeFiles = 0
        var embeddedArchives = 0
        val maxEntries = 12000
        val maxTotalBytes = 96L * 1024L * 1024L
        val maxEntryBytes = 8 * 1024 * 1024

        paths.forEachIndexed { apkIndex, path ->
            try {
                ZipFile(path).use { zip ->
                    val entries = zip.entries().asSequence().toList()
                    totalEntries += entries.size
                    if (entries.size > maxEntries) notes += "APK ${apkIndex + 1}: inventario limitato ai primi ${maxEntries} elementi."
                    entries.take(maxEntries).forEach { entry ->
                        if (entry.isDirectory) return@forEach
                        val name = entry.name
                        val lower = name.lowercase(Locale.ROOT)
                        val ext = lower.substringAfterLast('.', "").ifBlank { "[senza estensione]" }
                        extensionCounts[ext] = (extensionCounts[ext] ?: 0) + 1
                        if (lower.matches(Regex(".*classes(\\d*)\\.dex"))) dexFiles++
                        if (lower.endsWith(".xml")) xmlFiles++
                        if (lower.startsWith("res/raw/") || lower.startsWith("assets/")) rawFiles++
                        if (lower.endsWith(".db") || lower.endsWith(".sqlite") || lower.endsWith(".sqlite3")) databaseFiles++
                        if (lower.startsWith("lib/") && lower.endsWith(".so")) nativeFiles++
                        if (lower.endsWith(".zip") || lower.endsWith(".jar") || lower.endsWith(".apk") ||
                            lower.endsWith(".aar") || lower.endsWith(".obb")) {
                            embeddedArchives++
                            archiveFindings += name
                        }

                        val nameLower = lower
                        signals.forEach { signal ->
                            if (signal.markers.any { nameLower.contains(it) }) {
                                pathFindings.getOrPut(signal.label) { linkedSetOf() }.add(name.take(180))
                            }
                        }

                        val remaining = maxTotalBytes - totalInspectedBytes
                        if (remaining <= 0L) return@forEach
                        val cap = minOf(maxEntryBytes.toLong(), remaining, entry.size.takeIf { it >= 0 } ?: maxEntryBytes.toLong()).toInt()
                        if (cap <= 0) return@forEach
                        val data = zip.getInputStream(entry).use { it.readBounded(cap) }
                        totalInspectedBytes += data.size
                        if (data.isEmpty()) return@forEach

                        val text = decodeStrings(data)
                        val lowerText = text.lowercase(Locale.ROOT)
                        signals.forEach { signal ->
                            val hits = signal.markers.filter { lowerText.contains(it) }
                            if (hits.isNotEmpty()) {
                                val bucket = if (lower.endsWith(".dex")) dexFindings else contentFindings
                                bucket.getOrPut(signal.label) { linkedSetOf() }.add(
                                    "${name.take(120)} — ${hits.distinct().take(5).joinToString(", ")}"
                                )
                            }
                        }
                        if (lower.endsWith(".dex")) {
                            dexFindings.getOrPut("Descrittori e nomi DEX") { linkedSetOf() }
                                .addAll(extractDexIdentifiers(data, name).take(80))
                        }
                        if (isEmbeddedArchive(data)) {
                            embeddedArchives++
                            archiveFindings += "${name} (firma archivio incorporato)"
                        }
                        if (looksLikeSecret(text)) {
                            contentFindings.getOrPut("Valori sensibili potenziali (oscurati)") { linkedSetOf() }
                                .add("${name} — possibile stringa simile a token/chiave; valore non mostrato")
                        }
                    }
                    if (entries.size > maxEntries) notes += "APK ${apkIndex + 1}: alcuni elementi non sono stati esaminati."
                }
            } catch (e: Exception) {
                notes += "APK ${apkIndex + 1}: lettura approfondita parziale: ${e.message ?: e.javaClass.simpleName}"
            }
        }

        appendLine("ANALISI APPROFONDITA DEI CONTENUTI INTERNI")
        appendLine("Modalità: sola lettura; codice APK mai caricato o eseguito.")
        appendLine("Voci ZIP trovate: $totalEntries")
        appendLine("Byte effettivamente esaminati: $totalInspectedBytes")
        appendLine("DEX: $dexFiles | XML: $xmlFiles | assets/res/raw: $rawFiles")
        appendLine("Database/SQLite individuati: $databaseFiles | librerie native: $nativeFiles")
        appendLine("Archivi incorporati o potenziali: $embeddedArchives")
        appendLine()
        appendLine("INVENTARIO PER TIPO DI FILE")
        extensionCounts.entries.sortedByDescending { it.value }.take(45).forEach {
            appendLine("• .${it.key}: ${it.value}")
        }
        if (extensionCounts.size > 45) appendLine("… altre estensioni omesse dal riepilogo.")
        appendLine()
        appendLine("ARCHIVI E CONTENITORI INTERNI")
        if (archiveFindings.isEmpty()) appendLine("Nessun archivio incorporato riconosciuto dai nomi o dalle firme.")
        else archiveFindings.take(80).forEach { appendLine("• $it") }
        if (archiveFindings.size > 80) appendLine("… elenco limitato a 80 elementi.")
        appendLine()
        appendLine("INDIZI TROVATI NEI PERCORSI DEI FILE")
        if (pathFindings.isEmpty()) appendLine("Nessun percorso interno corrisponde alle categorie monitorate.")
        pathFindings.forEach { (label, items) ->
            appendLine("[$label]")
            items.take(20).forEach { appendLine("• $it") }
        }
        appendLine()
        appendLine("RIFERIMENTI TROVATI NEL CONTENUTO")
        if (contentFindings.isEmpty()) appendLine("Nessun riferimento testuale pertinente individuato nei byte esaminati.")
        contentFindings.forEach { (label, items) ->
            appendLine("[$label]")
            items.take(25).forEach { appendLine("• $it") }
        }
        appendLine()
        appendLine("RIFERIMENTI DEX")
        if (dexFindings.isEmpty()) appendLine("Nessun riferimento DEX pertinente individuato nei dati leggibili.")
        dexFindings.forEach { (label, items) ->
            appendLine("[$label]")
            items.take(45).forEach { appendLine("• $it") }
        }
        appendLine()
        appendLine("PUNTI DA VERIFICARE PER CAPIRE COSA PUÒ MANCARE")
        val projectionManifest = (pathFindings["Android Auto Projection"]?.isNotEmpty() == true) ||
            (contentFindings["Android Auto Projection"]?.isNotEmpty() == true)
        val projectionDex = dexFindings["Android Auto Projection"]?.isNotEmpty() == true
        val carApp = pathFindings["AndroidX Car App"]?.isNotEmpty() == true ||
            contentFindings["AndroidX Car App"]?.isNotEmpty() == true ||
            dexFindings["AndroidX Car App"]?.isNotEmpty() == true
        val media = pathFindings["Media browser/session"]?.isNotEmpty() == true ||
            contentFindings["Media browser/session"]?.isNotEmpty() == true ||
            dexFindings["Media browser/session"]?.isNotEmpty() == true
        appendLine("• Projection: ${if (projectionManifest) "dichiarazioni/riferimenti trovati" else "nessuna dichiarazione/riferimento riconosciuto"}; DEX: ${if (projectionDex) "riferimenti trovati" else "non individuati nei dati esaminati"}.")
        appendLine("• Car App: ${if (carApp) "riferimenti trovati" else "riferimenti non individuati"}.")
        appendLine("• Media browser/session: ${if (media) "riferimenti trovati" else "riferimenti non individuati"}.")
        appendLine("• Confrontare questi risultati con Manifest, intent-filter, componenti e test reali: un riferimento assente non dimostra da solo che una funzione manchi.")
        appendLine("• Se una funzione è dichiarata ma non si trovano riferimenti DEX coerenti, verificare split APK, librerie native, codice offuscato o caricamento dinamico.")
        notes.forEach { appendLine("NOTA: $it") }
        appendLine()
        appendLine("LIMITI")
        appendLine("L'analisi esamina tutti i nomi ZIP entro il limite indicato e contenuti leggibili entro budget; non garantisce di coprire ogni byte dell'APK.")
        appendLine("Non estrae il contenuto dei database, non risolve resources.arsc, non decompila completamente DEX e non ricostruisce un call graph.")
        appendLine("Archivi incorporati sono segnalati ma non estratti né eseguiti. Contenuti cifrati/offuscati non sono decifrati.")
        appendLine("Valori simili a segreti sono solo segnalati e oscurati: non vengono riportati token o credenziali.")
        appendLine("Gli esiti indicano piste di verifica, non provano funzionalità, raccolta dati o compatibilità/policy Android Auto.")
    }

    private fun decodeStrings(data: ByteArray): String {
        val utf8 = data.toString(Charsets.UTF_8)
        val utf16 = if (data.size >= 2) runCatching { data.toString(Charsets.UTF_16LE) }.getOrDefault("") else ""
        return (utf8 + "\n" + utf16).replace(Regex("[^\\x09\\x0A\\x0D\\x20-\\x7E\\u00A0-\\uFFFF]"), " ")
    }

    private fun extractDexIdentifiers(data: ByteArray, fileName: String): List<String> {
        if (data.size < 0x70 || !data.copyOfRange(0, 4).contentEquals(byteArrayOf(100, 101, 120, 10))) return emptyList()
        return runCatching {
            val b = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN)
            val stringCount = b.getInt(0x38).coerceIn(0, 500000)
            val stringOff = b.getInt(0x3c)
            if (stringOff < 0 || stringOff.toLong() + stringCount.toLong() * 4 > data.size) return@runCatching emptyList()
            val strings = ArrayList<String>(stringCount)
            repeat(stringCount) { i ->
                val off = b.getInt(stringOff + i * 4)
                if (off !in 0 until data.size) {
                    strings += ""
                } else {
                    var p = off
                    var shift = 0
                    while (p < data.size && shift < 35) {
                        val v = data[p++].toInt() and 0xff
                        if ((v and 0x80) == 0) break
                        shift += 7
                    }
                    val start = p
                    while (p < data.size && data[p].toInt() != 0 && p - start < 4096) p++
                    strings += data.copyOfRange(start, p).toString(Charsets.UTF_8)
                }
            }
            val typeCount = b.getInt(0x40).coerceIn(0, 500000)
            val typeOff = b.getInt(0x44)
            val types = ArrayList<String>(typeCount)
            if (typeOff >= 0 && typeOff.toLong() + typeCount.toLong() * 4 <= data.size) {
                repeat(typeCount) { i -> types += strings.getOrNull(b.getInt(typeOff + i * 4)).orEmpty() }
            }
            val hits = linkedSetOf<String>()
            types.filter { it.startsWith("L") && it.endsWith(";") &&
                listOf("fermata", "car", "projection", "media", "mirror", "navigation").any { k -> it.contains(k, true) }
            }.take(35).forEach { hits += "$fileName tipo: $it" }

            val methodCount = b.getInt(0x58).coerceIn(0, 800000)
            val methodOff = b.getInt(0x5c)
            if (methodOff >= 0 && methodOff.toLong() + methodCount.toLong() * 8 <= data.size) {
                repeat(methodCount) { i ->
                    val p = methodOff + i * 8
                    val owner = types.getOrNull(b.getShort(p).toInt() and 0xffff).orEmpty()
                    val method = strings.getOrNull(b.getInt(p + 4)).orEmpty()
                    if (listOf("projection", "car", "media", "mirror", "navigation", "intent").any { k ->
                            owner.contains(k, true) || method.contains(k, true)
                        }) hits += "$fileName metodo: $owner->$method"
                }
            }
            hits.toList()
        }.getOrDefault(emptyList())
    }

    private fun isEmbeddedArchive(data: ByteArray): Boolean =
        data.size >= 4 && data[0] == 0x50.toByte() && data[1] == 0x4b.toByte() &&
            data[2] in byteArrayOf(0x03, 0x05, 0x07).map { it.toByte() } &&
            data[3] in byteArrayOf(0x04, 0x06, 0x08).map { it.toByte() }

    private fun looksLikeSecret(text: String): Boolean {
        val patterns = listOf(
            Regex("(?i)(api[_-]?key|access[_-]?token|client[_-]?secret|password|passwd)\\s*[:=]\\s*['\\\"]?[^\\s'\\\"]{12,}"),
            Regex("(?i)-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----"),
            Regex("(?i)AIza[0-9A-Za-z_-]{30,}"),
            Regex("(?i)gh[pousr]_[A-Za-z0-9_]{25,}")
        )
        return patterns.any { it.containsMatchIn(text) }
    }

    private fun java.io.InputStream.readBounded(limit: Int): ByteArray {
        val out = ByteArrayOutputStream(minOf(limit, 64 * 1024))
        val buffer = ByteArray(16 * 1024)
        var remaining = limit
        while (remaining > 0) {
            val count = read(buffer, 0, minOf(buffer.size, remaining))
            if (count <= 0) break
            out.write(buffer, 0, count)
            remaining -= count
        }
        return out.toByteArray()
    }
}
