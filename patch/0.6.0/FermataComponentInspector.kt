package com.androidautointegrator

import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.zip.ZipFile

/**
 * Package-aware, read-only APK inspection.
 * Parses DEX identifier/class-data/code tables to report app-owned classes and
 * direct invoke references to selected manifest components. Never loads APK code.
 */
class FermataComponentInspector {
    private val targets = listOf(
        "me.aap.fermata.auto.CarService",
        "me.aap.fermata.auto.ProjectionActivity",
        "me.aap.fermata.auto.ProjectionService",
        "me.aap.fermata.auto.MirrorService",
        "me.aap.fermata.auto.MirrorServiceFS",
        "me.aap.fermata.ui.activity.MainActivity",
        "me.aap.fermata.media.FermataMediaService"
    )
    private val targetTokens = listOf("CarService", "ProjectionActivity", "ProjectionService",
        "MirrorService", "MirrorServiceFS", "MainActivity", "FermataMediaService")
    private val xmlNameTokens = listOf("automotive", "car", "projection", "mirror", "accessibility", "media", "fermata")

    private data class MethodId(val owner: String, val name: String)
    private data class Edge(val caller: String, val callee: String, val dex: String)

    fun analyze(paths: List<String>): String = buildString {
        val appClasses = linkedSetOf<String>()
        val targetDefinitions = linkedMapOf<String, MutableSet<String>>()
        val edges = linkedSetOf<Edge>()
        val dexNotes = mutableListOf<String>()
        val xmlCandidates = linkedSetOf<String>()
        val xmlHits = linkedMapOf<String, MutableSet<String>>()
        var dexCount = 0
        var xmlCount = 0

        paths.forEachIndexed { apkIndex, path ->
            try {
                ZipFile(path).use { zip ->
                    val entries = zip.entries().asSequence().toList()
                    entries.filter { it.name.matches(Regex("classes(\\d*)\\.dex")) }.forEach { entry ->
                        dexCount++
                        val bytes = zip.getInputStream(entry).use { it.readBounded(64 * 1024 * 1024) }
                        runCatching { inspectDex(bytes, entry.name, appClasses, targetDefinitions, edges) }
                            .onFailure { dexNotes += "${entry.name}: parsing parziale (${it.message ?: it.javaClass.simpleName})" }
                    }
                    val candidates = entries.filter { e ->
                        val n = e.name.lowercase()
                        n == "androidmanifest.xml" ||
                            (n.endsWith(".xml") && (
                                n.startsWith("res/xml/") ||
                                n.startsWith("res/xml-v") ||
                                n.startsWith("assets/") ||
                                xmlNameTokens.any { token -> n.substringAfterLast('/').contains(token) }
                            ))
                    }.sortedWith(compareBy< java.util.zip.ZipEntry >(
                        { if (it.name.equals("AndroidManifest.xml", true)) 0 else 1 },
                        { if (it.name.startsWith("res/xml/")) 0 else 1 },
                        { it.name }
                    ))
                    candidates.take(500).forEach { entry ->
                        xmlCount++
                        xmlCandidates += entry.name
                        val bytes = zip.getInputStream(entry).use { it.readBounded(2 * 1024 * 1024) }
                        val strings = decodeXmlStrings(bytes)
                        val relevant = strings.filter { s ->
                            val l = s.lowercase()
                            targetTokens.any { l.contains(it.lowercase()) } ||
                                listOf("androidx.car.app", "com.google.android.gms.car",
                                    "category_projection", "automotive_app_desc", "car_app",
                                    "navigation", "media", "projection", "mirror", "accessibility")
                                    .any { l.contains(it) }
                        }.take(30)
                        if (relevant.isNotEmpty()) xmlHits.getOrPut(entry.name) { linkedSetOf() }.addAll(relevant)
                    }
                    if (candidates.size > 500) dexNotes += "APK ${apkIndex + 1}: XML candidati limitati a 500."
                }
            } catch (e: Exception) {
                dexNotes += "APK ${apkIndex + 1}: ${e.message ?: e.javaClass.simpleName}"
            }
        }

        appendLine("ANALISI MIRATA FERMATA — CLASSI E COLLEGAMENTI")
        appendLine("Modalità: sola lettura. Nessuna classe APK viene caricata o eseguita.")
        appendLine("DEX esaminati: $dexCount | XML mirati esaminati: $xmlCount")
        appendLine()
        appendLine("CLASSI APP INDIVIDUATE (package me.aap.fermata)")
        if (appClasses.isEmpty()) appendLine("Nessuna classe con package me.aap.fermata individuata nelle definizioni DEX.")
        else appClasses.sorted().take(240).forEach { appendLine("• $it") }
        if (appClasses.size > 240) appendLine("… elenco limitato a 240 classi.")
        appendLine()
        appendLine("COMPONENTI DEL MANIFEST E DEFINIZIONI DEX")
        targets.forEach { target ->
            val found = targetDefinitions[target]
            appendLine("• $target: " + if (found.isNullOrEmpty()) "non trovata come definizione esatta DEX (può essere alias, nome diverso o codice in altro modulo)" else "definita in " + found.joinToString())
        }
        appendLine()
        appendLine("RIFERIMENTI DIRETTI TRA METODI DEX")
        if (edges.isEmpty()) appendLine("Nessun invoke diretto verso i componenti/servizi monitorati riconosciuto nei code item esaminati.")
        else edges.take(300).forEach { appendLine("• ${it.caller} → ${it.callee} [${it.dex}]") }
        if (edges.size > 300) appendLine("… elenco limitato a 300 riferimenti.")
        appendLine()
        appendLine("XML E RISORSE MIRATE")
        if (xmlCandidates.isEmpty()) appendLine("Nessun XML candidato trovato.")
        else xmlCandidates.take(120).forEach { name ->
            val hits = xmlHits[name]
            appendLine("• $name" + if (hits.isNullOrEmpty()) " — nessuna stringa pertinente decodificata" else " — " + hits.joinToString(" | ").take(500))
        }
        if (xmlCandidates.size > 120) appendLine("… elenco limitato a 120 percorsi.")
        appendLine()
        appendLine("COME LEGGERE I RISULTATI")
        appendLine("Le classi elencate sono definizioni DEX nel namespace dell'app; possono comunque essere offuscate o distribuite in più APK.")
        appendLine("I collegamenti sono riferimenti invoke diretti trovati nel bytecode. Non sono un call graph completo e non provano che il percorso venga eseguito.")
        appendLine("Riferimenti indiretti via reflection, JNI, callback, intent risolti a runtime o codice dinamico possono non apparire.")
        appendLine("I nomi dei componenti sono confrontati con le definizioni DEX; un risultato assente non prova che il componente manchi.")
        appendLine("Gli XML sono selezionati per percorso e nomi pertinenti; il parser estrae stringhe/tag testuali ma non risolve resources.arsc.")
        appendLine("Projection Android Auto, AndroidX Car App/NAVIGATION e MediaBrowser restano integrazioni distinte.")
        dexNotes.forEach { appendLine("NOTA: $it") }
    }

    private fun inspectDex(
        data: ByteArray,
        dexName: String,
        appClasses: MutableSet<String>,
        definitions: MutableMap<String, MutableSet<String>>,
        edges: MutableSet<Edge>
    ) {
        require(data.size >= 0x70 && data.copyOfRange(0, 4).contentEquals(byteArrayOf(100, 101, 120, 10))) { "header DEX non valido" }
        val b = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN)
        val strings = readStrings(b, data.size)
        val typeCount = b.getInt(0x40).coerceIn(0, 500000)
        val typeOff = b.getInt(0x44)
        require(valid(typeOff, typeCount.toLong() * 4, data.size)) { "type_ids fuori intervallo" }
        val types = ArrayList<String>(typeCount)
        repeat(typeCount) { types += strings.getOrNull(b.getInt(typeOff + it * 4)).orEmpty() }
        val methodCount = b.getInt(0x58).coerceIn(0, 1000000)
        val methodOff = b.getInt(0x5c)
        require(valid(methodOff, methodCount.toLong() * 8, data.size)) { "method_ids fuori intervallo" }
        val methods = ArrayList<MethodId>(methodCount)
        repeat(methodCount) { i ->
            val p = methodOff + i * 8
            val owner = types.getOrNull(b.getShort(p).toInt() and 0xffff).orEmpty()
            val name = strings.getOrNull(b.getInt(p + 4)).orEmpty()
            methods += MethodId(owner, name)
        }

        val classCount = b.getInt(0x60).coerceIn(0, 500000)
        val classOff = b.getInt(0x64)
        require(valid(classOff, classCount.toLong() * 32, data.size)) { "class_defs fuori intervallo" }
        repeat(classCount) { i ->
            val p = classOff + i * 32
            val descriptor = types.getOrNull(b.getInt(p)).orEmpty()
            val dotted = descriptor.removePrefix("L").removeSuffix(";").replace('/', '.')
            if (dotted.startsWith("me.aap.fermata.")) {
                appClasses += dotted
                targets.firstOrNull { it == dotted }?.let { definitions.getOrPut(it) { linkedSetOf() }.add(dexName) }
            }
            val classDataOff = b.getInt(p + 24)
            if (classDataOff <= 0 || classDataOff >= data.size) return@repeat
            parseClassData(b, data.size, classDataOff, dotted, methods, dexName, edges)
        }
    }

    private fun parseClassData(
        b: ByteBuffer, size: Int, offset: Int, owner: String,
        methods: List<MethodId>, dexName: String, edges: MutableSet<Edge>
    ) {
        var p = offset
        fun uleb(): Int {
            var result = 0
            var shift = 0
            while (p < size && shift <= 28) {
                val v = b.get(p++).toInt() and 0xff
                result = result or ((v and 0x7f) shl shift)
                if ((v and 0x80) == 0) return result
                shift += 7
            }
            throw IllegalArgumentException("ULEB128 non valido")
        }
        val staticFields = uleb()
        val instanceFields = uleb()
        val directMethods = uleb().coerceAtMost(100000)
        val virtualMethods = uleb().coerceAtMost(100000)
        repeat((staticFields + instanceFields).coerceAtMost(200000)) { uleb(); uleb() }
        fun readMethods(count: Int) {
            var methodIndex = 0
            repeat(count) {
                methodIndex += uleb()
                uleb() // access flags
                val codeOff = uleb()
                val method = methods.getOrNull(methodIndex) ?: return@repeat
                if (owner.startsWith("me.aap.fermata." ) && codeOff > 0 && codeOff + 16 <= size) {
                    scanCode(b, size, codeOff, owner + "#" + method.name, methods, dexName, edges)
                }
            }
        }
        readMethods(directMethods)
        readMethods(virtualMethods)
    }

    private fun scanCode(
        b: ByteBuffer, size: Int, codeOff: Int, caller: String,
        methods: List<MethodId>, dexName: String, edges: MutableSet<Edge>
    ) {
        if (codeOff < 0 || codeOff + 16 > size) return
        val insnsSize = b.getInt(codeOff + 12).coerceIn(0, (size - codeOff - 16) / 2)
        var i = 0
        while (i < insnsSize) {
            val word = b.getShort(codeOff + 16 + i * 2).toInt() and 0xffff
            val opcode = word and 0xff
            if (opcode in 0x6e..0x72 || opcode in 0x74..0x78 ||
                opcode == 0xfa || opcode == 0xfb) {
                if (i + 1 < insnsSize) {
                    val methodIndex = b.getShort(codeOff + 16 + (i + 1) * 2).toInt() and 0xffff
                    val target = methods.getOrNull(methodIndex)
                    if (target != null) {
                        val targetName = target.owner.removePrefix("L").removeSuffix(";").replace('/', '.') + "#" + target.name
                        if (target.owner.contains("fermata", true) ||
                            targetTokens.any { target.owner.contains(it, true) || target.name.contains(it, true) }) {
                            edges += Edge(caller, targetName, dexName)
                        }
                    }
                }
            }
            i += instructionWidth(opcode, word, b, codeOff + 16 + i * 2, size)
        }
    }

    private fun instructionWidth(op: Int, word: Int, b: ByteBuffer, at: Int, size: Int): Int = when (op) {
        0x00 -> if ((word ushr 8) == 1) 4 else if ((word ushr 8) == 2) 2 else 1
        in 0x01..0x06, in 0x0a..0x12, in 0x1d..0x1e, in 0x27..0x28,
        in 0x7b..0x8f, in 0xb0..0xcf -> 1
        in 0x02..0x05, 0x13, 0x15, 0x16, 0x19, 0x1a, 0x1c, 0x1f, 0x20, 0x22, 0x23,
        0x29, in 0x2d..0x3d, in 0x44..0x6d, in 0x90..0xaf, in 0xd0..0xe2,
        0xfe, 0xff -> 2
        0x14, 0x17, 0x1b, 0x24, 0x25, 0x26, 0x2a, 0x2b, 0x2c,
        in 0x6e..0x72, in 0x74..0x78, 0xfc, 0xfd -> 3
        0xfa, 0xfb -> 4
        else -> 1
    }.coerceAtLeast(1)

    private fun readStrings(b: ByteBuffer, size: Int): List<String> {
        val count = b.getInt(0x38).coerceIn(0, 1000000)
        val off = b.getInt(0x3c)
        require(valid(off, count.toLong() * 4, size)) { "string_ids fuori intervallo" }
        val out = ArrayList<String>(count)
        repeat(count) { i ->
            var p = b.getInt(off + i * 4)
            if (p !in 0 until size) { out += ""; return@repeat }
            var shift = 0
            while (p < size && shift <= 28) {
                val v = b.get(p++).toInt() and 0xff
                if ((v and 0x80) == 0) break
                shift += 7
            }
            val start = p
            while (p < size && b.get(p).toInt() != 0 && p - start < 8192) p++
            out += dataSlice(b, start, p).toString(Charsets.UTF_8)
        }
        return out
    }

    private fun dataSlice(b: ByteBuffer, start: Int, end: Int): ByteArray =
        ByteArray((end - start).coerceAtLeast(0)) { b.get(start + it) }

    private fun decodeXmlStrings(bytes: ByteArray): List<String> {
        if (bytes.isEmpty()) return emptyList()
        val text = bytes.toString(Charsets.UTF_8)
        if (text.trimStart().startsWith("<")) return Regex("[A-Za-z0-9_.$:/-]{3,}").findAll(text).map { it.value }.toList()
        val out = linkedSetOf<String>()
        Regex("[A-Za-z0-9_.$:/-]{3,}").findAll(text).take(1000).forEach { out += it.value }
        if (bytes.size >= 8) {
            runCatching {
                val b = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
                var off = 0
                while (off + 8 <= bytes.size) {
                    val type = b.getShort(off).toInt() and 0xffff
                    val chunk = b.getInt(off + 4)
                    if (chunk < 8 || off.toLong() + chunk > bytes.size) break
                    if (type == 1 && chunk >= 28) {
                        val count = b.getInt(off + 8).coerceIn(0, 200000)
                        val flags = b.getInt(off + 16)
                        val stringsStart = b.getInt(off + 20)
                        val utf8 = flags and 0x100 != 0
                        val base = off + 28
                        if (base.toLong() + count.toLong() * 4 > off + chunk) break
                        repeat(count) { n ->
                            val p = off + stringsStart + b.getInt(base + n * 4)
                            if (p in off until off + chunk) {
                                if (utf8) {
                                    var q = p
                                    fun len8(): Int {
                                        val v = b.get(q++).toInt() and 255
                                        return if (v and 128 == 0) v else ((v and 127) shl 8) or (b.get(q++).toInt() and 255)
                                    }
                                    len8()
                                    val len = len8().coerceIn(0, 4096)
                                    val end = (q + len).coerceAtMost(off + chunk)
                                    val s = ByteArray(end - q) { b.get(q + it) }.toString(Charsets.UTF_8)
                                    if (s.isNotBlank()) out += s
                                } else {
                                    var q = p
                                    if (q + 2 <= off + chunk) {
                                        val len = (b.getShort(q).toInt() and 0xffff).coerceAtMost(2048); q += 2
                                        val end = (q + len * 2).coerceAtMost(off + chunk)
                                        val chars = CharArray((end - q) / 2) { b.getShort(q + it * 2).toInt().toChar() }
                                        val s = String(chars)
                                        if (s.isNotBlank()) out += s
                                    }
                                }
                            }
                        }
                    }
                    off += chunk
                }
            }
        }
        return out.toList()
    }

    private fun valid(off: Int, length: Long, size: Int) = off >= 0 && length >= 0 && off.toLong() + length <= size.toLong()

    private fun java.io.InputStream.readBounded(max: Int): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        val buf = ByteArray(8192)
        var remaining = max
        while (remaining > 0) {
            val n = read(buf, 0, minOf(buf.size, remaining))
            if (n <= 0) break
            out.write(buf, 0, n)
            remaining -= n
        }
        return out.toByteArray()
    }
}
