package com.androidautointegrator

import android.util.Xml
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.zip.ZipFile

/** Read-only static inspection. APK classes are never loaded or executed. */
class StaticApkInspector {
    private val keywords = listOf(
        "androidx.car.app", "com.google.android.gms.car", "category_projection",
        "projection", "media", "navigation", "automotive", "mirror",
        "carappservice", "mediasession", "mediabrowser", "fermata"
    )

    fun analyze(paths: List<String>): String = buildString {
        val dexFindings = linkedSetOf<String>()
        val xmlFindings = linkedSetOf<String>()
        val notes = mutableListOf<String>()
        var dexCount = 0
        var xmlCount = 0
        paths.forEachIndexed { index, path ->
            try {
                ZipFile(path).use { zip ->
                    val entries = zip.entries().asSequence().toList()
                    entries.filter { it.name.matches(Regex("classes(\\d*)\\.dex")) }.forEach { entry ->
                        dexCount++
                        val data = zip.getInputStream(entry).use { it.readBounded(64 * 1024 * 1024) }
                        dexFindings.addAll(inspectDex(data, entry.name))
                    }
                    entries.filter {
                        it.name == "AndroidManifest.xml" ||
                            (it.name.endsWith(".xml", true) &&
                                (it.name.startsWith("res/") || it.name.startsWith("assets/")))
                    }.take(300).forEach { entry ->
                        xmlCount++
                        val data = zip.getInputStream(entry).use { it.readBounded(4 * 1024 * 1024) }
                        xmlFindings.addAll(inspectXml(data, entry.name))
                    }
                    if (entries.count { it.name.endsWith(".xml", true) } > 300)
                        notes += "FILE " + (index + 1) + ": XML limitati ai primi 300 elementi."
                }
            } catch (e: Exception) {
                notes += "FILE " + (index + 1) + ": analisi statica parziale: " + (e.message ?: e.javaClass.simpleName)
            }
        }
        appendLine("ANALISI STATICA DEX E XML")
        appendLine("Modalità: sola lettura; nessun codice dell'APK viene caricato o eseguito.")
        appendLine("DEX esaminati: " + dexCount)
        appendLine("File XML esaminati: " + xmlCount)
        appendLine()
        appendLine("RIFERIMENTI DEX")
        if (dexFindings.isEmpty()) appendLine("Nessun riferimento pertinente individuato nelle tabelle DEX leggibili.")
        else dexFindings.take(160).forEach { appendLine("• " + it) }
        if (dexFindings.size > 160) appendLine("… elenco limitato a 160 riferimenti.")
        appendLine()
        appendLine("ELEMENTI XML DECODIFICATI")
        if (xmlFindings.isEmpty()) appendLine("Nessun elemento XML pertinente individuato o decodificabile.")
        else xmlFindings.take(160).forEach { appendLine("• " + it) }
        if (xmlFindings.size > 160) appendLine("… elenco limitato a 160 elementi.")
        notes.forEach { appendLine(it) }
        appendLine()
        appendLine("INTERPRETAZIONE E LIMITI")
        appendLine("I riferimenti DEX derivano da stringhe, descrittori di classe e nomi presenti nelle tabelle; non sono una decompilazione completa.")
        appendLine("Non viene ricostruito il flusso delle chiamate né dimostrato che un metodo venga eseguito.")
        appendLine("Gli XML binari sono decodificati per stringhe, tag e attributi; i riferimenti alle risorse non sono risolti tramite resources.arsc.")
        appendLine("Un riferimento a Projection, Media o Car App è un indizio statico, non prova di funzionamento o approvazione Android Auto.")
        appendLine("Capacità dichiarate, codice individuato e funzioni verificate sul dispositivo restano categorie distinte.")
    }

    private fun inspectDex(bytes: ByteArray, fileName: String): Set<String> {
        val out = linkedSetOf<String>()
        if (bytes.size < 0x70 || !bytes.copyOfRange(0, 4).contentEquals(byteArrayOf(100, 101, 120, 10))) {
            out += fileName + ": intestazione DEX non riconosciuta."
            return out
        }
        val b = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        val strings = readTableStrings(b, bytes.size)
        val typeCount = safeInt(b, 0x40)
        val typeOff = safeInt(b, 0x44)
        val types = mutableListOf<String>()
        if (typeCount in 0..500000 && validRange(typeOff, typeCount.toLong() * 4, bytes.size)) {
            repeat(typeCount) { i ->
                val stringIndex = b.getInt(typeOff + i * 4)
                types += strings.getOrNull(stringIndex).orEmpty()
            }
        }
        types.filter { hasKeyword(it) }.take(100).forEach { out += fileName + " classe/tipo: " + it }
        val methodCount = safeInt(b, 0x58)
        val methodOff = safeInt(b, 0x5c)
        if (methodCount in 0..1000000 && validRange(methodOff, methodCount.toLong() * 8, bytes.size)) {
            repeat(methodCount) { i ->
                val p = methodOff + i * 8
                val classIndex = b.getShort(p).toInt() and 0xffff
                val nameIndex = b.getInt(p + 4)
                val owner = types.getOrNull(classIndex).orEmpty()
                val name = strings.getOrNull(nameIndex).orEmpty()
                if (hasKeyword(owner) || hasKeyword(name))
                    out += fileName + " metodo: " + owner + "->" + name
            }
        }
        strings.forEach { value ->
            if (value.length in 4..240 && hasKeyword(value))
                out += fileName + " string: " + value.take(220)
        }
        return out
    }

    private fun readTableStrings(b: ByteBuffer, size: Int): List<String> {
        val count = safeInt(b, 0x38)
        val off = safeInt(b, 0x3c)
        if (count !in 0..1000000 || !validRange(off, count.toLong() * 4, size)) return emptyList()
        val result = ArrayList<String>(count)
        repeat(count) { i ->
            val stringOff = safeInt(b, off + i * 4)
            if (stringOff !in 0 until size) result += ""
            else {
                var cursor = stringOff
                var shift = 0
                var length = 0
                while (cursor < size && shift <= 28) {
                    val value = b.get(cursor++).toInt() and 0xff
                    length = length or ((value and 0x7f) shl shift)
                    if ((value and 0x80) == 0) break
                    shift += 7
                }
                val end = (cursor + length).coerceAtMost(size)
                val data = ByteArray((end - cursor).coerceAtLeast(0))
                for (j in data.indices) data[j] = b.get(cursor + j)
                result += data.toString(Charsets.UTF_8)
            }
        }
        return result
    }

    private fun inspectXml(bytes: ByteArray, fileName: String): Set<String> {
        val out = linkedSetOf<String>()
        if (bytes.isEmpty()) return out
        if (bytes[0].toInt().toChar() == '<') {
            bytes.toString(Charsets.UTF_8).lineSequence()
                .filter { hasKeyword(it) }.take(30)
                .forEach { out += fileName + ": " + it.trim().take(240) }
            return out
        }
        try {
            val b = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
            var offset = 0
            var strings: List<String> = emptyList()
            while (offset + 8 <= bytes.size) {
                val type = u16(b, offset)
                val headerSize = u16(b, offset + 2)
                val chunkSize = safeInt(b, offset + 4)
                if (chunkSize < 8 || offset.toLong() + chunkSize > bytes.size || headerSize < 8) break
                if (type == 0x0001 && chunkSize >= 28) {
                    strings = readStringPool(b, offset, chunkSize)
                } else if (type == 0x0102 && chunkSize >= 36 && strings.isNotEmpty()) {
                    val tag = strings.getOrNull(safeInt(b, offset + 20)).orEmpty()
                    val attrStart = u16(b, offset + 24)
                    val attrSize = u16(b, offset + 26)
                    val attrCount = u16(b, offset + 28).coerceAtMost(100)
                    val attrs = mutableListOf<String>()
                    if (attrSize >= 20) {
                        val base = offset + 16 + attrStart
                        repeat(attrCount) { i ->
                            val p = base + i * attrSize
                            if (p + 20 <= offset + chunkSize) {
                                val name = strings.getOrNull(safeInt(b, p + 4)).orEmpty()
                                val raw = safeInt(b, p + 8)
                                val typedType = b.get(p + 15).toInt() and 0xff
                                val typedData = safeInt(b, p + 16)
                                val value = if (raw >= 0) strings.getOrNull(raw).orEmpty()
                                    else if (typedType == 0x03) strings.getOrNull(typedData).orEmpty() else ""
                                if (hasKeyword(name) || hasKeyword(value)) attrs += name + "=" + value
                            }
                        }
                    }
                    if (hasKeyword(tag) || attrs.isNotEmpty())
                        out += fileName + ": <" + tag + " " + attrs.joinToString(" ") + ">"
                }
                offset += chunkSize
            }
        } catch (_: Exception) {
            // Unsupported or malformed binary XML remains unclassified.
        }
        return out
    }

    private fun readStringPool(b: ByteBuffer, start: Int, size: Int): List<String> {
        val count = safeInt(b, start + 8).coerceIn(0, 200000)
        val flags = safeInt(b, start + 16)
        val stringsStart = safeInt(b, start + 20)
        val utf8 = (flags and 0x100) != 0
        val offsetsBase = start + 28
        if (!validRange(offsetsBase, count.toLong() * 4, start + size)) return emptyList()
        val result = ArrayList<String>(count)
        repeat(count) { i ->
            val relative = safeInt(b, offsetsBase + i * 4)
            val p = start + stringsStart + relative
            if (p < start || p >= start + size) result += ""
            else if (utf8) {
                val (_, afterChars) = length8(b, p, start + size)
                val (byteLength, dataStart) = length8(b, afterChars, start + size)
                val end = (dataStart + byteLength).coerceAtMost(start + size)
                val data = ByteArray((end - dataStart).coerceAtLeast(0))
                for (j in data.indices) data[j] = b.get(dataStart + j)
                result += data.toString(Charsets.UTF_8)
            } else {
                val (charLength, dataStart) = length16(b, p, start + size)
                val end = (dataStart + charLength * 2).coerceAtMost(start + size)
                val chars = CharArray(((end - dataStart) / 2).coerceAtLeast(0))
                for (j in chars.indices) chars[j] = b.getShort(dataStart + j * 2).toInt().toChar()
                result += String(chars)
            }
        }
        return result
    }

    private fun length8(b: ByteBuffer, at: Int, limit: Int): Pair<Int, Int> {
        if (at >= limit) return 0 to at
        val first = b.get(at).toInt() and 0xff
        return if ((first and 0x80) == 0) first to at + 1
        else if (at + 1 < limit) (((first and 0x7f) shl 8) or (b.get(at + 1).toInt() and 0xff)) to at + 2
        else 0 to at + 1
    }

    private fun length16(b: ByteBuffer, at: Int, limit: Int): Pair<Int, Int> {
        if (at + 2 > limit) return 0 to at
        val first = u16(b, at)
        return if ((first and 0x8000) == 0) first to at + 2
        else if (at + 4 <= limit) (((first and 0x7fff) shl 16) or u16(b, at + 2)) to at + 4
        else 0 to at + 2
    }

    private fun hasKeyword(value: String): Boolean {
        val lower = value.lowercase()
        return keywords.any { lower.contains(it) }
    }

    private fun safeInt(b: ByteBuffer, offset: Int): Int =
        if (offset >= 0 && offset + 4 <= b.limit()) b.getInt(offset) else -1

    private fun u16(b: ByteBuffer, offset: Int): Int =
        if (offset >= 0 && offset + 2 <= b.limit()) b.getShort(offset).toInt() and 0xffff else 0

    private fun validRange(offset: Int, length: Long, limit: Int): Boolean =
        offset >= 0 && length >= 0 && offset.toLong() + length <= limit.toLong()

    private fun java.io.InputStream.readBounded(maxBytes: Int): ByteArray {
        val output = ByteArrayOutputStream()
        val buffer = ByteArray(8192)
        while (true) {
            val n = read(buffer)
            if (n < 0) break
            if (output.size() + n > maxBytes)
                throw IllegalArgumentException("elemento archivio oltre il limite di " + maxBytes + " byte")
            output.write(buffer, 0, n)
        }
        return output.toByteArray()
    }
}
