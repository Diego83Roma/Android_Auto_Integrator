package com.androidautointegrator

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import android.os.Handler
import android.os.Looper
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import org.json.JSONArray
import org.json.JSONObject
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.security.KeyStore
import java.util.concurrent.Executors
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** AES-GCM encrypted local storage. Keys remain user-supplied and are never committed. */
private class AiApiKeyStore(context: Context) {
    private val prefs = context.getSharedPreferences("ai_provider_keys_v1", Context.MODE_PRIVATE)

    fun save(provider: String, value: String) {
        val safeProvider = providerName(provider)
        if (value.isBlank()) {
            prefs.edit().remove("$safeProvider.iv").remove("$safeProvider.data").apply()
            return
        }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey(safeProvider))
        val encrypted = cipher.doFinal(value.trim().toByteArray(Charsets.UTF_8))
        prefs.edit()
            .putString("$safeProvider.iv", Base64.encodeToString(cipher.iv, Base64.NO_WRAP))
            .putString("$safeProvider.data", Base64.encodeToString(encrypted, Base64.NO_WRAP))
            .apply()
    }

    fun load(provider: String): String {
        val safeProvider = providerName(provider)
        return runCatching {
            val iv = Base64.decode(prefs.getString("$safeProvider.iv", null), Base64.NO_WRAP)
            val data = Base64.decode(prefs.getString("$safeProvider.data", null), Base64.NO_WRAP)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, getOrCreateKey(safeProvider), GCMParameterSpec(128, iv))
            String(cipher.doFinal(data), Charsets.UTF_8)
        }.getOrDefault("")
    }

    private fun providerName(value: String): String = when (value.lowercase()) {
        "openai" -> "openai"
        "gemini" -> "gemini"
        else -> throw IllegalArgumentException("Provider non supportato")
    }

    private fun getOrCreateKey(provider: String): SecretKey {
        val alias = "android_auto_integrator_$provider"
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (store.getKey(alias, null) as? SecretKey)?.let { return it }
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        generator.init(
            KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setKeySize(256)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setRandomizedEncryptionRequired(true)
                .build()
        )
        return generator.generateKey()
    }
}

private object AiConsultationClient {
    private const val SYSTEM_PROMPT = """
Sei un consulente tecnico esperto di Android e Android Auto. Analizza il rapporto statico fornito per QUALSIASI APK, senza presumere che sia Fermata.
Distingui sempre: fatti osservati nel report, indizi, ipotesi e verifiche ancora necessarie.
Separa Media/MediaBrowser, AndroidX Car App, Navigation e Projection: non confondere MediaProjection con Android Auto Projection.
Indica quali componenti o dichiarazioni sembrano presenti, quali potrebbero mancare e quali prove servono. Non dichiarare compatibilità o approvazione Google sulla sola base di indicatori statici.
Proponi prima verifiche read-only, poi eventuali modifiche minime e verificabili. Non suggerire di eseguire codice sconosciuto o di alterare l'APK originale.
Rispondi in italiano con sezioni: Sintesi, Evidenze, Possibili lacune, Verifiche successive, Rischi e limiti.
"""

    fun askOpenAi(apiKey: String, model: String, report: String): String {
        val body = JSONObject()
            .put("model", model.trim())
            .put("instructions", SYSTEM_PROMPT)
            .put("input", "Analizza questo rapporto di Android Auto Integrator:\n\n${report.take(100000)}")
            .put("store", false)
        val response = post(
            "https://api.openai.com/v1/responses",
            mapOf("Authorization" to "Bearer $apiKey"),
            body
        )
        response.optString("output_text").takeIf { it.isNotBlank() }?.let { return it }
        val output = response.optJSONArray("output") ?: JSONArray()
        val texts = mutableListOf<String>()
        for (i in 0 until output.length()) {
            val content = output.optJSONObject(i)?.optJSONArray("content") ?: continue
            for (j in 0 until content.length()) {
                content.optJSONObject(j)?.optString("text")?.takeIf { it.isNotBlank() }?.let { texts += it }
            }
        }
        return texts.joinToString("\n\n").ifBlank { "GPT ha restituito una risposta senza testo leggibile." }
    }

    fun askGemini(apiKey: String, model: String, report: String): String {
        val body = JSONObject()
            .put("systemInstruction", JSONObject().put("parts", JSONArray().put(JSONObject().put("text", SYSTEM_PROMPT))))
            .put("contents", JSONArray().put(
                JSONObject().put("role", "user").put(
                    "parts", JSONArray().put(JSONObject().put("text",
                        "Analizza questo rapporto di Android Auto Integrator:\n\n${report.take(100000)}"))
                )
            ))
        val response = post(
            "https://generativelanguage.googleapis.com/v1beta/models/${model.trim()}:generateContent",
            mapOf("x-goog-api-key" to apiKey),
            body
        )
        val candidates = response.optJSONArray("candidates") ?: JSONArray()
        val parts = candidates.optJSONObject(0)?.optJSONObject("content")?.optJSONArray("parts") ?: JSONArray()
        val texts = mutableListOf<String>()
        for (i in 0 until parts.length()) {
            parts.optJSONObject(i)?.optString("text")?.takeIf { it.isNotBlank() }?.let { texts += it }
        }
        return texts.joinToString("\n\n").ifBlank { "Gemini ha restituito una risposta senza testo leggibile." }
    }

    private fun post(url: String, headers: Map<String, String>, body: JSONObject): JSONObject {
        val connection = (URL(url).openConnection() as HttpURLConnection).apply {
            requestMethod = "POST"
            connectTimeout = 20000
            readTimeout = 90000
            doOutput = true
            setRequestProperty("Content-Type", "application/json; charset=utf-8")
            headers.forEach { (name, value) -> setRequestProperty(name, value) }
        }
        try {
            connection.outputStream.use { it.write(body.toString().toByteArray(Charsets.UTF_8)) }
            val code = connection.responseCode
            val stream = if (code in 200..299) connection.inputStream else connection.errorStream
            val raw = stream?.bufferedReader(Charsets.UTF_8)?.use { it.readText() }.orEmpty()
            if (code !in 200..299) {
                val detail = runCatching { JSONObject(raw).optJSONObject("error")?.optString("message") }.getOrNull()
                throw IOException("HTTP $code: ${detail?.takeIf { it.isNotBlank() } ?: raw.take(500)}")
            }
            return JSONObject(raw)
        } finally {
            connection.disconnect()
        }
    }
}

@Composable
fun AiConsultationPanel(report: String) {
    val context = androidx.compose.ui.platform.LocalContext.current.applicationContext
    val keyStore = remember { AiApiKeyStore(context) }
    val executor = remember { Executors.newFixedThreadPool(2) }
    val mainHandler = remember { Handler(Looper.getMainLooper()) }

    var openAiKey by remember { mutableStateOf(keyStore.load("openai")) }
    var geminiKey by remember { mutableStateOf(keyStore.load("gemini")) }
    var openAiModel by remember { mutableStateOf("gpt-6.2-sol") }
    var geminiModel by remember { mutableStateOf("gemini-3.8-flash") }
    var saveStatus by remember { mutableStateOf("Le chiavi vengono salvate cifrate sul dispositivo.") }
    var openAiResult by remember { mutableStateOf("") }
    var geminiResult by remember { mutableStateOf("") }
    var openAiBusy by remember { mutableStateOf(false) }
    var geminiBusy by remember { mutableStateOf(false) }

    fun validModel(model: String) = model.matches(Regex("[A-Za-z0-9._:-]{3,100}"))

    fun askOpenAi() {
        if (openAiKey.isBlank() || !validModel(openAiModel) || report.isBlank() || openAiBusy) return
        openAiBusy = true
        openAiResult = "GPT sta analizzando il rapporto…"
        val key = openAiKey.trim()
        val model = openAiModel.trim()
        executor.execute {
            val result = runCatching { AiConsultationClient.askOpenAi(key, model, report) }
                .getOrElse { "Errore GPT: ${it.message ?: it.javaClass.simpleName}" }
            mainHandler.post { openAiResult = result; openAiBusy = false }
        }
    }

    fun askGemini() {
        if (geminiKey.isBlank() || !validModel(geminiModel) || report.isBlank() || geminiBusy) return
        geminiBusy = true
        geminiResult = "Gemini sta analizzando il rapporto…"
        val key = geminiKey.trim()
        val model = geminiModel.trim()
        executor.execute {
            val result = runCatching { AiConsultationClient.askGemini(key, model, report) }
                .getOrElse { "Errore Gemini: ${it.message ?: it.javaClass.simpleName}" }
            mainHandler.post { geminiResult = result; geminiBusy = false }
        }
    }

    Card(modifier = Modifier.fillMaxWidth()) {
        Column(
            modifier = Modifier.fillMaxWidth().padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Text("CONSULENZA AI — GPT E GEMINI")
            Text("Le API sono indipendenti dagli abbonamenti ChatGPT e Gemini; l'uso API può avere costi separati.")
            OutlinedTextField(
                value = openAiKey, onValueChange = { openAiKey = it },
                modifier = Modifier.fillMaxWidth(), label = { Text("Chiave API OpenAI") },
                singleLine = true, visualTransformation = PasswordVisualTransformation(),
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password)
            )
            OutlinedTextField(
                value = openAiModel, onValueChange = { openAiModel = it },
                modifier = Modifier.fillMaxWidth(), label = { Text("Modello GPT") }, singleLine = true
            )
            OutlinedTextField(
                value = geminiKey, onValueChange = { geminiKey = it },
                modifier = Modifier.fillMaxWidth(), label = { Text("Chiave API Google Gemini") },
                singleLine = true, visualTransformation = PasswordVisualTransformation(),
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password)
            )
            OutlinedTextField(
                value = geminiModel, onValueChange = { geminiModel = it },
                modifier = Modifier.fillMaxWidth(), label = { Text("Modello Gemini") }, singleLine = true
            )
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(onClick = {
                    saveStatus = runCatching {
                        keyStore.save("openai", openAiKey)
                        keyStore.save("gemini", geminiKey)
                        "Chiavi salvate in forma cifrata. Un campo vuoto rimuove la relativa chiave."
                    }.getOrElse { "Salvataggio non riuscito: ${it.message ?: it.javaClass.simpleName}" }
                }) { Text("Salva chiavi") }
                Button(onClick = {
                    runCatching {
                        keyStore.save("openai", "")
                        keyStore.save("gemini", "")
                        openAiKey = ""; geminiKey = ""
                        saveStatus = "Chiavi eliminate dal dispositivo."
                    }.onFailure { saveStatus = "Eliminazione non riuscita: ${it.message}" }
                }) { Text("Elimina") }
            }
            Text(saveStatus)
            Text("Il rapporto testuale viene inviato solo al provider scelto quando premi un pulsante. L'APK originale non viene caricato.")
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(
                    enabled = openAiKey.isNotBlank() && validModel(openAiModel) && report.isNotBlank() && !openAiBusy,
                    onClick = { askOpenAi() }
                ) { Text(if (openAiBusy) "GPT…" else "Consulta GPT") }
                Button(
                    enabled = geminiKey.isNotBlank() && validModel(geminiModel) && report.isNotBlank() && !geminiBusy,
                    onClick = { askGemini() }
                ) { Text(if (geminiBusy) "Gemini…" else "Consulta Gemini") }
            }
            Button(
                enabled = openAiKey.isNotBlank() && geminiKey.isNotBlank() &&
                    validModel(openAiModel) && validModel(geminiModel) &&
                    report.isNotBlank() && !openAiBusy && !geminiBusy,
                onClick = { askOpenAi(); askGemini() },
                modifier = Modifier.fillMaxWidth()
            ) { Text("Confronta GPT + Gemini") }
            if (openAiBusy || geminiBusy) CircularProgressIndicator()
            if (openAiResult.isNotBlank()) {
                Text("RISPOSTA GPT")
                Text(openAiResult)
            }
            if (geminiResult.isNotBlank()) {
                Text("RISPOSTA GEMINI")
                Text(geminiResult)
            }
            Spacer(modifier = Modifier.height(2.dp))
        }
    }
}
