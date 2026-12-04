package com.androidautointegrator

import android.content.Context
import android.os.Handler
import android.os.Looper
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import com.google.ai.edge.litertlm.Backend
import com.google.ai.edge.litertlm.Conversation
import com.google.ai.edge.litertlm.ConversationConfig
import com.google.ai.edge.litertlm.Contents
import com.google.ai.edge.litertlm.Engine
import com.google.ai.edge.litertlm.EngineConfig
import java.io.File
import java.io.FileOutputStream
import java.net.HttpURLConnection
import java.net.URL
import java.util.concurrent.Executors
import kotlinx.coroutines.flow.collect
import kotlinx.coroutines.runBlocking

private const val LOCAL_MODEL_FILE = "Qwen3-0.6B.litertlm"
private const val LOCAL_MODEL_URL =
    "https://huggingface.co/litert-community/Qwen3-0.6B/resolve/main/Qwen3-0.6B.litertlm"
private const val MAX_LOCAL_PROMPT_CHARS = 24000

@Composable
fun OnDeviceAiPanel(report: String) {
    val context = LocalContext.current
    val mainHandler = remember { Handler(Looper.getMainLooper()) }
    val executor = remember { Executors.newSingleThreadExecutor() }
    var status by remember { mutableStateOf("AI locale non ancora installata.") }
    var progress by remember { mutableFloatStateOf(0f) }
    var downloading by remember { mutableStateOf(false) }
    var ready by remember { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }
    var answer by remember { mutableStateOf("") }
    var error by remember { mutableStateOf<String?>(null) }
    var engine by remember { mutableStateOf<Engine?>(null) }
    var conversation by remember { mutableStateOf<Conversation?>(null) }

    DisposableEffect(Unit) {
        onDispose {
            executor.execute {
                runCatching { conversation?.close() }
                conversation = null
                runCatching { engine?.close() }
                engine = null
                executor.shutdown()
            }
        }
    }

    val modelFile = File(context.filesDir, LOCAL_MODEL_FILE)

    fun prepareModel() {
        if (downloading || ready) return
        downloading = true
        error = null
        status = "Download del modello AI in corso (circa 614 MB)…"
        executor.execute {
            try {
                if (!modelFile.exists() || modelFile.length() < 500_000_000L) {
                    val partial = File(context.filesDir, "$LOCAL_MODEL_FILE.part")
                    val connection = (URL(LOCAL_MODEL_URL).openConnection() as HttpURLConnection).apply {
                        instanceFollowRedirects = true
                        connectTimeout = 30000
                        readTimeout = 60000
                        requestMethod = "GET"
                    }
                    connection.connect()
                    if (connection.responseCode !in 200..299) {
                        throw IllegalStateException("Download HTTP ${connection.responseCode}")
                    }
                    val total = connection.contentLengthLong
                    var received = 0L
                    connection.inputStream.use { input ->
                        FileOutputStream(partial).use { output ->
                            val buffer = ByteArray(1024 * 1024)
                            while (true) {
                                val count = input.read(buffer)
                                if (count < 0) break
                                output.write(buffer, 0, count)
                                received += count
                                if (total > 0) {
                                    val value = (received.toDouble() / total).toFloat().coerceIn(0f, 1f)
                                    mainHandler.post { progress = value }
                                }
                            }
                            output.fd.sync()
                        }
                    }
                    connection.disconnect()
                    if (received < 500_000_000L || (total > 0 && received != total)) {
                        partial.delete()
                        throw IllegalStateException("Modello incompleto: ricevuti $received byte.")
                    }
                    if (!partial.renameTo(modelFile)) {
                        partial.copyTo(modelFile, overwrite = true)
                        partial.delete()
                    }
                }
                mainHandler.post { status = "Modello presente. Inizializzazione AI sul telefono…" }
                val loadedEngine = Engine(
                    EngineConfig(
                        modelPath = modelFile.absolutePath,
                        backend = Backend.CPU(),
                        cacheDir = context.cacheDir.absolutePath
                    )
                )
                try {
                    loadedEngine.initialize()
                    val loadedConversation = loadedEngine.createConversation(
                        ConversationConfig(
                            systemInstruction = Contents.of(
                                "Sei un analista Android esperto. Esamina rapporti statici di APK in italiano. " +
                                "Distingui fatti, indizi e ipotesi. Valuta separatamente Android Auto Media, " +
                                "AndroidX Car App, Navigation e Projection. MediaProjection non equivale a " +
                                "Android Auto Projection. Non garantire approvazione Google. Non inventare " +
                                "componenti mancanti: indica le prove e i controlli necessari. " +
                                "Proponi modifiche reversibili al progetto sorgente, mai patch dirette " +
                                "all'APK originale. Struttura: Sintesi, Evidenze, Lacune, Modifiche proposte, " +
                                "Test, Rischi e limiti."
                            )
                        )
                    )
                    mainHandler.post {
                        engine = loadedEngine
                        conversation = loadedConversation
                        ready = true
                        downloading = false
                        progress = 1f
                        status = "AI locale pronta. Il modello lavora sul telefono."
                    }
                } catch (t: Throwable) {
                    runCatching { loadedEngine.close() }
                    throw t
                }
            } catch (t: Throwable) {
                mainHandler.post {
                    downloading = false
                    ready = false
                    error = t.message ?: t.javaClass.simpleName
                    status = "Preparazione AI non riuscita."
                }
            }
        }
    }

    fun analyzeReport() {
        if (!ready || busy || report.isBlank()) return
        busy = true
        answer = ""
        error = null
        status = "Analisi AI in esecuzione sul dispositivo…"
        val prompt = """
Analizza il seguente rapporto generato da Android Auto Integrator relativo a un APK qualsiasi.
Il progetto è universale: non presumere che l'app sia Fermata Auto.
Obiettivo: capire quali elementi tecnici potrebbero mancare per le funzionalità Android Auto richieste.
Non confondere dichiarazioni nel manifest con funzionamento reale e non dichiarare compatibilità certa sulla sola analisi statica.
Indica quali file sorgente e quali componenti dovrebbero essere esaminati prima di proporre modifiche.
Non inventare sorgenti disponibili: se manca il codice sorgente, spiega quali limiti impediscono una modifica sicura.
Non modificare né eseguire l'APK originale. Le modifiche dovranno essere applicate solo a una copia/progetto ricostruibile e approvate dalla persona.
RAPPORTO:
${report.take(MAX_LOCAL_PROMPT_CHARS)}
""".trimIndent()
        executor.execute {
            try {
                val output = StringBuilder()
                runBlocking {
                    checkNotNull(conversation).sendMessageAsync(prompt).collect { chunk ->
                        output.append(chunk.toString())
                        val snapshot = output.toString()
                        mainHandler.post { answer = snapshot }
                    }
                }
                mainHandler.post { busy = false; status = "Analisi locale completata." }
            } catch (t: Throwable) {
                mainHandler.post {
                    busy = false
                    error = t.message ?: t.javaClass.simpleName
                    status = "Errore durante l'analisi locale."
                }
            }
        }
    }

    Card(modifier = Modifier.fillMaxWidth()) {
        Column(
            modifier = Modifier.fillMaxWidth().padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Text("INTELLIGENZA ARTIFICIALE INTEGRATA — OFFLINE")
            Text("Il modello open-weight Qwen3 0.6B viene scaricato una volta (circa 614 MB), salvato nella memoria privata dell'app ed eseguito sul telefono. Nessuna API key e nessuna chiamata a GPT/Gemini.")
            Text(status)
            if (downloading) LinearProgressIndicator(progress = { progress }, modifier = Modifier.fillMaxWidth())
            if (!ready) {
                Button(
                    onClick = { prepareModel() },
                    enabled = !downloading,
                    modifier = Modifier.fillMaxWidth()
                ) { Text(if (downloading) "Preparazione in corso…" else "Scarica e prepara AI locale") }
            } else {
                Text("Modello pronto. Il rapporto APK resta sul dispositivo.")
                Button(
                    onClick = { analyzeReport() },
                    enabled = report.isNotBlank() && !busy,
                    modifier = Modifier.fillMaxWidth()
                ) { Text(if (busy) "Analisi in corso…" else "Analizza rapporto con AI locale") }
            }
            if (report.isBlank()) {
                Text("Seleziona un APK e completa prima l'analisi tecnica.")
            } else {
                Text("Rapporto disponibile: ${report.length} caratteri.")
            }
            error?.let { Text("Errore: $it") }
            if (answer.isNotBlank()) {
                Text("RISULTATO DELL'AI LOCALE")
                Text(
                    answer,
                    modifier = Modifier.fillMaxWidth().heightIn(max = 420.dp).verticalScroll(rememberScrollState())
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(onClick = {
                        val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as android.content.ClipboardManager
                        clipboard.setPrimaryClip(android.content.ClipData.newPlainText("Analisi AI locale", answer))
                    }) { Text("Copia analisi") }
                }
            }
            Text("Prima versione: analisi e proposte locali. Non modifica automaticamente APK o sorgenti; la preparazione delle patch e la ricompilazione automatica saranno fasi successive, sempre con conferma.")
        }
    }
}
