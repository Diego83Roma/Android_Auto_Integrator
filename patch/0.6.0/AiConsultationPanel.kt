package com.androidautointegrator

import android.content.Context
import android.content.Intent
import android.widget.Toast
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
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.unit.dp

private const val MAX_SHARED_REPORT_CHARS = 60000

private fun shareConsultation(context: Context, title: String, prompt: String) {
    val sendIntent = Intent(Intent.ACTION_SEND).apply {
        type = "text/plain"
        putExtra(Intent.EXTRA_SUBJECT, title)
        putExtra(Intent.EXTRA_TEXT, prompt)
    }
    val chooser = Intent.createChooser(sendIntent, "Scegli ChatGPT o Gemini")
    runCatching { context.startActivity(chooser) }
        .onFailure {
            Toast.makeText(context, "Impossibile aprire il menu di condivisione: ${it.message}", Toast.LENGTH_LONG).show()
        }
}

private fun copyConsultation(context: Context, label: String, value: String) {
    val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as android.content.ClipboardManager
    clipboard.setPrimaryClip(android.content.ClipData.newPlainText(label, value))
    Toast.makeText(context, "Testo copiato negli appunti", Toast.LENGTH_SHORT).show()
}

@Composable
fun AiConsultationPanel(report: String) {
    val context = LocalContext.current
    var gptAnswer by remember { mutableStateOf("") }
    var geminiAnswer by remember { mutableStateOf("") }

    val usableReport = report.take(MAX_SHARED_REPORT_CHARS)
    val truncated = report.length > MAX_SHARED_REPORT_CHARS

    val basePrompt = """
Sei un consulente tecnico esperto di Android e Android Auto.
Esamina il rapporto di Android Auto Integrator relativo a QUALSIASI APK: non presumere che sia Fermata.
Distingui fatti osservati, indizi, ipotesi e verifiche mancanti.
Separa Media/MediaBrowser, AndroidX Car App, Navigation e Projection. Non confondere MediaProjection con Android Auto Projection.
Indica componenti presenti, possibili lacune e verifiche necessarie. Non dichiarare compatibilità o approvazione Google sulla sola base dell'analisi statica.
Proponi prima verifiche read-only; non modificare né eseguire l'APK originale.
Rispondi in italiano con: Sintesi, Evidenze, Possibili lacune, Verifiche successive, Modifiche proposte, Rischi e limiti.
Quando proponi modifiche, indica file/componenti da verificare e una procedura prudente e reversibile.

RAPPORTO ANALISI:
$usableReport
""".trimIndent()

    val gptReviewPrompt = """
$basePrompt

REVISIONE INCROCIATA:
Questa è la valutazione prodotta da Gemini. Verifica criticamente ogni affermazione confrontandola con il rapporto originale.
Segnala cosa condividi, cosa è impreciso e cosa manca. Non accettare automaticamente le conclusioni dell'altro modello.

RISPOSTA GEMINI:
$geminiAnswer
""".trimIndent()

    val geminiReviewPrompt = """
$basePrompt

REVISIONE INCROCIATA:
Questa è la valutazione prodotta da GPT. Verifica criticamente ogni affermazione confrontandola con il rapporto originale.
Segnala cosa condividi, cosa è impreciso e cosa manca. Non accettare automaticamente le conclusioni dell'altro modello.

RISPOSTA GPT:
$gptAnswer
""".trimIndent()

    val finalSynthesisPrompt = """
Confronta le due valutazioni tecniche riportate qui sotto sullo stesso APK.
Usa anche il rapporto originale quando disponibile. Separa accordi, disaccordi e punti non dimostrati.
Produci una conclusione condivisa, una lista ordinata delle lacune da verificare e un piano di intervento graduale.
Non proporre modifiche automatiche: ogni modifica dovrà essere approvata dalla persona e poi verificata con una nuova compilazione.

RAPPORTO ORIGINALE:
$usableReport

VALUTAZIONE GPT:
$gptAnswer

VALUTAZIONE GEMINI:
$geminiAnswer
""".trimIndent()

    Card(modifier = Modifier.fillMaxWidth()) {
        Column(
            modifier = Modifier.fillMaxWidth().padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Text("CONSULENZA GRATUITA — GPT + GEMINI")
            Text("Nessuna chiave API e nessun costo API. Il rapporto viene condiviso con le app installate tramite il menu Android; scegli ChatGPT o Gemini.")
            if (report.isBlank()) {
                Text("Prima seleziona un APK e completa l'analisi: qui comparirà il rapporto da sottoporre ai due consulenti.")
            } else {
                Text(if (truncated) {
                    "Rapporto pronto. Per la condivisione vengono inclusi i primi $MAX_SHARED_REPORT_CHARS caratteri, per evitare testi eccessivamente grandi."
                } else {
                    "Rapporto pronto: ${report.length} caratteri. L'APK originale non viene condiviso."
                })
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(
                        onClick = { shareConsultation(context, "Analisi APK per GPT", basePrompt) },
                        modifier = Modifier.weight(1f)
                    ) { Text("Invia a GPT") }
                    Button(
                        onClick = { shareConsultation(context, "Analisi APK per Gemini", basePrompt) },
                        modifier = Modifier.weight(1f)
                    ) { Text("Invia a Gemini") }
                }
                OutlinedButton(
                    onClick = { copyConsultation(context, "Rapporto Android Auto Integrator", basePrompt) },
                    modifier = Modifier.fillMaxWidth()
                ) { Text("Copia rapporto / prompt") }
            }

            Text("RACCOLTA DELLE RISPOSTE")
            Text("Dopo aver consultato ciascuna app, torna qui e incolla la risposta corrispondente. Le risposte restano in questa schermata.")
            OutlinedTextField(
                value = gptAnswer,
                onValueChange = { gptAnswer = it },
                modifier = Modifier.fillMaxWidth(),
                label = { Text("Risposta di ChatGPT") },
                minLines = 4,
                maxLines = 8,
                keyboardOptions = KeyboardOptions(capitalization = KeyboardCapitalization.Sentences)
            )
            OutlinedTextField(
                value = geminiAnswer,
                onValueChange = { geminiAnswer = it },
                modifier = Modifier.fillMaxWidth(),
                label = { Text("Risposta di Gemini") },
                minLines = 4,
                maxLines = 8,
                keyboardOptions = KeyboardOptions(capitalization = KeyboardCapitalization.Sentences)
            )

            Text("REVISIONE INCROCIATA")
            OutlinedButton(
                enabled = report.isNotBlank() && geminiAnswer.isNotBlank(),
                onClick = { shareConsultation(context, "GPT: verifica la risposta di Gemini", gptReviewPrompt) },
                modifier = Modifier.fillMaxWidth()
            ) { Text("Fai verificare Gemini a GPT") }
            OutlinedButton(
                enabled = report.isNotBlank() && gptAnswer.isNotBlank(),
                onClick = { shareConsultation(context, "Gemini: verifica la risposta di GPT", geminiReviewPrompt) },
                modifier = Modifier.fillMaxWidth()
            ) { Text("Fai verificare GPT a Gemini") }
            OutlinedButton(
                enabled = gptAnswer.isNotBlank() && geminiAnswer.isNotBlank(),
                onClick = { shareConsultation(context, "Confronto finale GPT + Gemini", finalSynthesisPrompt) },
                modifier = Modifier.fillMaxWidth()
            ) { Text("Prepara confronto finale") }
            OutlinedButton(
                enabled = gptAnswer.isNotBlank() || geminiAnswer.isNotBlank(),
                onClick = {
                    copyConsultation(
                        context,
                        "Risposte GPT e Gemini",
                        "RISPOSTA GPT:\n$gptAnswer\n\nRISPOSTA GEMINI:\n$geminiAnswer"
                    )
                },
                modifier = Modifier.fillMaxWidth()
            ) { Text("Copia entrambe le risposte") }
            Text("Le app gratuite non restituiscono automaticamente le risposte a Integrator: per sicurezza Android, dovrai copiarle e incollarle. Le proposte di modifica e la ricompilazione resteranno sotto il tuo controllo.")
            Spacer(modifier = Modifier.height(2.dp))
        }
    }
}
