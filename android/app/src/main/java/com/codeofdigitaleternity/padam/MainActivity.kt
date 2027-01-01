// SPDX-License-Identifier: LicenseRef-PADAM-1.3
package com.codeofdigitaleternity.padam

import android.Manifest
import android.annotation.SuppressLint
import android.annotation.TargetApi
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.util.Base64
import android.webkit.JavascriptInterface
import android.webkit.PermissionRequest
import android.webkit.RenderProcessGoneDetail
import android.webkit.URLUtil
import android.webkit.ValueCallback
import android.webkit.WebChromeClient
import android.webkit.WebResourceError
import android.webkit.WebResourceRequest
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.FrameLayout
import android.widget.Toast
import androidx.activity.OnBackPressedCallback
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import com.chaquo.python.Python
import com.chaquo.python.android.AndroidPlatform
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import java.util.Locale

/**
 * Главный экран PADAM Studio на Android:
 * - Chaquopy локальный сервер PADAM Studio на 127.0.0.1;
 * - Фишка 16: биометрический замок владельца (BiometricGate, API 24–36);
 * - Фишка 17: системное «Поделиться в PADAM» (ACTION_SEND) через Agentic Shield;
 * - Фишка 18: LAN Sync с ПК по QR (AES-256-GCM);
 * - Фишка 19: голосовые команды и Wake Word «Айфа…» с озвучкой TTS;
 * - Фишка 20: виджет домашнего экрана PADAM и скачивание/загрузка файлов через Scoped Storage.
 */
class MainActivity : AppCompatActivity() {

    private lateinit var webView: WebView
    private lateinit var biometricGate: BiometricGate
    private lateinit var voiceManager: VoiceAssistantManager
    private var fileUploadCallback: ValueCallback<Array<Uri>>? = null
    @Volatile
    private var studioReady = false
    @Volatile
    private var localStudioPort: Int = -1
    @Volatile
    private var studioToken: String = ""
    @Volatile
    private var currentStudioUrl: String = ""

    private var pendingSharedText: String? = null
    private var pendingWidgetAction: String? = null
    private var pendingLanPairUri: String? = null

    private var pendingMicAction: String = "one_shot"
    private var pendingWebMicRequest: PermissionRequest? = null
    private var pendingLegacyBiometricCallback: ((Boolean, String) -> Unit)? = null
    private var pendingDownloadUrl: String? = null

    private val openDocLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri: Uri? ->
        val cb = fileUploadCallback
        fileUploadCallback = null
        cb?.onReceiveValue(if (uri != null) arrayOf(uri) else null)
    }

    private val openMultiDocLauncher = registerForActivityResult(
        ActivityResultContracts.OpenMultipleDocuments()
    ) { uris: List<Uri> ->
        val cb = fileUploadCallback
        fileUploadCallback = null
        cb?.onReceiveValue(if (uris.isNotEmpty()) uris.toTypedArray() else null)
    }

    private val createDocLauncher = registerForActivityResult(
        ActivityResultContracts.CreateDocument("*/*")
    ) { targetUri: Uri? ->
        val srcUrl = pendingDownloadUrl
        pendingDownloadUrl = null
        if (targetUri == null || srcUrl.isNullOrBlank()) return@registerForActivityResult
        saveDownloadAsync(srcUrl, targetUri)
    }

    private val legacyCredentialLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        val cb = pendingLegacyBiometricCallback
        pendingLegacyBiometricCallback = null
        if (result.resultCode == Activity.RESULT_OK) {
            cb?.invoke(true, "verified_legacy")
        } else {
            cb?.invoke(false, "cancelled_legacy")
        }
    }

    private val micPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { granted: Boolean ->
        val action = pendingMicAction
        pendingMicAction = "one_shot"
        val webReq = pendingWebMicRequest
        pendingWebMicRequest = null
        if (granted) {
            when (action) {
                "wake_word" -> voiceManager.setWakeWordEnabled(true)
                "webview" -> webReq?.grant(arrayOf(PermissionRequest.RESOURCE_AUDIO_CAPTURE))
                else -> voiceManager.startOneShot()
            }
        } else {
            webReq?.deny()
            val safeMode = JSONObject.quote(action)
            webView.evaluateJavascript("window.__padamOnAndroidMicDenied && window.__padamOnAndroidMicDenied($safeMode);", null)
            Toast.makeText(this, "Разрешение на микрофон не выдано", Toast.LENGTH_SHORT).show()
        }
    }

    private fun isTrustedLocalStudioUri(uri: Uri?): Boolean {
        return StudioSecurityPolicy.isTrustedLocalStudioUrl(uri?.toString(), localStudioPort)
    }

    fun openExternalUrl(rawUrl: String): Boolean {
        if (!StudioSecurityPolicy.isSafeExternalUrl(rawUrl)) return false
        val uri = runCatching { Uri.parse(rawUrl) }.getOrNull() ?: return false
        return try {
            runOnUiThread {
                startActivity(Intent(Intent.ACTION_VIEW, uri))
            }
            true
        } catch (_: Exception) {
            false
        }
    }

    private fun saveDownloadAsync(srcUrl: String, destUri: Uri) {
        Thread {
            val ok = runCatching {
                val dataBytes: ByteArray = if (srcUrl.startsWith("data:", ignoreCase = true)) {
                    val comma = srcUrl.indexOf(',')
                    if (comma < 0) return@runCatching false
                    val meta = srcUrl.substring(5, comma)
                    val raw = srcUrl.substring(comma + 1)
                    if (meta.contains(";base64", ignoreCase = true)) {
                        Base64.decode(raw, Base64.DEFAULT)
                    } else {
                        Uri.decode(raw).toByteArray(Charsets.UTF_8)
                    }
                } else {
                    val parsed = Uri.parse(srcUrl)
                    if (!isTrustedLocalStudioUri(parsed)) return@runCatching false
                    val conn = (URL(srcUrl).openConnection() as HttpURLConnection).apply {
                        connectTimeout = 10000
                        readTimeout = 30000
                        if (studioToken.isNotEmpty()) {
                            setRequestProperty("Authorization", "Bearer $studioToken")
                        }
                    }
                    try {
                        conn.inputStream.use { it.readBytes() }
                    } finally {
                        conn.disconnect()
                    }
                }
                contentResolver.openOutputStream(destUri)?.use { out ->
                    out.write(dataBytes)
                    out.flush()
                } ?: return@runCatching false
                true
            }.getOrDefault(false)
            runOnUiThread {
                val txt = if (ok) "PADAM: файл сохранён" else "PADAM: ошибка сохранения файла"
                Toast.makeText(this, txt, Toast.LENGTH_SHORT).show()
            }
        }.start()
    }

    private fun isCurrentWebViewTrusted(): Boolean {
        if (android.os.Looper.myLooper() == android.os.Looper.getMainLooper()) {
            return isTrustedLocalStudioUri(runCatching { Uri.parse(webView.url) }.getOrNull())
        }
        val latch = java.util.concurrent.CountDownLatch(1)
        var trusted = false
        runOnUiThread {
            trusted = isTrustedLocalStudioUri(runCatching { Uri.parse(webView.url) }.getOrNull())
            latch.countDown()
        }
        runCatching { latch.await(1500, java.util.concurrent.TimeUnit.MILLISECONDS) }
        return trusted
    }

    private fun syncLanInternal(uriOrJson: String): String {
        return try {
            val rt = Python.getInstance().getModule("android_runtime")
            val res = rt.callAttr("sync_lan_with_pc", uriOrJson).toString()
            refreshWidgetFromPython()
            res
        } catch (e: Exception) {
            """{"ok":false,"error":${JSONObject.quote(e.message ?: "sync_error")}}"""
        }
    }

    inner class PadamAndroidBridge {
        @JavascriptInterface
        fun authenticateBiometric(reason: String) {
            if (!isCurrentWebViewTrusted()) return
            biometricGate.requestOwnerUnlock("PADAM Studio", reason) { ok, msg ->
                val safeMsg = JSONObject.quote(msg)
                runOnUiThread {
                    webView.evaluateJavascript("window.__padamBiometricResult && window.__padamBiometricResult($ok, $safeMsg);", null)
                }
            }
        }

        @JavascriptInterface
        fun startVoice() {
            if (!isCurrentWebViewTrusted()) return
            runOnUiThread {
                if (hasMicPermission()) {
                    voiceManager.startOneShot()
                } else {
                    pendingMicAction = "one_shot"
                    micPermissionLauncher.launch(Manifest.permission.RECORD_AUDIO)
                }
            }
        }

        @JavascriptInterface
        fun setWakeWordEnabled(enabled: Boolean) {
            if (!isCurrentWebViewTrusted()) return
            runOnUiThread {
                if (enabled && !hasMicPermission()) {
                    pendingMicAction = "wake_word"
                    micPermissionLauncher.launch(Manifest.permission.RECORD_AUDIO)
                    return@runOnUiThread
                }
                voiceManager.setWakeWordEnabled(enabled)
            }
        }

        @JavascriptInterface
        fun isWakeWordEnabled(): Boolean {
            if (!isCurrentWebViewTrusted()) return false
            return voiceManager.isWakeWordEnabled()
        }

        @JavascriptInterface
        fun speakText(text: String) {
            if (!isCurrentWebViewTrusted()) return
            voiceManager.speak(text)
        }

        @JavascriptInterface
        fun syncLanFromUri(uriOrJson: String): String {
            if (!isCurrentWebViewTrusted()) {
                return """{"ok":false,"error":"untrusted_origin"}"""
            }
            return syncLanInternal(uriOrJson)
        }

        @JavascriptInterface
        fun updateWidgetStats(activeCount: Int, quarantinedCount: Int) {
            if (!isCurrentWebViewTrusted()) return
            PadamWidgetProvider.updateStats(applicationContext, activeCount, quarantinedCount)
        }

        @JavascriptInterface
        fun runtimeHealth(): String {
            if (!isCurrentWebViewTrusted()) {
                return """{"ok":false,"error":"untrusted_origin"}"""
            }
            return try {
                Python.getInstance().getModule("android_runtime").callAttr("runtime_health").toString()
            } catch (e: Exception) {
                """{"ok":false,"error":${JSONObject.quote(e.message ?: "runtime_error")}}"""
            }
        }
    }

    private fun hasMicPermission(): Boolean {
        return ContextCompat.checkSelfPermission(this, Manifest.permission.RECORD_AUDIO) == PackageManager.PERMISSION_GRANTED
    }

    private fun refreshWidgetFromPython() {
        Thread {
            runCatching {
                val rt = Python.getInstance().getModule("android_runtime")
                val raw = rt.callAttr("get_widget_stats").toString()
                val obj = JSONObject(raw)
                PadamWidgetProvider.updateStats(
                    applicationContext,
                    obj.optInt("active", 0),
                    obj.optInt("quarantined", 0),
                )
            }
        }.start()
    }

    private fun handleIncomingIntent(intent: Intent?) {
        if (intent == null) return
        if (intent.action == Intent.ACTION_SEND && intent.type == "text/plain") {
            val shared = intent.getStringExtra(Intent.EXTRA_TEXT)?.trim()
            if (!shared.isNullOrEmpty()) {
                if (studioReady) {
                    ingestSharedAsync(shared)
                } else {
                    pendingSharedText = shared
                }
            }
        }
        if (intent.action == Intent.ACTION_VIEW) {
            val dataStr = intent.dataString?.trim()
            if (StudioSecurityPolicy.isTrustedLanPairUri(dataStr) && !dataStr.isNullOrEmpty()) {
                if (studioReady) {
                    confirmLanPairUri(dataStr)
                } else {
                    pendingLanPairUri = dataStr
                }
            }
        }
        val widgetAct = intent.getStringExtra(PadamWidgetProvider.EXTRA_WIDGET_ACTION)
        if (!widgetAct.isNullOrBlank()) {
            if (studioReady) {
                dispatchWidgetAction(widgetAct)
            } else {
                pendingWidgetAction = widgetAct
            }
        }
    }

    private fun ingestSharedAsync(text: String) {
        Thread {
            runCatching {
                val rt = Python.getInstance().getModule("android_runtime")
                val raw = rt.callAttr("ingest_shared_text", text, "android_share").toString()
                val obj = JSONObject(raw)
                val outcome = obj.optString("outcome", "saved")
                refreshWidgetFromPython()
                runOnUiThread {
                    val msg = if (outcome == "quarantined") {
                        "PADAM: текст отправлен на проверку (карантин)"
                    } else {
                        "PADAM: сохранено в память ($outcome)"
                    }
                    Toast.makeText(this, msg, Toast.LENGTH_LONG).show()
                }
            }
        }.start()
    }

    /** Ссылку padam:// может открыть и страница в браузере, поэтому чужой компьютер без «Принять» не подключается (25.12.2026). */
    private fun confirmLanPairUri(pairUri: String) {
        val address = runCatching { Uri.parse(Uri.parse(pairUri).getQueryParameter("url")).authority }.getOrNull().orEmpty()
        val ru = Locale.getDefault().language == "ru"
        runOnUiThread {
            if (isFinishing || isDestroyed) return@runOnUiThread
            AlertDialog.Builder(this)
                .setTitle(if (ru) "Принять память с этого компьютера?" else "Receive memory from this computer?")
                .setMessage(
                    if (ru) "Адрес: $address. Нажмите «Принять», только если вы сами показали код в PADAM Studio."
                    else "Address: $address. Accept only if you opened this code in PADAM Studio yourself.",
                )
                .setPositiveButton(if (ru) "Принять" else "Accept") { _, _ -> dispatchLanPairUri(pairUri) }
                .setNegativeButton(if (ru) "Отмена" else "Cancel", null)
                .show()
        }
    }

    private fun dispatchLanPairUri(pairUri: String) {
        Thread {
            val res = syncLanInternal(pairUri)
            val safeUri = JSONObject.quote(pairUri)
            val safeRes = JSONObject.quote(res)
            val answer = runCatching { JSONObject(res) }.getOrDefault(JSONObject())
            val left = answer.optInt("remaining", 0) + answer.optInt("too_long", 0)
            val text = when {
                !answer.optBoolean("ok", false) -> "PADAM: память с компьютера не принята"
                left > 0 -> "PADAM: принято ${answer.optInt("received", 0)}, осталось $left. Покажите новый код"
                else -> "PADAM: память с компьютера принята, записей ${answer.optInt("received", 0)}"
            }
            runOnUiThread {
                webView.evaluateJavascript(
                    "window.__padamOnLanPairUri && window.__padamOnLanPairUri($safeUri, $safeRes);",
                    null,
                )
                Toast.makeText(this, text, Toast.LENGTH_LONG).show()
            }
        }.start()
    }

    private fun dispatchWidgetAction(actionKey: String) {
        runOnUiThread {
            when (actionKey) {
                "voice" -> {
                    if (hasMicPermission()) {
                        voiceManager.startOneShot()
                    } else {
                        pendingMicAction = "one_shot"
                        micPermissionLauncher.launch(Manifest.permission.RECORD_AUDIO)
                    }
                }
                "search" -> webView.evaluateJavascript("typeof openCmdK==='function' && openCmdK();", null)
                "aifa" -> webView.evaluateJavascript("typeof switchTab==='function' && switchTab('aifa');", null)
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleIncomingIntent(intent)
    }

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)

        biometricGate = BiometricGate(this) { confirmIntent, cb ->
            pendingLegacyBiometricCallback = cb
            legacyCredentialLauncher.launch(confirmIntent)
        }
        voiceManager = VoiceAssistantManager(
            applicationContext,
            onTranscript = { transcript, fromWake ->
                Thread {
                    runCatching {
                        val rt = Python.getInstance().getModule("android_runtime")
                        val raw = rt.callAttr("handle_voice_command", transcript, fromWake).toString()
                        val obj = JSONObject(raw)
                        if (!obj.optBoolean("ignored", false)) {
                            val reply = obj.optString("spoken_reply", "")
                            if (reply.isNotBlank()) {
                                voiceManager.speak(reply)
                            }
                            refreshWidgetFromPython()
                            val safeText = JSONObject.quote(transcript)
                            runOnUiThread {
                                webView.evaluateJavascript(
                                    "window.__padamOnAndroidVoiceResult && window.__padamOnAndroidVoiceResult($safeText, $fromWake);",
                                    null,
                                )
                            }
                        }
                    }
                }.start()
            },
            onAvailabilityError = { reason ->
                runOnUiThread {
                    val safeReason = JSONObject.quote(reason)
                    webView.evaluateJavascript("window.__padamOnAndroidMicDenied && window.__padamOnAndroidMicDenied($safeReason);", null)
                    if (reason == "speech_recognition_unavailable") {
                        Toast.makeText(this, "Распознавание речи недоступно на этом устройстве", Toast.LENGTH_SHORT).show()
                    }
                }
            },
        )

        webView = WebView(this).apply {
            isFocusable = true
            isFocusableInTouchMode = true
        }
        val root = FrameLayout(this).apply { setBackgroundColor(0xFF080B12.toInt()) }
        root.addView(webView, FrameLayout.LayoutParams(FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.MATCH_PARENT))
        setContentView(root)

        ViewCompat.setOnApplyWindowInsetsListener(root) { v, insets ->
            val bars = insets.getInsets(WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.displayCutout() or WindowInsetsCompat.Type.ime())
            v.setPadding(bars.left, bars.top, bars.right, bars.bottom)
            insets
        }

        webView.settings.apply {
            javaScriptEnabled = true
            domStorageEnabled = true
            allowFileAccess = false
            allowContentAccess = true
            mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW
        }
        webView.addJavascriptInterface(PadamAndroidBridge(), "PadamAndroid")

        webView.setDownloadListener { url, _, contentDisposition, mimeType, _ ->
            if (url.isNullOrBlank()) return@setDownloadListener
            if (!url.startsWith("data:", ignoreCase = true) && !isTrustedLocalStudioUri(runCatching { Uri.parse(url) }.getOrNull())) {
                openExternalUrl(url)
                return@setDownloadListener
            }
            val suggested = URLUtil.guessFileName(url, contentDisposition, mimeType).ifBlank { "padam_export.bin" }
            pendingDownloadUrl = url
            createDocLauncher.launch(suggested)
        }

        webView.webViewClient = object : WebViewClient() {
            override fun shouldOverrideUrlLoading(view: WebView?, request: WebResourceRequest?): Boolean {
                val uri = request?.url ?: return false
                if (isTrustedLocalStudioUri(uri)) {
                    return false
                }
                openExternalUrl(uri.toString())
                return true
            }

            override fun onReceivedError(view: WebView?, request: WebResourceRequest?, error: WebResourceError?) {
                super.onReceivedError(view, request, error)
                if (request?.isForMainFrame != true || view == null) return
                val retryUrl = currentStudioUrl.ifBlank { "http://127.0.0.1:10800/" }
                val safeHref = retryUrl.replace("\"", "&quot;").replace("<", "&lt;")
                val errText = (if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) error?.description?.toString() else null) ?: "connection_error"
                val safeErr = errText.replace("<", "&lt;").replace(">", "&gt;")
                val recoveryHtml = """
                    <!doctype html><html lang="ru"><meta charset="utf-8">
                    <body style="background:#0b0f1a;color:#e6edf3;font-family:system-ui,sans-serif;padding:28px;text-align:center;">
                      <h2 style="color:#7dd3fc;">PADAM Studio</h2>
                      <p style="color:#94a3b8;">Локальный экран перезагружается ($safeErr).</p>
                      <button onclick="window.location.href='$safeHref'" style="background:#1d4ed8;color:#fff;border:0;border-radius:10px;padding:12px 20px;font-size:15px;font-weight:600;">
                        Повторить подключение
                      </button>
                    </body></html>
                """.trimIndent()
                view.loadDataWithBaseURL(retryUrl, recoveryHtml, "text/html", "utf-8", null)
            }

            @TargetApi(Build.VERSION_CODES.O)
            override fun onRenderProcessGone(view: WebView?, detail: RenderProcessGoneDetail?): Boolean {
                val retryUrl = currentStudioUrl
                if (view != null && retryUrl.isNotBlank()) {
                    view.post { view.loadUrl(retryUrl) }
                }
                return true
            }
        }

        webView.webChromeClient = object : WebChromeClient() {
            override fun onPermissionRequest(request: PermissionRequest?) {
                if (request == null) return
                val origin = request.origin
                val asksAudio = request.resources.contains(PermissionRequest.RESOURCE_AUDIO_CAPTURE)
                if (!isTrustedLocalStudioUri(origin) || !asksAudio) {
                    request.deny()
                    return
                }
                runOnUiThread {
                    if (hasMicPermission()) {
                        request.grant(arrayOf(PermissionRequest.RESOURCE_AUDIO_CAPTURE))
                    } else {
                        pendingWebMicRequest?.deny()
                        pendingWebMicRequest = request
                        pendingMicAction = "webview"
                        micPermissionLauncher.launch(Manifest.permission.RECORD_AUDIO)
                    }
                }
            }

            override fun onShowFileChooser(
                view: WebView?,
                filePathCallback: ValueCallback<Array<Uri>>?,
                fileChooserParams: FileChooserParams?,
            ): Boolean {
                fileUploadCallback?.onReceiveValue(null)
                fileUploadCallback = filePathCallback
                val rawTypes = fileChooserParams?.acceptTypes?.filter { !it.isNullOrBlank() }.orEmpty()
                val mimeTypes = if (rawTypes.isEmpty()) arrayOf("*/*") else rawTypes.toTypedArray()
                if (fileChooserParams?.mode == FileChooserParams.MODE_OPEN_MULTIPLE) {
                    openMultiDocLauncher.launch(mimeTypes)
                } else {
                    openDocLauncher.launch(mimeTypes)
                }
                return true
            }
        }

        onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
            override fun handleOnBackPressed() {
                webView.evaluateJavascript(
                    "(function(){return (typeof window.__padamCloseTopModal==='function' && window.__padamCloseTopModal()) ? 'closed' : '';})();",
                ) { res ->
                    if (res != "\"closed\"") {
                        if (webView.canGoBack()) {
                            webView.goBack()
                        } else {
                            isEnabled = false
                            onBackPressedDispatcher.onBackPressed()
                        }
                    }
                }
            }
        })

        handleIncomingIntent(intent)

        Thread {
            if (!Python.isStarted()) {
                Python.start(AndroidPlatform(applicationContext))
            }
            val py = Python.getInstance()
            val runtime = py.getModule("android_runtime")
            val vault = KeystoreVault(applicationContext)
            val studioUrl = runtime.callAttr(
                "start_studio",
                filesDir.absolutePath,
                vault,
                this,
            ).toString()

            val parsedStudio = runCatching { Uri.parse(studioUrl) }.getOrNull()
            localStudioPort = parsedStudio?.port ?: -1
            val frag = parsedStudio?.fragment ?: ""
            val tokPart = frag.split("&").firstOrNull { it.startsWith("t=") }?.removePrefix("t=") ?: ""
            studioToken = tokPart
            currentStudioUrl = studioUrl

            studioReady = true
            refreshWidgetFromPython()
            pendingSharedText?.let { txt ->
                pendingSharedText = null
                ingestSharedAsync(txt)
            }
            runOnUiThread {
                webView.loadUrl(studioUrl)
                pendingWidgetAction?.let { act ->
                    pendingWidgetAction = null
                    dispatchWidgetAction(act)
                }
                pendingLanPairUri?.let { uriStr ->
                    pendingLanPairUri = null
                    confirmLanPairUri(uriStr)
                }
            }
        }.start()
    }

    override fun onPause() {
        voiceManager.pauseForBackground()
        super.onPause()
    }

    override fun onResume() {
        super.onResume()
        if (hasMicPermission()) {
            voiceManager.resumeFromBackground()
        }
    }

    override fun onDestroy() {
        pendingWebMicRequest?.deny()
        pendingWebMicRequest = null
        voiceManager.release()
        super.onDestroy()
    }
}
