package com.dovahkiin.emulator

import android.app.Activity
import android.app.ActivityManager
import android.app.AlertDialog
import android.content.ClipData
import android.content.Intent
import android.provider.DocumentsContract
import android.content.ClipboardManager
import android.media.AudioFormat
import android.media.AudioManager
import android.media.AudioTrack
import android.os.Bundle
import android.os.Build
import android.os.Debug
import android.os.Handler
import android.os.Looper
import android.os.Process
import android.os.ParcelFileDescriptor
import android.system.Os
import android.os.SystemClock
import android.view.Choreographer
import android.view.Gravity
import android.view.InputDevice
import android.view.KeyEvent
import android.view.MotionEvent
import android.view.ViewGroup
import android.widget.ArrayAdapter
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.Spinner
import android.widget.TextView
import android.widget.Toast
import androidx.documentfile.provider.DocumentFile
import java.time.Instant
import java.util.Locale
import java.io.ByteArrayOutputStream
import java.security.DigestOutputStream
import java.security.MessageDigest
import kotlin.math.PI
import kotlin.math.sin

class MainActivity : Activity(), Choreographer.FrameCallback {
    private external fun nativeSelfTest(): String
    private external fun nativeGraphicsBackendInfo(): String
    private external fun nativeInspectPe(data: ByteArray): String
    private external fun nativeTryRunPe(data: ByteArray): String
    private external fun nativeTryRunGame(relativePath: String): String
    private external fun nativeTestGameFileBridge(relativePath: String): String
    private external fun nativeTestDllLoader(relativePath: String): String
    private external fun nativeSetVirtualKey(virtualKey: Int, pressed: Boolean)
    private external fun nativeSetVirtualPointer(x: Int, y: Int)
    private var peReportView: TextView? = null
    private lateinit var peRunButton: Button
    private var selectedPeBytes: ByteArray? = null
    private var selectedGameExecutablePath: String? = null
    private var selectedIsoUri: android.net.Uri? = null
    @Volatile private var virtualInnoStore: InnoVirtualGameStore? = null
    private var pendingIsoExportPath: String? = null
    @Volatile private var selectedIsoEntries: List<Iso9660Reader.Entry> = emptyList()
    private val gameFileUris = HashMap<String, android.net.Uri>()
    private var gameIndexReady = false

    companion object {
        init { System.loadLibrary("dovahkiin") }
        private const val PREFS = "dovahkiin_graphics"
        private const val QUALITY = "quality"
        private const val DISPLAY_HZ = "display_hz"
    }

    private lateinit var stats: TextView
    private lateinit var graphicsView: EmulatorGraphicsView
    private lateinit var vulkanView: VulkanSurfaceView
    private lateinit var vulkanStatus: TextView
    private lateinit var controllerInfo: TextView
    private lateinit var graphicsStats: TextView
    private lateinit var gpuInfo: TextView
    private lateinit var graphicsBackendInfo: TextView
    private var running = false
    private var frames = 0
    private var lastCpuTime = 0L
    private var lastStatsTime = 0L

    private data class QualityPreset(val name: String, val renderScale: Float, val targetFps: Int)
    private val presets = listOf(
        QualityPreset("Alto", 1.0f, 60),
        QualityPreset("Normal", 0.85f, 45),
        QualityPreset("Bajo", 0.65f, 30)
    )

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        selectedIsoUri = getSharedPreferences(PREFS, MODE_PRIVATE).getString("game_iso_uri", null)?.let { android.net.Uri.parse(it) }
        val layout = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.TOP
            setPadding(28, 36, 28, 28)
        }
        val title = TextView(this).apply { text = "Dovahkiin Emulator v8.28"; textSize = 24f }
        val sub = TextView(this).apply {
            text = "Núcleo x86-32 · inventario ISO y detección PE · análisis de DLL / APIs"
            textSize = 16f
            setPadding(0, 12, 0, 16)
        }

        val qualityTitle = TextView(this).apply { text = "Calidad de la demostración gráfica"; textSize = 19f }
        val qualitySpinner = Spinner(this)
        qualitySpinner.adapter = ArrayAdapter(this, android.R.layout.simple_spinner_dropdown_item, presets.map { it.name })
        val saved = getSharedPreferences(PREFS, MODE_PRIVATE).getString(QUALITY, "Normal") ?: "Normal"
        val initial = presets.indexOfFirst { it.name == saved }.let { if (it < 0) 1 else it }
        graphicsView = EmulatorGraphicsView(this)
        vulkanView = VulkanSurfaceView(this)
        vulkanStatus = TextView(this).apply { textSize = 13f; setPadding(0, 6, 0, 14); text = "Vulkan Android: esperando superficie de pantalla..." }
        vulkanView.statusListener = { status -> runOnUiThread { vulkanStatus.text = status } }
        graphicsStats = TextView(this).apply {
            textSize = 14f
            setPadding(0, 4, 0, 12)
            text = "FPS OpenGL ES: calculando..."
        }
        gpuInfo = TextView(this).apply {
            textSize = 13f
            setPadding(0, 0, 0, 14)
            text = "GPU / OpenGL ES 3: consultando..."
        }
        graphicsBackendInfo = TextView(this).apply {
            textSize = 13f
            setPadding(0, 0, 0, 14)
            text = "Backend Vulkan: comprobando GPU y cola gráfica..."
        }
        Thread {
            val backend = try { nativeGraphicsBackendInfo() }
            catch (e: Exception) { "Vulkan: error de consulta: ${e.message ?: "desconocido"}" }
            runOnUiThread { graphicsBackendInfo.text = backend }
        }.start()
        graphicsView.setGpuInfoListener { info ->
            runOnUiThread { gpuInfo.text = info }
        }
        graphicsView.setPerformanceListener { fps, frameMs ->
            runOnUiThread {
                graphicsStats.text = String.format(Locale.US, "FPS del renderizador OpenGL ES: %.1f · tiempo medio de cuadro: %.2f ms", fps, frameMs)
            }
        }
        graphicsView.setQualityPreset(presets[initial].name)
        val qualityInfo = TextView(this).apply { textSize = 14f; setPadding(0, 8, 0, 10) }
        fun updateQuality(index: Int) {
            val preset = presets[index.coerceIn(presets.indices)]
            qualityInfo.text = String.format(
                Locale.US, "%s · resolución del búfer: %.0f%% · referencia: %d FPS (sin límite forzado)",
                preset.name, preset.renderScale * 100, preset.targetFps
            )
            graphicsView.setQualityPreset(preset.name)
            getSharedPreferences(PREFS, MODE_PRIVATE).edit().putString(QUALITY, preset.name).apply()
        }
        qualitySpinner.setSelection(initial)
        updateQuality(initial)
        qualitySpinner.onItemSelectedListener = object : android.widget.AdapterView.OnItemSelectedListener {
            override fun onNothingSelected(parent: android.widget.AdapterView<*>?) {}
            override fun onItemSelected(parent: android.widget.AdapterView<*>?, view: android.view.View?, position: Int, id: Long) {
                updateQuality(position)
            }
        }
        val qualityNote = TextView(this).apply {
            text = "La calidad cambia la resolución del búfer OpenGL ES; todavía no controla los gráficos de juegos Windows."
            textSize = 13f
            setPadding(0, 0, 0, 14)
        }

        val graphicsTitle = TextView(this).apply { text = "Renderizador OpenGL ES 3.0 · prueba 3D"; textSize = 19f }
        val graphicsNote = TextView(this).apply {
            text = "Cubo 3D giratorio para comprobar la GPU y la superficie gráfica Android."
            textSize = 13f
            setPadding(0, 4, 0, 8)
        }
        val deviceInfo = TextView(this).apply {
            textSize = 13f
            setPadding(0, 0, 0, 14)
            text = "Android ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT}) · ABI: ${Build.SUPPORTED_ABIS.joinToString()} · CPU lógicos: ${Runtime.getRuntime().availableProcessors()} · Hardware: ${Build.HARDWARE}"
        }
        val displayTitle = TextView(this).apply { text = "Frecuencia de pantalla"; textSize = 19f }
        val displaySpinner = Spinner(this)
        val display = windowManager.defaultDisplay
        val supportedHz = display.supportedModes
            .filter { it.physicalWidth == display.mode.physicalWidth && it.physicalHeight == display.mode.physicalHeight }
            .map { it.refreshRate.toInt() }.filter { it >= 50 }.distinct().sorted()
        val displayChoices = listOf("Automático") + supportedHz.map { "$it Hz" }
        displaySpinner.adapter = ArrayAdapter(this, android.R.layout.simple_spinner_dropdown_item, displayChoices)
        val savedHz = getSharedPreferences(PREFS, MODE_PRIVATE).getInt(DISPLAY_HZ, 0)
        val selectedIndex = if (savedHz == 0) 0 else displayChoices.indexOf("$savedHz Hz").let { if (it < 0) 0 else it }
        displaySpinner.setSelection(selectedIndex)
        val displayInfo = TextView(this).apply { textSize = 14f; setPadding(0, 8, 0, 14) }
        fun applyDisplayChoice(index: Int) {
            val hz = if (index == 0) 0 else supportedHz.getOrElse(index - 1) { 0 }
            getSharedPreferences(PREFS, MODE_PRIVATE).edit().putInt(DISPLAY_HZ, hz).apply()
            val current = windowManager.defaultDisplay
            val target = if (hz == 0) null else current.supportedModes
                .filter { it.physicalWidth == current.mode.physicalWidth && it.physicalHeight == current.mode.physicalHeight }
                .minByOrNull { kotlin.math.abs(it.refreshRate - hz.toFloat()) }
            window.attributes = window.attributes.apply { preferredDisplayModeId = target?.modeId ?: 0 }
            displayInfo.text = if (hz == 0) String.format(Locale.US, "Automático · pantalla detectada: %.0f Hz", current.refreshRate)
            else String.format(Locale.US, "Solicitado: %d Hz · pantalla actual: %.0f Hz", hz, current.refreshRate)
        }
        displaySpinner.onItemSelectedListener = object : android.widget.AdapterView.OnItemSelectedListener {
            override fun onNothingSelected(parent: android.widget.AdapterView<*>?) {}
            override fun onItemSelected(parent: android.widget.AdapterView<*>?, view: android.view.View?, position: Int, id: Long) {
                applyDisplayChoice(position)
            }
        }
        applyDisplayChoice(selectedIndex)

        val audioTitle = TextView(this).apply { text = "Audio"; textSize = 19f; setPadding(0, 12, 0, 4) }
        val audioButton = Button(this).apply {
            text = "Probar sonido"
            setOnClickListener { playAudioTest() }
        }
        val audioNote = TextView(this).apply {
            text = "Genera un tono de prueba local. Aún no reproduce el audio de los juegos."
            textSize = 13f
        }

        val inputTitle = TextView(this).apply { text = "Controles"; textSize = 19f; setPadding(0, 12, 0, 4) }
        controllerInfo = TextView(this).apply {
            text = "Conecta un mando Bluetooth o USB. Se mostrarán ejes y botones detectados."
            textSize = 14f
            setPadding(0, 4, 0, 12)
        }

        stats = TextView(this).apply {
            textSize = 16f
            setPadding(0, 12, 0, 16)
            text = "FPS de interfaz: calculando...\nRAM: calculando...\nCPU: calculando..."
        }
        val testButton = Button(this).apply { text = "Ejecutar pruebas x86 / AArch64" }
        val result = TextView(this).apply {
            textSize = 15f
            setPadding(0, 16, 0, 0)
            setTextIsSelectable(true)
            text = "Pruebas del núcleo x86-32, memoria virtual y traductor AArch64."
        }
        testButton.setOnClickListener {
            testButton.isEnabled = false
            result.text = try { nativeSelfTest() } catch (e: Exception) { "Error en prueba nativa: " + (e.message ?: "desconocido") }
            testButton.isEnabled = true
        }
        val peTitle = TextView(this).apply {
            text = "Comprobar un ejecutable de Windows"
            textSize = 19f
            setPadding(0, 18, 0, 4)
        }
        val peButton = Button(this).apply {
            text = "Seleccionar archivo EXE / DLL"
            setOnClickListener {
                val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
                    addCategory(Intent.CATEGORY_OPENABLE)
                    type = "*/*"
                }
                startActivityForResult(intent, 610)
            }
        }
        peReportView = TextView(this).apply {
            textSize = 14f
            setPadding(0, 8, 0, 14)
            setTextIsSelectable(true)
            text = "Selecciona un EXE o DLL Windows x86-32 / x86-64 para revisar su arquitectura, secciones y dependencias."
        }

        val isoButton = Button(this).apply {
            text = "Examinar disco ISO de Windows"
            setOnClickListener {
                val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
                    addCategory(Intent.CATEGORY_OPENABLE)
                    type = "*/*"
                    addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION)
                }
                startActivityForResult(Intent.createChooser(intent, "Selecciona el disco ISO de Oblivion"), 611)
            }
        }

        val exportSetupButton = Button(this).apply {
            text = "Exportar setup.exe para análisis"
            setOnClickListener {
                val isoUri = selectedIsoUri
                val setup = selectedIsoEntries.firstOrNull {
                    it.path.substringAfterLast('/').equals("setup.exe", true)
                }
                if (isoUri == null || setup == null) {
                    peReportView?.text = "Primero selecciona el ISO que contiene setup.exe."
                } else {
                    pendingIsoExportPath = setup.path
                    val intent = Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
                        addCategory(Intent.CATEGORY_OPENABLE)
                        type = "application/octet-stream"
                        putExtra(Intent.EXTRA_TITLE, "setup.exe")
                    }
                    startActivityForResult(intent, 613)
                }
            }
        }


        val innoReportButton = Button(this).apply {
            text = "Exportar informe técnico Inno Setup"
            setOnClickListener {
                val isoUri = selectedIsoUri
                if (isoUri == null || selectedIsoEntries.none {
                        it.path.substringAfterLast('/').equals("setup.exe", true)
                    }) {
                    peReportView?.text = "Primero selecciona el ISO que contiene setup.exe."
                } else {
                    val intent = Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
                        addCategory(Intent.CATEGORY_OPENABLE)
                        type = "text/plain"
                        putExtra(Intent.EXTRA_TITLE, "inno_setup_diagnostico.txt")
                    }
                    startActivityForResult(intent, 614)
                }
            }
        }
        val extractOblivionButton = Button(this).apply {
            text = "Extraer Oblivion.exe del instalador"
            setOnClickListener {
                val isoUri = selectedIsoUri
                if (isoUri == null || selectedIsoEntries.none {
                        it.path.substringAfterLast('/').equals("setup.exe", true)
                    }) {
                    peReportView?.text = "Primero selecciona el ISO de Oblivion."
                } else {
                    val intent = Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
                        addCategory(Intent.CATEGORY_OPENABLE)
                        type = "application/vnd.microsoft.portable-executable"
                        putExtra(Intent.EXTRA_TITLE, "Oblivion.exe")
                    }
                    startActivityForResult(intent, 615)
                }
            }
        }

        val virtualMountButton = Button(this).apply {
            text = "MONTAR JUEGO VIRTUAL (SIN EXTRAER TODO)"
            setOnClickListener {
                val uri = selectedIsoUri
                if (uri == null) {
                    peReportView?.text = "Primero selecciona el ISO de Oblivion."
                } else {
                    isEnabled = false
                    peRunButton.isEnabled = false
                    selectedPeBytes = null
                    selectedGameExecutablePath = null
                    peReportView?.text = "Analizando Inno Setup y preparando montaje virtual. No se extraerá el juego completo..."
                    Thread {
                        val result = try {
                            val store = InnoVirtualGameStore(this@MainActivity, contentResolver, uri)
                            val status = store.prepare()
                            virtualInnoStore = store
                            selectedGameExecutablePath = status.executablePath
                            "MONTAJE VIRTUAL PREPARADO.\n" +
                                "Archivos indexados: " + status.indexedFiles + "\n" +
                                "Ejecutable: " + status.executablePath + "\n" +
                                "Caché reutilizable actual: " + (status.cacheBytes / (1024L * 1024L)) + " MiB / " +
                                (status.cacheLimitBytes / (1024L * 1024L)) + " MiB\n\n" +
                                "No se extrajo el juego completo. Los archivos se descomprimirán individualmente la primera vez que el emulador los solicite y se reutilizarán en siguientes partidas."
                        } catch (e: Exception) {
                            "No se pudo montar virtualmente la ISO: " + (e.message ?: "error desconocido")
                        }
                        runOnUiThread {
                            isEnabled = true
                            peRunButton.isEnabled = selectedGameExecutablePath != null
                            peReportView?.text = result
                        }
                    }.start()
                }
            }
        }

        val extractFullGameButton = Button(this).apply {
            text = "EXTRAER JUEGO COMPLETO (Oblivion)"
            setOnClickListener {
                val savedTree = getSharedPreferences(PREFS, MODE_PRIVATE).getString("game_tree_uri", null)
                if (selectedIsoUri == null) {
                    peReportView?.text = "Primero selecciona el ISO de Oblivion."
                } else if (savedTree.isNullOrBlank()) {
                    peReportView?.text = "Primero pulsa 'Seleccionar carpeta del juego' y elige una carpeta con espacio suficiente."
                } else {
                    isEnabled = false
                    selectedPeBytes = null
                    selectedGameExecutablePath = null
                    peRunButton.isEnabled = false
                    peReportView?.text = "Preparando extracción completa. Se comprobará cada archivo y se conservará la estructura del juego..."
                    Thread {
                        var readyBytes: ByteArray? = null
                        val result = try {
                            val (message, exeBytes) = extractCompleteInnoGame(android.net.Uri.parse(savedTree)) { status ->
                                runOnUiThread { peReportView?.text = status }
                            }
                            readyBytes = exeBytes
                            message
                        } catch (e: Exception) {
                            "EXTRACCIÓN COMPLETA DETENIDA: ${e.message ?: "error desconocido"}. No se generó un manifiesto de instalación completa."
                        }
                        runOnUiThread {
                            isEnabled = true
                            selectedPeBytes = readyBytes
                            peRunButton.isEnabled = readyBytes != null
                            peReportView?.text = result + if (readyBytes != null)
                                "\n\nEl ejecutable verificado quedó preparado para la prueba de inicio x86-32."
                            else "\n\nLa extracción no quedó lista para ejecutar."
                        }
                    }.start()
                }
            }
        }

        val folderButton = Button(this).apply {
            text = "Seleccionar carpeta del juego"
            setOnClickListener {
                startActivityForResult(Intent(Intent.ACTION_OPEN_DOCUMENT_TREE).apply { addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION or Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION) }, 612)
            }
        }

        val bridgeTestButton = Button(this).apply {
            text = "Probar puente de archivos SAF"
            setOnClickListener {
                isEnabled = false
                peReportView?.text = "Probando lectura real de un archivo mediante JNI + SAF..."
                Thread {
                    val path = synchronized(gameFileUris) { gameFileUris.keys.sorted().firstOrNull() }
                    val output = if (path == null) {
                        "No hay índice de archivos. Primero selecciona la carpeta del juego."
                    } else {
                        try { nativeTestGameFileBridge(path) }
                        catch (e: Exception) { "Falló la prueba JNI/SAF: ${e.message ?: "desconocido"}" }
                    }
                    runOnUiThread {
                        peReportView?.text = output
                        isEnabled = true
                    }
                }.start()
            }
        }

        val dllLoaderButton = Button(this).apply {
            text = "Cargar DLL e iniciar proceso Win32 x86-32"
            setOnClickListener {
                isEnabled = false
                // Si hay un ISO seleccionado, nunca elegir setup.exe ni un EXE
                // residual de una carpeta SAF anterior: exigir Oblivion.exe exacto.
                val isoSelected = selectedIsoUri != null && selectedIsoEntries.isNotEmpty()
                val exePath = selectedGameExecutablePath ?: synchronized(gameFileUris) {
                    gameFileUris.keys.firstOrNull { it.substringAfterLast('/').equals("oblivion.exe", true) }
                } ?: if (isoSelected) {
                    selectedIsoEntries.firstOrNull {
                        it.path.substringAfterLast('/').equals("Oblivion.exe", true)
                    }?.path
                } else null
                if (exePath == null) {
                    val exeCandidates = if (isoSelected) selectedIsoEntries
                        .filter { it.path.endsWith(".exe", true) }
                        .joinToString("\\n") { it.path }
                    else "No se ha indexado Oblivion.exe en la carpeta elegida."
                    peReportView?.text = if (isoSelected) {
                        "El ISO sí está seleccionado, pero no contiene Oblivion.exe como archivo independiente.\\nEXE encontrados en el ISO:\\n$exeCandidates\\n\\nNo se usará setup.exe por error. El siguiente paso es extraer el contenido CAB/instalador."
                    } else {
                        "No se encontró Oblivion.exe. Selecciona el ISO o la carpeta real de instalación."
                    }
                    isEnabled = true
                } else {
                    peReportView?.text = "Leyendo EXE y cargando dependencias DLL mediante SAF..."
                    Thread {
                        val output = try { nativeTestDllLoader(exePath) }
                        catch (e: Exception) { "Prueba de cargador DLL: ${e.message ?: "error desconocido"}" }
                        runOnUiThread {
                            peReportView?.text = output
                            isEnabled = true
                        }
                    }.start()
                }
            }
        }

        peRunButton = Button(this).apply {
            text = "INTENTAR INICIO REAL: proceso Windows x86-32"
            isEnabled = false
            setOnClickListener {
                val path = selectedGameExecutablePath ?: synchronized(gameFileUris) {
                    gameFileUris.keys.firstOrNull { it.substringAfterLast('/').equals("oblivion.exe", true) }
                }
                val bytes = selectedPeBytes
                if (path == null && bytes == null) {
                    peReportView?.text = "Primero extrae el juego completo o selecciona un EXE."
                } else {
                    isEnabled = false
                    peReportView?.text = "Preparando proceso Win32: PE32, DLL recursivas, PEB/TEB, DllMain y punto de entrada..."
                    Thread {
                        val output = try {
                            if (path != null) {
                                if (selectedGameExecutablePath != null && virtualInnoStore?.contains(path) != true) verifyExtractedManifestForRun(path)
                                nativeTryRunGame(path)
                            } else nativeTryRunPe(bytes!!)
                        } catch (e: Exception) { "Error en el inicio Win32: ${e.message ?: "desconocido"}" }
                        runOnUiThread {
                            peReportView?.text = output
                            isEnabled = true
                        }
                    }.start()
                }
            }
        }

        val copyButton = Button(this).apply {
            text = "Copiar resultado"
            setOnClickListener {
                val clipboard = getSystemService(CLIPBOARD_SERVICE) as ClipboardManager
                clipboard.setPrimaryClip(ClipData.newPlainText("Resultado Dovahkiin", result.text))
                Toast.makeText(this@MainActivity, "Resultado copiado", Toast.LENGTH_SHORT).show()
            }
        }

        layout.addView(title)
        layout.addView(sub)
        layout.addView(qualityTitle)
        layout.addView(qualitySpinner, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
        layout.addView(qualityInfo)
        layout.addView(qualityNote)
        layout.addView(graphicsTitle)
        layout.addView(graphicsNote)
        layout.addView(graphicsView, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(240)))
        layout.addView(graphicsStats)
        layout.addView(gpuInfo)
        layout.addView(graphicsBackendInfo)
        layout.addView(vulkanStatus)
        layout.addView(vulkanView, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(180)))
        layout.addView(TextView(this).apply { text = "Presentación Vulkan nativa (prueba de pantalla)"; textSize = 18f; setPadding(0, 14, 0, 6) })
        layout.addView(vulkanView, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(180)))
        layout.addView(vulkanStatus)
        layout.addView(deviceInfo)
        layout.addView(displayTitle)
        layout.addView(displaySpinner, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
        layout.addView(displayInfo)
        layout.addView(audioTitle)
        layout.addView(audioButton, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
        layout.addView(audioNote)
        layout.addView(inputTitle)
        layout.addView(controllerInfo)
        layout.addView(TextView(this).apply {
            text = "Controles táctiles Windows"
            textSize = 15f
            setPadding(0, 4, 0, 6)
        })
        fun controlRow(vararg controls: Pair<String, Int>) {
            val row = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
            controls.forEach { (label, key) ->
                row.addView(createVirtualKeyButton(label, key), LinearLayout.LayoutParams(0, dp(46), 1f).apply {
                    setMargins(dp(3), dp(2), dp(3), dp(2))
                })
            }
            layout.addView(row, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
        }
        controlRow("W" to 0x57, "A" to 0x41, "S" to 0x53, "D" to 0x44)
        controlRow("ATACAR" to 0x01, "DEFENDER" to 0x02, "SALTAR" to 0x20)
        controlRow("USAR" to 0x45, "INVENTARIO" to 0x49, "MAPA" to 0x4D, "MENÚ" to 0x1B)
        controlRow("CORRER" to 0x10, "RECARGAR" to 0x52)
        val cameraPad = TextView(this).apply {
            text = "ARRASTRA AQUÍ PARA MOVER LA CÁMARA / CURSOR"
            textSize = 12f
            gravity = Gravity.CENTER
            setPadding(dp(8), dp(12), dp(8), dp(12))
            setBackgroundColor(0x223F6B8A)
            setOnTouchListener { view, event ->
                if (event.actionMasked == MotionEvent.ACTION_DOWN ||
                    event.actionMasked == MotionEvent.ACTION_MOVE ||
                    event.actionMasked == MotionEvent.ACTION_UP) {
                    val x = (event.x / view.width.coerceAtLeast(1) * 1920f).toInt().coerceIn(0, 1919)
                    val y = (event.y / view.height.coerceAtLeast(1) * 1080f).toInt().coerceIn(0, 1079)
                    nativeSetVirtualPointer(x, y)
                }
                true
            }
        }
        layout.addView(cameraPad, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(76)))
        layout.addView(stats)
        layout.addView(testButton, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
        layout.addView(peTitle)
        layout.addView(peButton, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
        layout.addView(isoButton, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
        layout.addView(exportSetupButton, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
        layout.addView(innoReportButton, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
        layout.addView(extractOblivionButton, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
        layout.addView(folderButton, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
        layout.addView(bridgeTestButton, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
        layout.addView(dllLoaderButton, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
        layout.addView(virtualMountButton, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
        layout.addView(extractFullGameButton, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
        layout.addView(peRunButton, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
        layout.addView(peReportView)
        layout.addView(copyButton, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
        layout.addView(result)
        setContentView(ScrollView(this).apply { addView(layout) })
    }

    @Deprecated("Usa el selector de documentos del sistema")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: android.content.Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (resultCode != RESULT_OK) return
        val uri = data?.data ?: return
        if (requestCode == 612) {
            val report = peReportView ?: return
            try {
                val flags = data?.flags ?: 0
                contentResolver.takePersistableUriPermission(uri, flags and (Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION))
                getSharedPreferences(PREFS, MODE_PRIVATE).edit().putString("game_tree_uri", uri.toString()).apply()
            } catch (e: Exception) {
                report.text = "No se pudo conservar el permiso de la carpeta: " + (e.message ?: "desconocido")
                return
            }
            report.text = "Inventariando archivos de la carpeta elegida..."
            Thread {
                val output = try { scanGameFolder(uri) }
                catch (e: Exception) { "No se pudo leer la carpeta: " + (e.message ?: "desconocido") }
                runOnUiThread { report.text = output }
            }.start()
            return
        }
        if (requestCode == 613) {
            val path = pendingIsoExportPath
            pendingIsoExportPath = null
            val isoUri = selectedIsoUri
            val report = peReportView ?: return
            if (path == null || isoUri == null) {
                report.text = "Se perdió la selección del setup.exe o del ISO. Vuelve a seleccionar el disco."
                return
            }
            report.text = "Copiando setup.exe desde el ISO por bloques y calculando SHA-256..."
            Thread {
                val output = try {
                    Iso9660Reader(contentResolver, isoUri).use { reader ->
                        val entry = reader.scan().firstOrNull { it.path.equals(path, true) }
                            ?: throw IllegalStateException("setup.exe ya no aparece en el ISO.")
                        val destination = contentResolver.openOutputStream(uri, "w")
                            ?: throw IllegalStateException("Android no permitió crear el archivo de destino.")
                        val digest = MessageDigest.getInstance("SHA-256")
                        destination.use { stream ->
                            DigestOutputStream(stream, digest).use { hashed ->
                                reader.copyEntryTo(entry, hashed, 128L * 1024L * 1024L)
                            }
                        }
                        val hash = digest.digest().joinToString("") { "%02x".format(it) }
                        "Exportación terminada.\nArchivo: setup.exe\nTamaño: ${entry.size} bytes\nSHA-256: $hash\n\nEl archivo se copió sin ejecutar el instalador ni modificar el ISO. Compártelo aquí como archivo adjunto para analizar su versión y estructura."
                    }
                } catch (e: Exception) {
                    "No se pudo exportar setup.exe: ${e.message ?: "error desconocido"}"
                }
                runOnUiThread { report.text = output }
            }.start()
            return
        }


        if (requestCode == 615) {
            val isoUri = selectedIsoUri
            val report = peReportView ?: return
            if (isoUri == null) {
                report.text = "No hay un ISO seleccionado."
                return
            }
            report.text = "Leyendo el índice Inno, extrayendo Oblivion.exe, verificando SHA-1 y validando PE32..."
            Thread {
                var temporary: java.io.File? = null
                var extractedPeBytes: ByteArray? = null
                var extractedPeAnalysis: String? = null
                val output = try {
                    val extraction = Iso9660Reader(contentResolver, isoUri).use { reader ->
                        val entries = reader.scan()
                        val setup = entries.firstOrNull { !it.isDirectory && it.path.substringAfterLast('/').equals("setup.exe", true) }
                            ?: throw IllegalStateException("No se encontró setup.exe.")
                        val extractor = InstallerExtractorRegistry.createInnoIso(reader, entries, setup)
                        val commonSource = IsoInstallerSource(reader, entries)
                        val tempFile = java.io.File.createTempFile("dovahkiin-oblivion-", ".exe", cacheDir)
                        temporary = tempFile
                        val chunkResult = extractor.use { active ->
                            active.open(commonSource)
                            val candidates = active.listEntries().filter {
                                it.path.substringAfterLast('/').equals("Oblivion.exe", true)
                            }
                            if (candidates.size != 1) throw IllegalStateException(
                                "Se esperaba una única entrada Oblivion.exe y se encontraron ${candidates.size}. Consulta el informe Inno."
                            )
                            java.io.FileOutputStream(tempFile).use { stream -> active.copyEntry(candidates.single(), stream) }
                            (active as? IsoInnoSetupExtractor)?.lastVerification()
                                ?: "Extracción terminada; verificación del extractor no disponible."
                        }
                        val peResult = GameManifestCodec.verifyPe32File(tempFile)
                        val gameDir = java.io.File(filesDir, "games/oblivion")
                        if (!gameDir.exists() && !gameDir.mkdirs()) throw IllegalStateException("No se pudo crear la carpeta interna del juego.")
                        val internalExe = java.io.File(gameDir, "Oblivion.exe")
                        java.io.FileInputStream(tempFile).use { input ->
                            java.io.FileOutputStream(internalExe).use { out ->
                                val buffer = ByteArray(1024 * 1024)
                                while (true) {
                                    val n = input.read(buffer)
                                    if (n < 0) break
                                    if (n > 0) out.write(buffer, 0, n)
                                }
                                out.fd.sync()
                            }
                        }
                        val manifest = GameManifestCodec.manifestForExtractedFile(
                            "The Elder Scrolls IV: Oblivion", "INNO_SETUP",
                            "games/oblivion/Oblivion.exe", internalExe, "8.25"
                        )
                        val manifestJson = GameManifestCodec.encode(manifest)
                        val manifestFile = java.io.File(gameDir, "game-manifest.json")
                        manifestFile.writeText(manifestJson, Charsets.UTF_8)
                        val manifestReloaded = GameManifestCodec.decode(manifestFile.readText(Charsets.UTF_8))
                        val manifestVerifiedExe = GameManifestCodec.resolveAndVerify(filesDir, manifestReloaded)
                        if (internalExe.length() in 1L..(128L * 1024L * 1024L)) {
                            extractedPeBytes = manifestVerifiedExe.readBytes()
                            extractedPeAnalysis = runCatching { nativeInspectPe(extractedPeBytes!!) }.getOrElse { "Error en auditoría PE/importaciones: ${it.message ?: "desconocido"}" }
                        }
                        val destination = contentResolver.openOutputStream(uri, "w")
                            ?: throw IllegalStateException("Android no permitió escribir el EXE de destino.")
                        destination.use { out ->
                            java.io.FileInputStream(internalExe).use { input ->
                                val buffer = ByteArray(1024 * 1024)
                                while (true) {
                                    val n = input.read(buffer)
                                    if (n < 0) break
                                    if (n > 0) out.write(buffer, 0, n)
                                }
                            }
                        }
                        "$chunkResult\n$peResult\nManifiesto releído y validado: ${manifestVerifiedExe.name}\nSHA-256: ${manifest.executableSha256}\nManifiesto: ${manifestFile.absolutePath}\nTamaño: ${manifest.executableSize} bytes"
                    }
                    extraction + "\n\nAnálisis de importaciones y APIs del EXE:\n" + (extractedPeAnalysis ?: "No se pudo analizar el EXE.") + "\n\nCopia guardada en el almacenamiento elegido y en el directorio interno del emulador. El punto de entrada aún requiere una prueba controlada; esto no significa que Oblivion ya arranque."
                } catch (e: Exception) {
                    "No se pudo extraer/validar Oblivion.exe: ${e.message ?: "error desconocido"}"
                } finally {
                    try { temporary?.delete() } catch (_: Exception) {}
                }
                runOnUiThread {
                    selectedPeBytes = extractedPeBytes
                    peRunButton.isEnabled = extractedPeBytes != null
                    report.text = output + if (extractedPeBytes != null)
                        "\\n\\nEl EXE verificado ya está cargado para la prueba limitada del punto de entrada x86-32."
                    else "\n\nEl EXE supera el límite de 128 MiB; se conserva en disco y no se carga completo en RAM."
                }
            }.start()
            return
        }

        if (requestCode == 614) {
            val isoUri = selectedIsoUri
            val report = peReportView ?: return
            if (isoUri == null) {
                report.text = "No hay una ISO seleccionada. Vuelve a seleccionar el disco."
                return
            }
            report.text = "Analizando setup.exe y muestras acotadas de los 12 paquetes BIN..."
            Thread {
                val output = try {
                    val diagnostic = Iso9660Reader(contentResolver, isoUri).use { reader ->
                        val entries = reader.scan()
                        reader.buildInnoDiagnosticReport(entries)
                    }
                    val destination = contentResolver.openOutputStream(uri, "w")
                        ?: throw IllegalStateException("Android no permitió crear el informe.")
                    destination.use { it.write(diagnostic.toByteArray(Charsets.UTF_8)) }
                    "Informe técnico exportado correctamente: inno_setup_diagnostico.txt.\nNo se extrajo ni ejecutó ningún archivo. Adjunta ese TXT aquí para terminar de identificar offsets, cabeceras y compresión."
                } catch (e: Exception) {
                    "No se pudo generar el informe Inno Setup: ${e.message ?: "error desconocido"}"
                }
                runOnUiThread { report.text = output }
            }.start()
            return
        }
        if (requestCode != 610 && requestCode != 611) return
        if (requestCode == 611) {
            try {
                val flags = data?.flags ?: 0
                contentResolver.takePersistableUriPermission(uri, flags and (Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION))
                getSharedPreferences(PREFS, MODE_PRIVATE).edit().putString("game_iso_uri", uri.toString()).apply()
            } catch (e: Exception) {
                peReportView?.text = "No se pudo conservar el permiso de la ISO: " + (e.message ?: "desconocido")
                return
            }
            selectedIsoUri = uri
            virtualInnoStore = null
            selectedGameExecutablePath = null
            selectedIsoEntries = emptyList()
            val report = peReportView ?: return
            selectedPeBytes = null
            peRunButton.isEnabled = false
            report.text = "Buscando ejecutables y leyendo únicamente sus cabeceras PE..."
            Thread {
                try {
                    val scanResult = Iso9660Reader(contentResolver, uri).use { reader ->
                        val found = reader.scan()
                        val headers = found.associateWith { entry ->
                            val ext = entry.path.substringAfterLast('.', "").lowercase()
                            if (ext == "exe" || ext == "dll") reader.inspectPe(entry) else null
                        }
                        val setupPath = found.firstOrNull {
                            it.path.substringAfterLast('/').equals("setup.exe", true)
                        }?.path
                        val detection = InstallerDetector.detect(IsoInstallerSource(reader, found), setupPath)
                        val candidates = found.asSequence()
                            .filter { !it.isDirectory && it.path.endsWith(".exe", true) }
                            .mapNotNull { entry ->
                                val pe = headers[entry] ?: return@mapNotNull null
                                val imports = if (pe.architecture == "PE32 x86-32") runCatching { reader.inspectPeImports(entry).dlls }.getOrDefault(emptyList()) else emptyList()
                                ExecutableCandidateSelector.score(entry.path, entry.size, pe, imports)
                            }.toList()
                        val selection = ExecutableCandidateSelector.select(candidates)
                        Triple(found, headers, detection to selection)
                    }
                    val entries = scanResult.first
                    val headers = scanResult.second
                    val installerDetection = scanResult.third.first
                    val candidateSelection = scanResult.third.second
                    selectedIsoEntries = entries
                    runOnUiThread {
                        if (entries.isEmpty()) {
                            report.text = "ISO leído, pero no se encontraron EXE, DLL, CAB, MSI, INI o BSA. Puede ser UDF-only o usar otro formato."
                        } else {
                            val labels = entries.map { entry ->
                                val info = headers[entry]
                                val marker = when {
                                    entry.path.equals("Oblivion.exe", true) -> "★ CANDIDATO OBLIVION.EXE"
                                    info?.architecture == "PE32 x86-32" && entry.path.endsWith(".exe", true) -> "PE32 x86-32"
                                    info?.architecture == "PE32+ x86-64" -> "PE32+ x86-64"
                                    info != null -> info.architecture
                                    entry.path.endsWith(".cab", true) -> "PAQUETE CAB"
                                    entry.path.endsWith(".msi", true) -> "INSTALADOR MSI"
                                    entry.path.endsWith(".exe", true) -> "EXE SIN PE VÁLIDO"
                                    else -> entry.path.substringAfterLast('.', "archivo").uppercase()
                                }
                                "$marker · ${entry.path} · ${entry.size / 1024} KB"
                            }.toTypedArray()
                            AlertDialog.Builder(this)
                                .setTitle("Inventario ISO · ${entries.size} archivos")
                                .setItems(labels) { _, which ->
                                    val chosen = entries[which]
                                    val info = headers[chosen]
                                    report.text = "CLASIFICACIÓN AUTOMÁTICA DEL INSTALADOR\nFamilia: ${installerDetection.family}\nConfianza orientativa: ${installerDetection.confidence}%\nVeredicto: ${installerDetection.verdict}\nEvidencia: ${installerDetection.evidence.joinToString(" | ").ifEmpty { "ninguna" }}\nArchivos relacionados: ${installerDetection.relatedFiles.joinToString().ifEmpty { "ninguno" }}\n${candidateSelection.verdict}\nCandidatos PE32:\n${candidateSelection.candidates.take(10).joinToString("\n") { "${it.score} pts · ${it.path} · ${it.reasons.joinToString(", ")}" }.ifEmpty { "ninguno" }}\n${InstallerPipelineSelfTest.run()}\n${GameManifestCodec.selfTest()}\n\nSeleccionado: ${chosen.path}\nTamaño: ${chosen.size} bytes\nCabecera: ${info?.architecture ?: "no es un PE reconocido"}"
                                    if (!chosen.path.endsWith(".exe", true)) {
                                        report.append("\nNo es un EXE. CAB/MSI son paquetes de instalación, no ejecutables PE.")
                                        return@setItems
                                    }
                                    if (info == null) {
                                        report.append("\nNo se encontró una cabecera PE válida. No se intentará ejecutar este archivo.")
                                        return@setItems
                                    }
                                    if (info.architecture != "PE32 x86-32") {
                                        report.append("\nEl objetivo actual es x86-32; este archivo no se cargará como juego.")
                                        return@setItems
                                    }
                                    if (chosen.size > 128L * 1024 * 1024) {
                                        report.append("\nSupera el límite seguro actual de 128 MB. Se identificó sin cargarlo completo en RAM.")
                                        return@setItems
                                    }
                                    report.append("\nAnalizando la tabla de importaciones directamente desde el ISO (lecturas pequeñas; no se carga el EXE completo)...")
                                    peRunButton.isEnabled = false
                                    selectedPeBytes = null
                                    Thread {
                                        val output = try {
                                            Iso9660Reader(contentResolver, uri).use { reader ->
                                                val current = reader.scan().firstOrNull { it.path.equals(chosen.path, true) }
                                                    ?: throw IllegalStateException("El archivo ya no aparece en el ISO.")
                                                val imports = reader.inspectPeImports(current)
                                                buildString {
                                                    append("ARCHIVO: ${chosen.path}\n")
                                                    append("PE32 x86-32 · secciones: ${info.sections} · Entry RVA: 0x${info.entryRva.toString(16)}\n")
                                                    if (chosen.path.substringAfterLast('/').equals("Setup.exe", true)) {
                                                        val installer = reader.inspectInstaller(current)
                                                        append("INSTALADOR: ${installer.family}\n")
                                                        append("Versión detectada: ${installer.version ?: "no identificada"}\n")
                                                        append("Bloques zlb localizados: ${installer.zlbCount} · archivos de datos externos: ${installer.externalSliceCount}\n")
                                                        append("Loader antiguo Inno: ${installer.hasLegacyLoaderMagic}\n")
                                                        if (installer.zlbOffsets.isNotEmpty()) append("Primeros offsets zlb: ${installer.zlbOffsets.joinToString { "0x${it.toString(16)}" }}\n")
                                                        val packageReport = reader.inspectInnoPackage(selectedIsoEntries)
                                                        append("PAQUETES EXTERNOS setup-N.bin: ${packageReport.slices.size}\n")
                                                        append("Tamaño total de paquetes: ${packageReport.totalBytes / (1024L * 1024L)} MB\n")
                                                        packageReport.slices.forEach { slice ->
                                                            append("  ${slice.name}: ${slice.size / (1024L * 1024L)} MB · firma ${slice.signature} · ${if (slice.valid) "válida" else "no reconocida"}\n")
                                                        }
                                                        if (packageReport.missingNumbers.isNotEmpty()) append("FALTAN PAQUETES: ${packageReport.missingNumbers.joinToString()}\n")
                                                        append("Nota: se verificaron las cabeceras de los paquetes sin cargarlos completos en RAM. La descompresión del contenido todavía no está implementada.\n")
                                                    }
                                                    append("DLL importadas: ${imports.dllCount} · símbolos: ${imports.symbolCount}\n")
                                                    append("Memoria usada para análisis: bloques pequeños; EXE completo no cargado.\n\n")
                                                    append(imports.details.joinToString("\n"))
                                                    if (imports.truncated) append("\n\n[Informe recortado por límite de seguridad; el análisis no se detuvo por falta de memoria.]")
                                                    append("\n\nEste informe identifica dependencias; todavía no ejecuta el EXE ni confirma que las DLL/API estén implementadas.")
                                                }
                                            }
                                        } catch (e: Exception) {
                                            "No se pudieron analizar las dependencias de ${chosen.path}: ${e.message ?: "error desconocido"}"
                                        }
                                        runOnUiThread {
                                            report.text = output
                                            peRunButton.isEnabled = false
                                        }
                                    }.start()
                                }
                                .setNegativeButton("Cerrar", null)
                                .show()
                        }
                    }
                } catch (e: Exception) {
                    runOnUiThread { report.text = "No se pudo leer el ISO: ${e.message ?: "formato no compatible"}" }
                }
            }.start()
            return
        }
        val report = peReportView ?: return
        report.text = "Leyendo ejecutable seleccionado..."
        Thread {
            val output = try {
                val stream = contentResolver.openInputStream(uri) ?: throw IllegalStateException("No se pudo abrir el archivo.")
                stream.use { input ->
                    val buffer = ByteArray(64 * 1024)
                    val bytes = ByteArrayOutputStream()
                    var total = 0
                    while (true) {
                        val count = input.read(buffer)
                        if (count < 0) break
                        total += count
                        if (total > 128 * 1024 * 1024) throw IllegalStateException("El archivo supera el límite de 128 MB.")
                        bytes.write(buffer, 0, count)
                    }
                    val dataBytes = bytes.toByteArray()
                    selectedPeBytes = dataBytes
                    runOnUiThread {
                        peRunButton.isEnabled = true
                        // Se habilita después de conservar el archivo seleccionado.
                        peReportView?.text = "Archivo recibido. Analizando PE32..."
                    }
                    nativeInspectPe(dataBytes)
                }
            } catch (e: Exception) {
                "Error al analizar el archivo: ${e.message ?: "desconocido"}"
            }
            runOnUiThread { report.text = output }
        }.start()
    }

    /**
     * Full Inno Setup 5.5.0 extraction into the SAF folder selected by the user.
     * Every regular payload entry is streamed, SHA-1 checked by the Inno reader,
     * SHA-256 indexed in the game manifest, and exposed to the native file bridge.
     */
    private fun extractCompleteInnoGame(
        treeUri: android.net.Uri,
        progress: (String) -> Unit
    ): Pair<String, ByteArray?> {
        val isoUri = selectedIsoUri ?: error("No hay ISO seleccionado.")
        val tree = DocumentFile.fromTreeUri(this, treeUri) ?: error("Android no pudo abrir la carpeta SAF.")
        require(tree.isDirectory && tree.canWrite()) { "La carpeta elegida no permite escritura." }
        val existingGameRoot = tree.findFile("Oblivion_Dovahkiin")
        require(existingGameRoot == null || existingGameRoot.isDirectory) {
            "Ya existe un archivo llamado Oblivion_Dovahkiin; elige otra carpeta de salida o renómbralo."
        }
        val gameRoot = existingGameRoot ?: tree.createDirectory("Oblivion_Dovahkiin")
            ?: error("No se pudo crear Oblivion_Dovahkiin en la carpeta elegida.")
        gameRoot.findFile("game-manifest.json")?.let {
            require(it.delete()) { "No se pudo invalidar el manifiesto anterior antes de extraer." }
        }
        selectedGameExecutablePath = null
        synchronized(gameFileUris) {
            gameFileUris.clear()
            gameIndexReady = false
        }

        var exeBytes: ByteArray? = null
        val manifestFiles = ArrayList<ManifestFile>()
        val seenPaths = HashSet<String>()
        val uriIndex = HashMap<String, android.net.Uri>()
        var totalWritten = 0L
        var totalExpected = 0L
        var extractedCount = 0
        var expectedFileCount = 0
        var specialInstallerRecords = 0
        var exeRelativePath: String? = null
        var exeSize = 0L
        var exeHash = ""

        Iso9660Reader(contentResolver, isoUri).use { reader ->
            val entries = reader.scan()
            val setup = entries.firstOrNull { !it.isDirectory && it.path.substringAfterLast('/').equals("setup.exe", true) }
                ?: error("No se encontró setup.exe dentro del ISO.")
            val metadata = reader.inspectInno550Metadata(setup)
            require(metadata.offset1 == 0L) { "Este instalador usa payload embebido en setup.exe; el modo actual requiere slices externos." }
            require(metadata.files.isNotEmpty()) { "El índice Inno no contiene archivos instalables." }
            require(metadata.files.size <= 50000) { "El instalador supera el límite seguro de 50,000 archivos." }
            // Inno {tmp} records are temporary installer assets, not installed game files.
            // Skip only this known macro; every other unresolved macro remains a hard error.
            val gamePayloadFiles = metadata.files.filter { file ->
                if (file.fileType != 0) return@filter false
                val destination = file.destination.lowercase(Locale.ROOT)
                !(destination == "{tmp}" || destination.startsWith("{tmp}/") ||
                    destination.startsWith("{tmp}" + 92.toChar()))
            }
            specialInstallerRecords = metadata.files.size - gamePayloadFiles.size
            require(gamePayloadFiles.isNotEmpty()) { "El instalador no contiene archivos normales del juego." }

            val work = gamePayloadFiles.map { file ->
                require(file.locationEntry != 0xFFFFFFFFL) { "Entrada externa sin payload incorporado: ${file.destination}." }
                val location = metadata.locations.getOrNull(file.locationEntry.toInt())
                    ?: error("LocationEntry fuera de rango para ${file.destination}.")
                val destinationDir = file.destination.replace('\\', '/').trimEnd('/')
                val destinationName = file.destinationName.replace('\\', '/').trim('/').ifBlank {
                    file.source.substringAfterLast('\\').substringAfterLast('/')
                }
                val combinedDestination = when {
                    destinationDir.equals("{app}", true) -> destinationName
                    destinationDir.startsWith("{app}/", true) ->
                        destinationDir.substring(6).trim('/') + "/" + destinationName
                    destinationDir.isBlank() -> destinationName
                    else -> destinationDir.trim('/') + "/" + destinationName
                }
                val raw = combinedDestination
                    .replace(Regex("(?i)^\\{app\\}/?"), "")
                    .removePrefix("./")
                require(!raw.contains('{') && !raw.contains('}')) { "Macro de ruta Inno no resuelta en: ${file.destination}" }
                val safe = ExtractionSafety.validateRelativePath(raw)
                require(seenPaths.add(safe.lowercase(Locale.ROOT))) { "El instalador contiene rutas de destino duplicadas: $safe" }
                require(location.originalSize in 0L..(8L * 1024L * 1024L * 1024L)) { "Archivo fuera del límite seguro de 8 GiB: $safe" }
                totalExpected = Math.addExact(totalExpected, location.originalSize)
                Triple(file, location, safe)
            }
            require(totalExpected <= 32L * 1024L * 1024L * 1024L) { "El juego supera el límite de extracción de 32 GiB." }
            expectedFileCount = work.size

            for ((index, item) in work.withIndex()) {
                val (file, location, relative) = item
                progress("Extrayendo ${index + 1}/${work.size}: $relative\n" +
                    "Completado: ${totalWritten / (1024 * 1024)} MiB / ${totalExpected / (1024 * 1024)} MiB")
                val parts = relative.split('/')
                var parent = gameRoot
                for (part in parts.dropLast(1)) {
                    val existingDirectory = parent.findFile(part)
                    if (existingDirectory != null) {
                        require(existingDirectory.isDirectory) {
                            "Conflicto de rutas: se necesita un directorio llamado $part, pero ya existe como archivo."
                        }
                        parent = existingDirectory
                    } else {
                        parent = parent.createDirectory(part)
                            ?: error("No se pudo crear el directorio $part para $relative")
                    }
                }
                val leaf = parts.last()
                parent.findFile(leaf)?.let { old ->
                    require(old.isFile) { "Conflicto de rutas: se necesita un archivo llamado $leaf, pero ya existe como directorio."
                    }
                    require(old.delete()) { "No se pudo reemplazar el archivo existente: $relative" }
                }
                val target = parent.createFile("application/octet-stream", leaf)
                    ?: error("No se pudo crear el archivo: $relative")
                val digest = MessageDigest.getInstance("SHA-256")
                val output = contentResolver.openOutputStream(target.uri, "w")
                    ?: error("No se pudo abrir para escritura: $relative")
                try {
                    java.security.DigestOutputStream(output, digest).use { hashed ->
                        if (location.originalSize == 0L) {
                            require(location.sha1.equals("da39a3ee5e6b4b0d3255bfef95601890afd80709", true)) {
                                "SHA-1 incorrecto para el archivo vacío: $relative"
                            }
                        } else {
                            reader.extractInno550File(entries, metadata, file, hashed, 8L * 1024L * 1024L * 1024L)
                        }
                    }
                } catch (e: Exception) {
                    target.delete()
                    throw e
                }
                val sha256 = digest.digest().joinToString("") { "%02x".format(it) }
                manifestFiles.add(ManifestFile(relative, location.originalSize, sha256))
                uriIndex[relative.lowercase(Locale.ROOT)] = target.uri
                totalWritten = Math.addExact(totalWritten, location.originalSize)
                extractedCount++

                if (leaf.equals("Oblivion.exe", true)) {
                    require(exeRelativePath == null) { "Se encontraron varios archivos llamados Oblivion.exe; selección ambigua." }
                    exeRelativePath = relative
                    exeSize = location.originalSize
                    exeHash = sha256
                    if (exeSize in 1L..(128L * 1024L * 1024L)) {
                        val temp = java.io.File.createTempFile("dovahkiin-oblivion-full-", ".exe", cacheDir)
                        try {
                            contentResolver.openInputStream(target.uri)?.use { input ->
                                java.io.FileOutputStream(temp).use { out ->
                                    input.copyTo(out, 1024 * 1024)
                                    out.fd.sync()
                                }
                            } ?: error("No se pudo releer Oblivion.exe desde la carpeta SAF.")
                            require(temp.length() == exeSize) { "Oblivion.exe cambió de tamaño al releerlo desde SAF." }
                            require(GameManifestCodec.sha256File(temp).equals(exeHash, true)) { "SHA-256 de Oblivion.exe no coincide después de releerlo desde SAF." }
                            GameManifestCodec.verifyPe32File(temp)
                            exeBytes = temp.readBytes()
                            require(exeBytes?.size?.toLong() == exeSize) { "Lectura final de Oblivion.exe incompleta." }
                        } finally {
                            temp.delete()
                        }
                    }
                }
            }
        }

        require(totalWritten == totalExpected) { "Tamaño total extraído no coincide: escrito=$totalWritten, esperado=$totalExpected." }
        require(extractedCount == expectedFileCount) { "Conteo de archivos extraídos no coincide: $extractedCount/$expectedFileCount." }
        val finalExePath = exeRelativePath ?: error("No se encontró Oblivion.exe entre los archivos instalables.")
        selectedGameExecutablePath = finalExePath
        val bytes = exeBytes ?: error("Oblivion.exe supera 128 MiB o no pudo cargarse para el análisis.")
        val manifest = GameManifest(
            "The Elder Scrolls IV: Oblivion", "INNO_SETUP", finalExePath,
            exeSize, exeHash, "PE32 x86-32", "8.28", Instant.now().toString(), manifestFiles
        )
        gameRoot.findFile("game-manifest.json")?.let {
            require(it.delete()) { "No se pudo reemplazar el manifiesto anterior." }
        }
        val manifestFile = gameRoot.createFile("application/json", "game-manifest.json")
            ?: error("No se pudo crear game-manifest.json.")
        val encodedManifest = GameManifestCodec.encode(manifest)
        contentResolver.openOutputStream(manifestFile.uri, "w")?.bufferedWriter(Charsets.UTF_8)?.use {
            it.write(encodedManifest)
            it.flush()
        } ?: error("No se pudo escribir game-manifest.json.")
        val manifestReadback = contentResolver.openInputStream(manifestFile.uri)?.bufferedReader(Charsets.UTF_8)?.use { it.readText() }
            ?: error("No se pudo releer game-manifest.json desde SAF.")
        require(GameManifestCodec.decode(manifestReadback) == manifest) { "El manifiesto guardado no coincide con el generado." }

        synchronized(gameFileUris) {
            gameFileUris.clear()
            uriIndex.forEach { (path, fileUri) -> gameFileUris[path] = fileUri }
            gameIndexReady = true
        }
        val analysis = runCatching { nativeInspectPe(bytes) }.getOrElse {
            "Auditoría PE pendiente: ${it.message ?: "error desconocido"}"
        }
        return Pair(
            "EXTRACCIÓN COMPLETA TERMINADA Y VERIFICADA.\n" +
                "Archivos del juego extraídos: $extractedCount · registros especiales del instalador omitidos: $specialInstallerRecords\n" +
                "Tamaño total: ${totalWritten / (1024 * 1024)} MiB\n" +
                "Carpeta: ${gameRoot.uri}\n" +
                "Ejecutable: $finalExePath ($exeSize bytes)\n" +
                "SHA-256 Oblivion.exe: $exeHash\n" +
                "Manifiesto: game-manifest.json (${manifestFiles.size} archivos)\n\n" +
                "Auditoría de DLL y APIs:\n$analysis\n\n" +
                "El índice SAF queda conectado al puente de archivos del emulador. La siguiente fase es el arranque real del proceso Win32.",
            bytes
        )
    }

    /** Revalidates the saved manifest and actual EXE bytes immediately before native execution. */
    private fun verifyExtractedManifestForRun(executablePath: String) {
        val savedTree = getSharedPreferences(PREFS, MODE_PRIVATE).getString("game_tree_uri", null)
            ?: error("No hay una carpeta SAF guardada para verificar el manifiesto.")
        val tree = DocumentFile.fromTreeUri(this, android.net.Uri.parse(savedTree))
            ?: error("No se pudo abrir la carpeta SAF del juego.")
        val gameRoot = tree.findFile("Oblivion_Dovahkiin")?.takeIf { it.isDirectory }
            ?: error("No existe la carpeta Oblivion_Dovahkiin.")
        val manifestFile = gameRoot.findFile("game-manifest.json")
            ?: error("Falta game-manifest.json; vuelve a extraer el juego.")
        val json = contentResolver.openInputStream(manifestFile.uri)?.bufferedReader(Charsets.UTF_8)?.use { it.readText() }
            ?: error("No se pudo leer game-manifest.json.")
        val manifest = GameManifestCodec.decode(json)
        require(manifest.installerFamily == "INNO_SETUP" && manifest.architecture == "PE32 x86-32") {
            "El manifiesto no corresponde a una instalación Inno Setup x86-32 compatible."
        }
        require(manifest.executableRelativePath.equals(executablePath, true)) {
            "La ruta del EXE no coincide con el manifiesto. Esperado: ${manifest.executableRelativePath}; recibido: $executablePath."
        }
        val listed = manifest.files.singleOrNull { it.relativePath.equals(executablePath, true) }
            ?: error("El EXE no aparece de forma única en la lista de archivos del manifiesto.")
        require(listed.size == manifest.executableSize && listed.sha256.equals(manifest.executableSha256, true)) {
            "Los datos del EXE en el manifiesto son inconsistentes."
        }
        val key = executablePath.replace('\\', '/')
        val uri = synchronized(gameFileUris) {
            gameFileUris.entries.singleOrNull { it.key.equals(key, true) }?.value
        } ?: error("El EXE no está en el índice SAF actual; vuelve a indexar la carpeta.")
        val digest = MessageDigest.getInstance("SHA-256")
        var actualSize = 0L
        contentResolver.openInputStream(uri)?.use { input ->
            val buffer = ByteArray(1024 * 1024)
            while (true) {
                val n = input.read(buffer)
                if (n < 0) break
                if (n == 0) continue
                actualSize = Math.addExact(actualSize, n.toLong())
                require(actualSize <= manifest.executableSize) { "Oblivion.exe es mayor que el tamaño declarado en el manifiesto." }
                digest.update(buffer, 0, n)
            }
        } ?: error("No se pudo abrir Oblivion.exe para la verificación final.")
        val actualHash = digest.digest().joinToString("") { "%02x".format(it) }
        require(actualSize == manifest.executableSize) {
            "Tamaño de Oblivion.exe cambió: esperado ${manifest.executableSize}, leído $actualSize."
        }
        require(actualHash.equals(manifest.executableSha256, true)) {
            "SHA-256 de Oblivion.exe cambió desde la extracción; se bloqueó el inicio."
        }
    }

    private fun scanGameFolder(treeUri: android.net.Uri): String {
        val resolver = contentResolver
        synchronized(gameFileUris) { gameFileUris.clear(); gameIndexReady = false }
        val rootId = DocumentsContract.getTreeDocumentId(treeUri)
        val important = setOf("EXE", "DLL", "BSA", "ESP", "ESM", "INI", "DAT", "BIN")
        val found = ArrayList<String>()
        val visited = HashSet<String>()
        var files = 0
        var directories = 0
        var totalBytes = 0L
        var capped = false
        fun walk(parentId: String, parentPath: String, depth: Int) {
            if (depth > 20 || !visited.add(parentId) || files + directories > 20000) return
            val childrenUri = DocumentsContract.buildChildDocumentsUriUsingTree(treeUri, parentId)
            val projection = arrayOf(DocumentsContract.Document.COLUMN_DOCUMENT_ID, DocumentsContract.Document.COLUMN_DISPLAY_NAME, DocumentsContract.Document.COLUMN_MIME_TYPE, DocumentsContract.Document.COLUMN_SIZE)
            resolver.query(childrenUri, projection, null, null, null)?.use { cursor ->
                val idCol = cursor.getColumnIndexOrThrow(DocumentsContract.Document.COLUMN_DOCUMENT_ID)
                val nameCol = cursor.getColumnIndexOrThrow(DocumentsContract.Document.COLUMN_DISPLAY_NAME)
                val mimeCol = cursor.getColumnIndexOrThrow(DocumentsContract.Document.COLUMN_MIME_TYPE)
                val sizeCol = cursor.getColumnIndex(DocumentsContract.Document.COLUMN_SIZE)
                while (cursor.moveToNext()) {
                    val id = cursor.getString(idCol) ?: continue
                    val name = cursor.getString(nameCol) ?: "(sin nombre)"
                    val mime = cursor.getString(mimeCol) ?: ""
                    val path = if (parentPath.isEmpty()) name else "$parentPath/$name"
                    if (mime == DocumentsContract.Document.MIME_TYPE_DIR) {
                        directories++
                        walk(id, path, depth + 1)
                    } else {
                        files++
                        synchronized(gameFileUris) {
                            gameFileUris[path.replace('\\', '/').lowercase(Locale.ROOT)] =
                                DocumentsContract.buildDocumentUriUsingTree(treeUri, id)
                        }
                        val size = if (sizeCol < 0 || cursor.isNull(sizeCol)) -1L else cursor.getLong(sizeCol)
                        if (size > 0) totalBytes += size
                        val ext = name.substringAfterLast('.', "").uppercase(Locale.ROOT)
                        if (ext in important) {
                            if (found.size < 250) found.add("$path · " + if (size >= 0) "${size / (1024 * 1024)} MB" else "tamaño desconocido") else capped = true
                        }
                    }
                }
            }
        }
        walk(rootId, "", 0)
        synchronized(gameFileUris) { gameIndexReady = true }
        val result = StringBuilder()
        result.append("Carpeta del juego indexada mediante SAF (lectura y escritura sujetas a permisos del proveedor).\n")
        result.append("Directorios: $directories · Archivos: $files · Tamaño conocido: ${totalBytes / (1024 * 1024)} MB\n")
        result.append("Archivos relevantes: ${found.size}" + if (capped) " o más" else "" + "\n")
        if (found.isEmpty()) result.append("No se encontraron EXE/DLL/BSA/ESP/ESM/INI. Comprueba que elegiste la carpeta correcta.\n")
        else found.forEach { result.append(it).append('\n') }
        result.append("\nEl permiso del árbol queda guardado para futuras sesiones. El emulador puede leer y crear/escribir archivos dentro de esta carpeta autorizada; todavía no instala ni ejecuta el juego.")
        return result.toString()
    }
    // Native x86 file APIs request only the blocks they need through SAF.
    @Synchronized
    private fun resolveGameFileUri(relativePath: String): android.net.Uri? {
        val normalized = relativePath.replace('\\', '/').trimStart('/').lowercase(Locale.ROOT)
        synchronized(gameFileUris) {
            gameFileUris[normalized]?.let { return it }
            // Windows puede enviar la ruta absoluta de instalación; buscar un sufijo único
            // dentro de la carpeta que el usuario seleccionó, sin salir de ese árbol.
            val suffix = "/$normalized"
            val matches = gameFileUris.entries.filter { (key, _) ->
                normalized.isNotEmpty() && (key.endsWith(suffix) || normalized.endsWith("/$key"))
            }
            return if (matches.size == 1) matches[0].value else null
        }
    }

    private fun resolveIsoEntry(relativePath: String): Iso9660Reader.Entry? {
        val normalized = relativePath.replace('\\', '/').trim('/').lowercase(Locale.ROOT)
        if (normalized.isEmpty()) return null
        val matches = selectedIsoEntries.filter { entry ->
            val path = entry.path.replace('\\', '/').trim('/').lowercase(Locale.ROOT)
            path == normalized || path.endsWith("/$normalized") || normalized.endsWith("/$path")
        }
        return matches.singleOrNull()
    }

    fun nativeGameFileSize(relativePath: String): Long {
        return try {
            ensureGameFileIndex()
            // El ISO seleccionado tiene prioridad sobre cualquier árbol SAF
            // guardado de una sesión anterior.
            if (selectedIsoUri != null) {
                resolveIsoEntry(relativePath)?.let { return it.size }
                val virtualSize = runCatching { ensureVirtualInnoStore()?.size(relativePath) ?: -1L }.getOrDefault(-1L)
                if (virtualSize >= 0L) return virtualSize
            }
            val uri = resolveGameFileUri(relativePath)
            if (uri == null) {
                resolveIsoEntry(relativePath)?.let { return it.size }
                return -1L
            }
            contentResolver.query(uri, arrayOf(DocumentsContract.Document.COLUMN_SIZE), null, null, null)?.use { cursor ->
                if (cursor.moveToFirst()) {
                    val col = cursor.getColumnIndex(DocumentsContract.Document.COLUMN_SIZE)
                    if (col >= 0 && !cursor.isNull(col)) cursor.getLong(col) else -1L
                } else -1L
            } ?: -1L
        } catch (_: Exception) { -1L }
    }

    @Synchronized
    fun nativeReadGameFile(relativePath: String, offset: Long, requested: Int): ByteArray? {
        if (offset < 0L || requested < 0 || requested > 1024 * 1024) return null
        return try {
            ensureGameFileIndex()
            // Leer del ISO seleccionado antes de consultar carpetas SAF antiguas.
            val isoUri = selectedIsoUri
            val isoEntry = if (isoUri != null) resolveIsoEntry(relativePath) else null
            if (isoUri != null && isoEntry != null) {
                return Iso9660Reader(contentResolver, isoUri).use { reader ->
                    val current = reader.scan().firstOrNull { it.path.equals(isoEntry.path, true) } ?: return@use null
                    reader.readEntryRange(current, offset, requested)
                }
            }
            if (isoUri != null) {
                val virtualBytes = ensureVirtualInnoStore()?.read(relativePath, offset, requested)
                if (virtualBytes != null) return virtualBytes
            }
            val uri = resolveGameFileUri(relativePath)
            if (uri == null) return null
            val stream = contentResolver.openInputStream(uri) ?: return null
            stream.use { input ->
                var remaining = offset
                while (remaining > 0L) {
                    val skipped = input.skip(remaining)
                    if (skipped > 0L) remaining -= skipped else { if (input.read() < 0) return null; remaining-- }
                }
                val buffer = ByteArray(requested)
                var total = 0
                while (total < requested) {
                    val n = input.read(buffer, total, requested - total)
                    if (n < 0) break
                    total += n
                }
                buffer.copyOf(total)
            }
        } catch (_: Exception) { null }
    }

    @Synchronized
    private fun ensureVirtualInnoStore(): InnoVirtualGameStore? {
        val uri = selectedIsoUri ?: getSharedPreferences(PREFS, MODE_PRIVATE)
            .getString("game_iso_uri", null)?.let { android.net.Uri.parse(it) } ?: return null
        selectedIsoUri = uri
        var store = virtualInnoStore
        if (store == null) {
            store = InnoVirtualGameStore(this, contentResolver, uri)
            virtualInnoStore = store
        }
        return store
    }

    // Crea archivos únicamente dentro del árbol SAF que el usuario autorizó.
    @Synchronized
    fun nativeCreateGameFile(relativePath: String, overwrite: Boolean): Boolean {
        return try {
            ensureGameFileIndex()
            val saved = getSharedPreferences(PREFS, MODE_PRIVATE).getString("game_tree_uri", null) ?: return false
            val treeUri = android.net.Uri.parse(saved)
            val normalized = relativePath.replace('\\', '/').trim('/').split('/')
            if (normalized.isEmpty() || normalized.any { it.isBlank() || it == "." || it == ".." }) return false
            val fileName = normalized.last()
            val parentParts = normalized.dropLast(1)
            var parentId = DocumentsContract.getTreeDocumentId(treeUri)
            for (part in parentParts) {
                val children = DocumentsContract.buildChildDocumentsUriUsingTree(treeUri, parentId)
                var childId: String? = null
                contentResolver.query(children, arrayOf(DocumentsContract.Document.COLUMN_DOCUMENT_ID, DocumentsContract.Document.COLUMN_DISPLAY_NAME, DocumentsContract.Document.COLUMN_MIME_TYPE), null, null, null)?.use { cursor ->
                    val idCol = cursor.getColumnIndexOrThrow(DocumentsContract.Document.COLUMN_DOCUMENT_ID)
                    val nameCol = cursor.getColumnIndexOrThrow(DocumentsContract.Document.COLUMN_DISPLAY_NAME)
                    val mimeCol = cursor.getColumnIndexOrThrow(DocumentsContract.Document.COLUMN_MIME_TYPE)
                    while (cursor.moveToNext()) {
                        if (cursor.getString(nameCol).equals(part, true) && cursor.getString(mimeCol) == DocumentsContract.Document.MIME_TYPE_DIR) {
                            childId = cursor.getString(idCol); break
                        }
                    }
                }
                if (childId == null) {
                    val parentUri = DocumentsContract.buildDocumentUriUsingTree(treeUri, parentId)
                    val created = DocumentsContract.createDocument(contentResolver, parentUri, DocumentsContract.Document.MIME_TYPE_DIR, part) ?: return false
                    childId = DocumentsContract.getDocumentId(created)
                }
                parentId = childId!!
            }
            val key = normalized.joinToString("/") { it.lowercase(Locale.ROOT) }
            val existing = synchronized(gameFileUris) { gameFileUris[key] }
            if (existing != null) {
                if (!overwrite) return false
                if (!DocumentsContract.deleteDocument(contentResolver, existing)) return false
                synchronized(gameFileUris) { gameFileUris.remove(key) }
            }
            val parentUri = DocumentsContract.buildDocumentUriUsingTree(treeUri, parentId)
            val created = DocumentsContract.createDocument(contentResolver, parentUri, "application/octet-stream", fileName) ?: return false
            synchronized(gameFileUris) { gameFileUris[key] = created }
            true
        } catch (_: Exception) { false }
    }

    // Escritura posicional por bloques; los proveedores SAF que no admiten pwrite fallan sin simular éxito.
    @Synchronized
    fun nativeWriteGameFile(relativePath: String, offset: Long, data: ByteArray): Int {
        if (offset < 0L || data.size > 1024 * 1024) return -1
        return try {
            ensureGameFileIndex()
            val uri = resolveGameFileUri(relativePath) ?: return -1
            val pfd = contentResolver.openFileDescriptor(uri, "rw") ?: return -1
            pfd.use {
                var written = 0
                while (written < data.size) {
                    val n = Os.pwrite(it.fileDescriptor, data, written, data.size - written, offset + written)
                    if (n <= 0) return -1
                    written += n
                }
                written
            }
        } catch (_: Exception) { -1 }
    }

    @Synchronized
    private fun ensureGameFileIndex() {
        if (gameIndexReady) return
        val saved = getSharedPreferences(PREFS, MODE_PRIVATE).getString("game_tree_uri", null) ?: return
        scanGameFolder(android.net.Uri.parse(saved))
    }

    private fun dp(value: Int): Int = (value * resources.displayMetrics.density).toInt()

    private fun playAudioTest() {
        val sampleRate = 44100
        val samples = ShortArray(sampleRate / 3) { index ->
            (sin(2.0 * PI * 440.0 * index / sampleRate) * 0.18 * Short.MAX_VALUE).toInt().toShort()
        }
        var track: AudioTrack? = null
        try {
            val activeTrack = AudioTrack(
                AudioManager.STREAM_MUSIC, sampleRate, AudioFormat.CHANNEL_OUT_MONO,
                AudioFormat.ENCODING_PCM_16BIT, samples.size * 2, AudioTrack.MODE_STATIC
            )
            track = activeTrack
            val written = activeTrack.write(samples, 0, samples.size)
            if (written <= 0) throw IllegalStateException("No se pudo escribir audio")
            activeTrack.play()
            Handler(Looper.getMainLooper()).postDelayed({
                try { if (activeTrack.playState == AudioTrack.PLAYSTATE_PLAYING) activeTrack.stop() } catch (_: Exception) {}
                activeTrack.release()
            }, 450)
        } catch (e: Exception) {
            track?.release()
            Toast.makeText(this, "Audio no disponible: ${e.message}", Toast.LENGTH_SHORT).show()
        }
    }

    private fun createVirtualKeyButton(label: String, virtualKey: Int): Button {
        return Button(this).apply {
            text = label
            textSize = 11f
            isAllCaps = false
            setOnTouchListener { view, event ->
                when (event.actionMasked) {
                    MotionEvent.ACTION_DOWN, MotionEvent.ACTION_POINTER_DOWN -> {
                        nativeSetVirtualKey(virtualKey, true)
                        view.isPressed = true
                    }
                    MotionEvent.ACTION_UP, MotionEvent.ACTION_POINTER_UP, MotionEvent.ACTION_CANCEL -> {
                        nativeSetVirtualKey(virtualKey, false)
                        view.isPressed = false
                    }
                }
                true
            }
        }
    }

    override fun onGenericMotionEvent(event: MotionEvent): Boolean {
        val joystick = event.isFromSource(InputDevice.SOURCE_JOYSTICK)
        if (joystick && event.action == MotionEvent.ACTION_MOVE) {
            val x = event.getAxisValue(MotionEvent.AXIS_X)
            val y = event.getAxisValue(MotionEvent.AXIS_Y)
            val rx = event.getAxisValue(MotionEvent.AXIS_Z)
            val ry = event.getAxisValue(MotionEvent.AXIS_RZ)
            nativeSetVirtualKey(0x57, y < -0.25f)
            nativeSetVirtualKey(0x53, y > 0.25f)
            nativeSetVirtualKey(0x41, x < -0.25f)
            nativeSetVirtualKey(0x44, x > 0.25f)
            val pointerX = ((rx + 1f) * 0.5f * 1920f).toInt().coerceIn(0, 1919)
            val pointerY = ((ry + 1f) * 0.5f * 1080f).toInt().coerceIn(0, 1079)
            nativeSetVirtualPointer(pointerX, pointerY)
            controllerInfo.text = "Mando conectado · movimiento y cámara enviados al puente Win32"
            return true
        }
        return super.onGenericMotionEvent(event)
    }

    private fun gamepadKeyToVirtualKey(keyCode: Int): Int? = when (keyCode) {
        KeyEvent.KEYCODE_DPAD_UP -> 0x57
        KeyEvent.KEYCODE_DPAD_DOWN -> 0x53
        KeyEvent.KEYCODE_DPAD_LEFT -> 0x41
        KeyEvent.KEYCODE_DPAD_RIGHT -> 0x44
        KeyEvent.KEYCODE_BUTTON_A -> 0x20
        KeyEvent.KEYCODE_BUTTON_B -> 0x45
        KeyEvent.KEYCODE_BUTTON_X -> 0x01
        KeyEvent.KEYCODE_BUTTON_Y -> 0x49
        KeyEvent.KEYCODE_BUTTON_L1 -> 0x02
        KeyEvent.KEYCODE_BUTTON_R1 -> 0x10
        KeyEvent.KEYCODE_BUTTON_START -> 0x1B
        KeyEvent.KEYCODE_BUTTON_SELECT -> 0x4D
        else -> null
    }

    override fun onKeyDown(keyCode: Int, event: KeyEvent): Boolean {
        if (event.isFromSource(InputDevice.SOURCE_GAMEPAD) || event.isFromSource(InputDevice.SOURCE_JOYSTICK)) {
            gamepadKeyToVirtualKey(keyCode)?.let { nativeSetVirtualKey(it, true) }
            val name = KeyEvent.keyCodeToString(keyCode).removePrefix("KEYCODE_")
            controllerInfo.text = "Mando · botón presionado: $name"
            return true
        }
        return super.onKeyDown(keyCode, event)
    }

    override fun onKeyUp(keyCode: Int, event: KeyEvent): Boolean {
        if (event.isFromSource(InputDevice.SOURCE_GAMEPAD) || event.isFromSource(InputDevice.SOURCE_JOYSTICK)) {
            gamepadKeyToVirtualKey(keyCode)?.let { nativeSetVirtualKey(it, false) }
            val releasedButton = KeyEvent.keyCodeToString(keyCode).removePrefix("KEYCODE_")
            controllerInfo.text = "Mando · botón liberado: $releasedButton"
            return true
        }
        return super.onKeyUp(keyCode, event)
    }

    override fun onResume() {
        super.onResume()
        if (::graphicsView.isInitialized) graphicsView.onResume()
        startMonitor()
    }

    override fun onPause() {
        stopMonitor()
        if (::graphicsView.isInitialized) graphicsView.onPause()
        super.onPause()
    }

    private fun startMonitor() {
        if (running) return
        running = true
        frames = 0
        lastStatsTime = SystemClock.elapsedRealtime()
        lastCpuTime = Process.getElapsedCpuTime()
        Choreographer.getInstance().postFrameCallback(this)
    }

    private fun stopMonitor() {
        running = false
        Choreographer.getInstance().removeFrameCallback(this)
    }

    override fun doFrame(frameTimeNanos: Long) {
        if (!running) return
        frames++
        val now = SystemClock.elapsedRealtime()
        val elapsed = now - lastStatsTime
        if (elapsed >= 1000L) {
            val fps = frames * 1000.0 / elapsed.toDouble()
            val cpuNow = Process.getElapsedCpuTime()
            val cpuDelta = (cpuNow - lastCpuTime).coerceAtLeast(0L)
            val cpuPercent = cpuDelta * 100.0 / elapsed.toDouble()
            val manager = getSystemService(ACTIVITY_SERVICE) as ActivityManager
            val memory = ActivityManager.MemoryInfo()
            manager.getMemoryInfo(memory)
            val processRam = Debug.getPss() / 1024.0
            val totalRam = memory.totalMem / 1048576.0
            val usedRam = (memory.totalMem - memory.availMem) / 1048576.0
            stats.text = String.format(
                Locale.US,
                "FPS de la interfaz: %.1f\nRAM de la app (PSS): %.1f MB\nRAM del dispositivo: %.0f / %.0f MB\nCPU de la app: %.1f%% de un núcleo",
                fps, processRam, usedRam, totalRam, cpuPercent
            )
            frames = 0
            lastStatsTime = now
            lastCpuTime = cpuNow
        }
        Choreographer.getInstance().postFrameCallback(this)
    }
}
