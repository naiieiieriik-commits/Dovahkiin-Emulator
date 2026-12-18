package com.dovahkiin.emulator

import java.io.Closeable
import java.io.InputStream
import java.io.OutputStream
import java.security.MessageDigest
import java.util.Locale

/**
 * General installer identification and extraction contracts.
 *
 * Detection is evidence-based: UNKNOWN is a valid result and no extractor is
 * selected unless a supported signature is present.
 */
internal enum class InstallerFamily {
    INNO_SETUP, NSIS, INSTALLSHIELD, MSI_WISE, PUBLISHER_WRAPPER, PORTABLE, UNKNOWN
}

internal data class InstallerEvidence(
    val family: InstallerFamily,
    val confidence: Int,
    val verdict: String,
    val evidence: List<String>,
    val relatedFiles: List<String>
)

internal data class InstallerFile(
    val path: String,
    val size: Long,
    val isDirectory: Boolean = false
)

/** Read-only random-access source. Implementations must enforce their own bounds. */
internal interface InstallerSource : Closeable {
    fun files(): List<InstallerFile>
    fun read(path: String, offset: Long, length: Int): ByteArray
}

/** Common output contract. Implementations must stream and must not buffer whole files. */
internal interface ExtractionOutput : Closeable {
    fun create(relativePath: String): OutputStream
}

/** Common extractor contract; unsupported families remain explicit stubs. */
internal interface InstallerExtractor : Closeable {
    val family: InstallerFamily
    fun open(source: InstallerSource)
    fun listEntries(): List<ExtractableEntry>
    fun copyEntry(entry: ExtractableEntry, output: OutputStream)
}

internal data class ExtractableEntry(
    val path: String,
    val size: Long,
    val integrity: String? = null
)

internal object InstallerDetector {
    private val innoMarker = "Inno Setup Setup Data".toByteArray(Charsets.US_ASCII)
    private val nsisMarkers = listOf(
        "NullsoftInst", "Nullsoft Install System", "NSIS Error", "\$PLUGINSDIR"
    ).map { it.toByteArray(Charsets.US_ASCII) }
    private val installShieldMarkers = listOf(
        "InstallShield", "InstallShield(R)", "InstallShield Wizard"
    ).map { it.toByteArray(Charsets.US_ASCII) }
    private val wiseMarkers = listOf(
        "Wise Installation Wizard", "Wise Installation System", "WfWI"
    ).map { it.toByteArray(Charsets.US_ASCII) }
    private val publisherMarkers = listOf(
        "Bethesda Softworks", "Electronic Arts", "Ubisoft"
    ).map { it.toByteArray(Charsets.US_ASCII) }

    fun detect(source: InstallerSource, selectedPath: String? = null): InstallerEvidence {
        val files = source.files()
        val names = files.filter { !it.isDirectory }.map { it.path }
        val selected = selectedPath?.let { path -> files.firstOrNull { it.path.equals(path, true) } }
            ?: files.firstOrNull { it.path.substringAfterLast('/').equals("setup.exe", true) }
            ?: files.firstOrNull { it.path.substringAfterLast('/').endsWith(".exe", true) || it.path.substringAfterLast('/').endsWith(".msi", true) }

        val siblings = names.filter {
            val leaf = it.substringAfterLast('/').lowercase(Locale.ROOT)
            leaf.matches(Regex("setup-[0-9]+\\.bin")) ||
                leaf.endsWith(".cab") || leaf.endsWith(".hdr") || leaf.endsWith(".msi")
        }
        if (selected == null) {
            val peGames = files.filter { !it.isDirectory && it.path.endsWith(".exe", true) }
            if (peGames.isNotEmpty()) return InstallerEvidence(
                InstallerFamily.PORTABLE, 55, "Carpeta con ejecutables; no se detectó un instalador principal.",
                listOf("Hay EXE presentes, pero no se confirmó un formato de instalación."),
                peGames.map { it.path }.take(20)
            )
            return InstallerEvidence(InstallerFamily.UNKNOWN, 0, "No se encontró un ejecutable instalador.", emptyList(), siblings)
        }

        val head = source.read(selected.path, 0L, minOf(selected.size, 1024L * 1024L).toInt())
        val ext = selected.path.substringAfterLast('.', "").lowercase(Locale.ROOT)
        val evidence = ArrayList<String>()
        val hasInnoMarker = contains(head, innoMarker)
        if (hasInnoMarker) evidence.add("Marcador interno 'Inno Setup Setup Data'.")
        val validSlices = siblings.filter { it.substringAfterLast('/').matches(Regex("(?i)setup-[0-9]+\\.bin")) }
            .filter { path ->
                val item = files.firstOrNull { it.path.equals(path, true) } ?: return@filter false
                if (item.size < 12L) return@filter false
                val signature = source.read(path, 0L, 12)
                val id = "idska32".toByteArray(Charsets.US_ASCII)
                val declared = u32le(signature, 8)
                startsWith(signature, id) && signature[7] == 0x1A.toByte() && declared == item.size
            }
        if (validSlices.isNotEmpty()) evidence.add("Paquetes Inno verificados por firma idska32 y tamaño declarado (${validSlices.size}).")
        val inno = hasInnoMarker || validSlices.isNotEmpty()
        if (inno) return InstallerEvidence(
            InstallerFamily.INNO_SETUP, if (hasInnoMarker && validSlices.isNotEmpty()) 99 else 92,
            "Inno Setup identificado por evidencia binaria comprobada.", evidence, validSlices
        )

        val nsisHits = nsisMarkers.filter { contains(head, it) }
        if (nsisHits.isNotEmpty()) return InstallerEvidence(
            InstallerFamily.NSIS, 90, "NSIS identificado por marcador interno.",
            nsisHits.map { "Firma: " + String(it, Charsets.US_ASCII) }, siblings
        )

        val shieldHits = installShieldMarkers.filter { contains(head, it) }
        if (shieldHits.isNotEmpty() || siblings.any { it.substringAfterLast('/').endsWith(".hdr", true) }) {
            val ev = shieldHits.map { "Firma: " + String(it, Charsets.US_ASCII) }.toMutableList()
            if (siblings.any { it.substringAfterLast('/').endsWith(".hdr", true) }) ev.add("Archivo .hdr hermano detectado.")
            return InstallerEvidence(InstallerFamily.INSTALLSHIELD, 82, "InstallShield probable; requiere validar la variante CAB/HDR.", ev, siblings)
        }

        val wiseHits = wiseMarkers.filter { contains(head, it) }
        if (ext == "msi") {
            return InstallerEvidence(
                InstallerFamily.MSI_WISE, 96, "Paquete Windows Installer identificado por extensión .msi.",
                listOf("Archivo MSI seleccionado; la validación de tablas internas queda pendiente."), siblings
            )
        }
        if (wiseHits.isNotEmpty()) return InstallerEvidence(
            InstallerFamily.MSI_WISE, 80, "Wise Installer probable por firma interna.",
            wiseHits.map { "Firma: " + String(it, Charsets.US_ASCII) }, siblings
        )

        val publisherHits = publisherMarkers.filter { contains(head, it) }
        if (publisherHits.isNotEmpty()) return InstallerEvidence(
            InstallerFamily.PUBLISHER_WRAPPER, 45,
            "Se detectó una cadena de publisher, pero no un formato extractor conocido.",
            publisherHits.map { "Cadena de publisher: " + String(it, Charsets.US_ASCII) }, siblings
        )

        val leaf = selected.path.substringAfterLast('/').lowercase(Locale.ROOT)
        val installerLikeName = leaf in setOf("setup.exe", "install.exe", "installer.exe", "unins000.exe", "uninstall.exe", "update.exe")
        val hasPayloadSiblings = siblings.any { it.substringAfterLast('/').lowercase(Locale.ROOT).let { n ->
            n.endsWith(".cab") || n.endsWith(".hdr") || n.endsWith(".msi") || n.matches(Regex("setup-[0-9]+\\.bin"))
        } }
        if (ext == "exe" && !installerLikeName && !hasPayloadSiblings && isPe32X86(head)) {
            return InstallerEvidence(
                InstallerFamily.PORTABLE, 78,
                "Ejecutable PE32 x86 independiente; candidato a juego portable, sin extracción de instalador.",
                listOf("Nombre no típico de instalador: $leaf", "Cabecera PE32 x86 válida."),
                listOf(selected.path)
            )
        }
        return InstallerEvidence(
            InstallerFamily.UNKNOWN, 0, "Instalador desconocido: no se encontró una firma suficiente.",
            listOf("PE/archivo inspeccionado: ${selected.path}", "No se intentará extraer a ciegas."), siblings
        )
    }

    private fun contains(data: ByteArray, needle: ByteArray): Boolean {
        if (needle.isEmpty() || data.size < needle.size) return false
        for (i in 0..data.size - needle.size) {
            var match = true
            for (j in needle.indices) if (data[i + j] != needle[j]) { match = false; break }
            if (match) return true
        }
        return false
    }

    private fun startsWith(data: ByteArray, prefix: ByteArray): Boolean =
        data.size >= prefix.size && prefix.indices.all { data[it] == prefix[it] }

    private fun u32le(data: ByteArray, offset: Int): Long {
        if (offset < 0 || offset + 4 > data.size) return -1L
        return (data[offset].toLong() and 0xFF) or
            ((data[offset + 1].toLong() and 0xFF) shl 8) or
            ((data[offset + 2].toLong() and 0xFF) shl 16) or
            ((data[offset + 3].toLong() and 0xFF) shl 24)
    }

    private fun isPe32X86(data: ByteArray): Boolean {
        if (data.size < 64 || data[0] != 'M'.code.toByte() || data[1] != 'Z'.code.toByte()) return false
        val pe = u32le(data, 0x3C)
        if (pe < 64 || pe + 26 > data.size) return false
        val p = pe.toInt()
        return data[p] == 'P'.code.toByte() && data[p + 1] == 'E'.code.toByte() &&
            data[p + 2] == 0.toByte() && data[p + 3] == 0.toByte() &&
            (data[p + 4].toInt() and 0xFF) == 0x4C &&
            (data[p + 5].toInt() and 0xFF) == 0x01 &&
            (data[p + 24].toInt() and 0xFF) == 0x0B &&
            data[p + 25] == 0x01.toByte()
    }
}

/** Shared safety policy used by every future extractor before creating output files. */
internal object ExtractionSafety {
    fun validateRelativePath(path: String): String {
        val normalized = path.replace('\\', '/')
        require(normalized.isNotBlank()) { "Ruta de salida vacía." }
        require(!normalized.startsWith("/") && !Regex("^[A-Za-z]:").containsMatchIn(normalized)) {
            "Ruta absoluta rechazada."
        }
        val parts = normalized.split('/')
        require(parts.none { it.isBlank() || it == "." || it == ".." }) {
            "Ruta con traversal o segmentos inválidos rechazada."
        }
        require(parts.none { it.contains(':') || it.any { ch -> ch.code < 32 } }) {
            "Ruta con caracteres no permitidos."
        }
        return parts.joinToString("/")
    }

    fun requireSafeSize(size: Long, maximum: Long) {
        require(size >= 0L && size <= maximum) { "Tamaño fuera del límite permitido." }
    }

    fun sha256Hex(digest: MessageDigest): String =
        digest.digest().joinToString("") { "%02x".format(it) }
}

/**
 * Inno Setup 5.5.0 extractor bound to the ISO random-access source.
 * It shares the common InstallerExtractor contract and refuses unsupported
 * embedded/encrypted layouts instead of silently producing partial files.
 */
internal class IsoInnoSetupExtractor(
    private val reader: Iso9660Reader,
    private val entries: List<Iso9660Reader.Entry>,
    private val setupEntry: Iso9660Reader.Entry
) : InstallerExtractor {
    override val family: InstallerFamily = InstallerFamily.INNO_SETUP
    private var metadata: Iso9660Reader.InnoMetadataReport? = null
    private var sourceOpened = false
    private var verification = "Sin extracción todavía."

    override fun open(source: InstallerSource) {
        require(source.files().any { it.path.equals(setupEntry.path, true) }) {
            "La fuente común no contiene el setup.exe seleccionado."
        }
        require(source.files().count { !it.isDirectory } >= 1) { "La fuente del instalador está vacía." }
        val parsed = reader.inspectInno550Metadata(setupEntry)
        require(parsed.offset1 == 0L) {
            "El payload está embebido en setup.exe; este adaptador actual solo admite slices externos."
        }
        metadata = parsed
        sourceOpened = true
    }

    override fun listEntries(): List<ExtractableEntry> {
        check(sourceOpened) { "Primero debe abrirse el extractor." }
        val parsed = metadata ?: error("Índice Inno no disponible.")
        return parsed.files.mapNotNull { file ->
            if (file.fileType != 0 || file.locationEntry == 0xFFFFFFFFL) return@mapNotNull null
            val location = parsed.locations.getOrNull(file.locationEntry.toInt())
                ?: throw IllegalArgumentException("LocationEntry fuera de rango: ${file.locationEntry}.")
            val rawPath = file.destination.ifBlank { file.source.substringAfterLast('\\').substringAfterLast('/') }
            // Temporary Inno Setup assets are not installed game files.
            val normalizedForMacro = rawPath.replace(92.toChar(), '/')
            if (normalizedForMacro.equals("{tmp}", true) || normalizedForMacro.startsWith("{tmp}/", true)) {
                return@mapNotNull null
            }
            val safePath = ExtractionSafety.validateRelativePath(rawPath)
            ExtractableEntry(safePath, location.originalSize, location.sha1)
        }
    }

    override fun copyEntry(entry: ExtractableEntry, output: OutputStream) {
        check(sourceOpened) { "Primero debe abrirse el extractor." }
        val parsed = metadata ?: error("Índice Inno no disponible.")
        val matches = parsed.files.filter { file ->
            if (file.fileType != 0 || file.locationEntry == 0xFFFFFFFFL) return@filter false
            val location = parsed.locations.getOrNull(file.locationEntry.toInt()) ?: return@filter false
            val rawPath = file.destination.ifBlank { file.source.substringAfterLast('\\').substringAfterLast('/') }
            rawPath.replace('\\', '/') == entry.path && location.originalSize == entry.size &&
                location.sha1.equals(entry.integrity, true)
        }
        require(matches.size == 1) { "La entrada seleccionada no es única dentro del índice Inno." }
        verification = reader.extractInno550File(entries, parsed, matches.single(), output)
    }

    fun lastVerification(): String = verification

    override fun close() {
        metadata = null
        sourceOpened = false
    }
}

/** Explicit, non-functional placeholders prevent accidental false claims of support. */
internal class UnsupportedInstallerExtractor(override val family: InstallerFamily) : InstallerExtractor {
    override fun open(source: InstallerSource) {
        throw UnsupportedOperationException("Extractor ${family.name} todavía no implementado.")
    }
    override fun listEntries(): List<ExtractableEntry> =
        throw UnsupportedOperationException("Extractor ${family.name} todavía no implementado.")
    override fun copyEntry(entry: ExtractableEntry, output: OutputStream) =
        throw UnsupportedOperationException("Extractor ${family.name} todavía no implementado.")
    override fun close() {}
}

internal object InstallerExtractorRegistry {
    fun create(family: InstallerFamily): InstallerExtractor = when (family) {
        InstallerFamily.INNO_SETUP -> UnsupportedInstallerExtractor(family) // use createInnoIso when an ISO source is available
        InstallerFamily.NSIS, InstallerFamily.INSTALLSHIELD, InstallerFamily.MSI_WISE,
        InstallerFamily.PUBLISHER_WRAPPER, InstallerFamily.PORTABLE, InstallerFamily.UNKNOWN ->
            UnsupportedInstallerExtractor(family)
    }

    fun createInnoIso(
        reader: Iso9660Reader,
        entries: List<Iso9660Reader.Entry>,
        setupEntry: Iso9660Reader.Entry
    ): InstallerExtractor = IsoInnoSetupExtractor(reader, entries, setupEntry)
}

/** Adapter that lets the common detector inspect ISO entries without copying files. */
internal class IsoInstallerSource(
    private val reader: Iso9660Reader,
    private val entries: List<Iso9660Reader.Entry>
) : InstallerSource {
    override fun files(): List<InstallerFile> =
        entries.map { InstallerFile(it.path, it.size, it.isDirectory) }

    override fun read(path: String, offset: Long, length: Int): ByteArray {
        val entry = entries.firstOrNull { it.path.equals(path, true) }
            ?: throw IllegalArgumentException("Archivo no encontrado en el ISO: $path")
        require(length <= 1024 * 1024) { "Lectura de firma demasiado grande." }
        return reader.readEntryRange(entry, offset, length)
    }

    override fun close() {}
}


/** Fast deterministic regression checks for the common detection/safety layer. */
internal object InstallerPipelineSelfTest {
    private class MemorySource(private val content: Map<String, ByteArray>) : InstallerSource {
        override fun files(): List<InstallerFile> = content.map { InstallerFile(it.key, it.value.size.toLong()) }
        override fun read(path: String, offset: Long, length: Int): ByteArray {
            val bytes = content[path] ?: error("missing test file")
            require(offset >= 0 && length >= 0 && offset + length <= bytes.size)
            return bytes.copyOfRange(offset.toInt(), (offset + length).toInt())
        }
        override fun close() {}
    }

    private fun pe32(): ByteArray {
        val b = ByteArray(512)
        b[0] = 'M'.code.toByte(); b[1] = 'Z'.code.toByte()
        b[0x3C] = 0x80.toByte()
        b[0x80] = 'P'.code.toByte(); b[0x81] = 'E'.code.toByte()
        b[0x84] = 0x4C; b[0x85] = 0x01
        b[0x98] = 0x0B; b[0x99] = 0x01
        return b
    }

    fun run(): String {
        val passed = ArrayList<String>()
        val failed = ArrayList<String>()
        fun check(name: String, block: () -> Boolean) {
            try { if (block()) passed.add(name) else failed.add(name) }
            catch (_: Throwable) { failed.add(name) }
        }
        check("Inno marker") {
            InstallerDetector.detect(MemorySource(mapOf("setup.exe" to ("Inno Setup Setup Data (5.5.0) (u)".toByteArray()))), "setup.exe").family == InstallerFamily.INNO_SETUP
        }
        check("Inno slice signature + declared size") {
            val slice = ByteArray(32)
            "idska32".toByteArray().copyInto(slice); slice[7] = 0x1A
            slice[8] = 32
            InstallerDetector.detect(MemorySource(mapOf("setup.exe" to byteArrayOf(0x4D,0x5A), "setup-1.bin" to slice)), "setup.exe").family == InstallerFamily.INNO_SETUP
        }
        check("NSIS marker") {
            InstallerDetector.detect(MemorySource(mapOf("setup.exe" to "NullsoftInst".toByteArray())), "setup.exe").family == InstallerFamily.NSIS
        }
        check("MSI extension") {
            InstallerDetector.detect(MemorySource(mapOf("game.msi" to byteArrayOf(1,2,3))), "game.msi").family == InstallerFamily.MSI_WISE
        }
        check("Portable PE32 x86") {
            InstallerDetector.detect(MemorySource(mapOf("Oblivion.exe" to pe32())), "Oblivion.exe").family == InstallerFamily.PORTABLE
        }
        check("Unknown stays unknown") {
            InstallerDetector.detect(MemorySource(mapOf("setup.exe" to byteArrayOf(1,2,3))), "setup.exe").family == InstallerFamily.UNKNOWN
        }
        check("Reject path traversal") {
            try { ExtractionSafety.validateRelativePath("../outside.exe"); false }
            catch (_: IllegalArgumentException) { true }
        }
        check("Accept safe relative path") {
            ExtractionSafety.validateRelativePath("Data/Oblivion.esm") == "Data/Oblivion.esm"
        }
        check("Reject excessive size") {
            try { ExtractionSafety.requireSafeSize(101, 100); false }
            catch (_: IllegalArgumentException) { true }
        }
        return "Pruebas internas del pipeline: ${passed.size}/${passed.size + failed.size} correctas" +
            (if (failed.isEmpty()) " · " + passed.joinToString(", ") else " · FALLOS: " + failed.joinToString(", "))
    }
}
