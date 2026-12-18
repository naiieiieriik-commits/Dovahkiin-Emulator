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
        val inno = contains(head, innoMarker) || siblings.any {
            it.substringAfterLast('/').matches(Regex("(?i)setup-[0-9]+\\.bin"))
        }
        if (contains(head, innoMarker)) evidence.add("Marcador interno 'Inno Setup Setup Data'.")
        if (siblings.any { it.substringAfterLast('/').matches(Regex("(?i)setup-[0-9]+\\.bin")) })
            evidence.add("Paquetes hermanos setup-N.bin detectados.")
        if (inno) return InstallerEvidence(
            InstallerFamily.INNO_SETUP, if (evidence.size > 1) 98 else 90,
            "Inno Setup identificado por firmas y/o estructura de paquetes.", evidence, siblings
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
        if (ext == "msi" || startsWith(head, byteArrayOf(0xD0.toByte(),0xCF.toByte(),0x11,0xE0.toByte(),0xA1.toByte(),0xB1.toByte(),0x1A,0xE1.toByte()))) {
            return InstallerEvidence(
                InstallerFamily.MSI_WISE, 90, "Paquete MSI/OLE identificado.",
                listOf(if (ext == "msi") "Extensión .msi." else "Firma OLE Compound File."), siblings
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
}

/** Shared safety policy used by every future extractor before creating output files. */
internal object ExtractionSafety {
    fun validateRelativePath(path: String): String {
        val normalized = path.replace('\\\\', '/')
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
        InstallerFamily.INNO_SETUP -> UnsupportedInstallerExtractor(family) // replaced by verified Inno implementation after format parser closes
        InstallerFamily.NSIS, InstallerFamily.INSTALLSHIELD, InstallerFamily.MSI_WISE,
        InstallerFamily.PUBLISHER_WRAPPER, InstallerFamily.PORTABLE, InstallerFamily.UNKNOWN ->
            UnsupportedInstallerExtractor(family)
    }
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
