package com.dovahkiin.emulator

import org.json.JSONArray
import org.json.JSONObject
import java.security.MessageDigest
import java.io.File
import java.io.FileInputStream
import java.io.RandomAccessFile
import java.time.Instant
import java.util.Locale

/** A scored executable candidate; scoring ranks evidence but never pretends to execute a file. */
internal data class ExecutableCandidate(
    val path: String,
    val size: Long,
    val architecture: String,
    val score: Int,
    val reasons: List<String>,
    val imports: List<String>
)

internal data class CandidateSelection(
    val candidates: List<ExecutableCandidate>,
    val selected: ExecutableCandidate?,
    val needsUserChoice: Boolean,
    val verdict: String
)

internal object ExecutableCandidateSelector {
    private val excluded = listOf("setup", "install", "installer", "unins", "uninstall", "redist", "vcredist", "directx", "dxsetup", "update")

    fun score(path: String, size: Long, pe: Iso9660Reader.PeInfo?, imports: List<String>): ExecutableCandidate {
        val leaf = path.substringAfterLast('/').substringBeforeLast('.').lowercase(Locale.ROOT)
        val dlls = imports.map { it.substringAfterLast('/').lowercase(Locale.ROOT) }
        var score = 0
        val reasons = ArrayList<String>()
        if (pe?.architecture == "PE32 x86-32") { score += 50; reasons.add("PE32 x86-32") }
        else if (pe?.architecture == "PE32+ x86-64") { score -= 100; reasons.add("PE32+ x86-64 fuera del objetivo actual") }
        else { score -= 100; reasons.add("Arquitectura PE no válida para x86-32") }
        if (pe != null && pe.entryRva > 0) { score += 10; reasons.add("EntryPoint válido") }
        if (size in (512L * 1024L)..(150L * 1024L * 1024L)) { score += 10; reasons.add("Tamaño ejecutable razonable") }
        if (excluded.any { leaf.startsWith(it) }) { score -= 80; reasons.add("Nombre típico de instalador/redist/uninstaller") }
        else { score += 15; reasons.add("Nombre no típico de instalador") }
        if (listOf("d3d9.dll", "d3d8.dll").any { it in dlls }) { score += 12; reasons.add("Importa Direct3D") }
        if (listOf("dinput.dll", "dinput8.dll", "xinput1_3.dll").any { it in dlls }) { score += 5; reasons.add("Importa entrada/control") }
        if (listOf("dsound.dll", "xaudio2_7.dll", "winmm.dll").any { it in dlls }) { score += 5; reasons.add("Importa audio") }
        if (leaf in setOf("oblivion", "fallout3", "skyrim", "game")) { score += 12; reasons.add("Nombre compatible con ejecutable de juego") }
        return ExecutableCandidate(path, size, pe?.architecture ?: "Desconocida", score, reasons, dlls)
    }

    fun select(candidates: List<ExecutableCandidate>): CandidateSelection {
        val ranked = candidates.sortedWith(compareByDescending<ExecutableCandidate> { it.score }.thenBy { it.path })
        if (ranked.isEmpty()) return CandidateSelection(emptyList(), null, false, "No se encontraron ejecutables candidatos.")
        val best = ranked.first()
        val second = ranked.getOrNull(1)
        val valid = best.architecture == "PE32 x86-32" && best.score >= 60
        val unique = valid && (second == null || best.score - second.score >= 12)
        return when {
            !valid -> CandidateSelection(ranked, null, true, "No hay candidato x86-32 con evidencia suficiente.")
            unique -> CandidateSelection(ranked, best, false, "Candidato x86-32 único por puntuación y evidencia.")
            else -> CandidateSelection(ranked, null, true, "Hay varios ejecutables plausibles; se requiere elegir.")
        }
    }
}

/** Portable manifest consumed by the future PE32 process loader. */
internal data class GameManifest(
    val gameName: String,
    val installerFamily: String,
    val executableRelativePath: String,
    val executableSize: Long,
    val executableSha256: String,
    val architecture: String,
    val emulatorVersion: String,
    val createdUtc: String,
    val files: List<ManifestFile> = emptyList()
)

internal data class ManifestFile(val relativePath: String, val size: Long, val sha256: String)

internal object GameManifestCodec {
    fun encode(manifest: GameManifest): String {
        val exePath = ExtractionSafety.validateRelativePath(manifest.executableRelativePath)
        require(manifest.executableSize > 0L) { "El ejecutable del manifiesto está vacío." }
        require(manifest.executableSha256.matches(Regex("(?i)^[0-9a-f]{64}$"))) { "SHA-256 del ejecutable inválido." }
        require(manifest.architecture == "PE32 x86-32") { "El cargador actual solo acepta PE32 x86-32." }
        val json = JSONObject()
            .put("schema", "dovahkiin.game-manifest")
            .put("schemaVersion", 1)
            .put("gameName", manifest.gameName)
            .put("installerFamily", manifest.installerFamily)
            .put("executable", JSONObject()
                .put("path", exePath)
                .put("size", manifest.executableSize)
                .put("sha256", manifest.executableSha256.lowercase(Locale.ROOT))
                .put("architecture", manifest.architecture))
            .put("emulatorVersion", manifest.emulatorVersion)
            .put("createdUtc", manifest.createdUtc)
        val files = JSONArray()
        val seenPaths = HashSet<String>()
        require(manifest.files.size <= 50000) { "El manifiesto supera el límite de 50,000 archivos." }
        manifest.files.forEach { file ->
            val path = ExtractionSafety.validateRelativePath(file.relativePath)
            require(seenPaths.add(path.lowercase(Locale.ROOT))) { "Ruta duplicada en el manifiesto: $path" }
            require(file.size >= 0L && file.sha256.matches(Regex("(?i)^[0-9a-f]{64}$"))) {
                "Tamaño o SHA-256 inválido en el manifiesto: $path"
            }
            files.put(JSONObject().put("path", path).put("size", file.size).put("sha256", file.sha256.lowercase(Locale.ROOT)))
        }
        require(seenPaths.contains(exePath.lowercase(Locale.ROOT))) { "El EXE no está incluido en la lista de archivos del manifiesto." }
        json.put("files", files)
        return json.toString(2)
    }

    fun newManifest(gameName: String, family: InstallerFamily, candidate: ExecutableCandidate, sha256: String, emulatorVersion: String): GameManifest =
        GameManifest(gameName, family.name, candidate.path, candidate.size, sha256, candidate.architecture, emulatorVersion, Instant.now().toString(), listOf(ManifestFile(candidate.path, candidate.size, sha256)))

    fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

    /** Validates an extracted Windows PE32/x86 executable without loading the whole file. */
    fun verifyPe32File(file: File): String {
        require(file.isFile && file.length() >= 256L) { "El ejecutable extraído está vacío o truncado." }
        RandomAccessFile(file, "r").use { raf ->
            val dos = ByteArray(64); raf.readFully(dos)
            require(dos[0] == 'M'.code.toByte() && dos[1] == 'Z'.code.toByte()) { "Falta la firma MZ." }
            val peOffset = u32(dos, 0x3C)
            require(peOffset >= 64L && peOffset <= file.length() - 24L) { "Desplazamiento PE fuera del archivo." }
            raf.seek(peOffset)
            val coff = ByteArray(24); raf.readFully(coff)
            require(coff[0] == 'P'.code.toByte() && coff[1] == 'E'.code.toByte() &&
                coff[2] == 0.toByte() && coff[3] == 0.toByte()) { "Firma PE incorrecta." }
            val machine = u16(coff, 4)
            val sections = u16(coff, 6)
            val optionalSize = u16(coff, 20)
            require(machine == 0x14C) { "Arquitectura no compatible: máquina 0x${machine.toString(16)}." }
            require(sections in 1..96 && optionalSize >= 96) { "Cabeceras PE con secciones o tamaño opcional inválidos." }
            val optional = ByteArray(optionalSize); raf.readFully(optional)
            require(u16(optional, 0) == 0x10B) { "El ejecutable no es PE32 de 32 bits." }
            val entry = u32(optional, 16)
            require(entry > 0L) { "EntryPoint PE nulo." }
            val sectionTableEnd = peOffset + 24L + optionalSize + sections.toLong() * 40L
            require(sectionTableEnd <= file.length()) { "Tabla de secciones truncada." }
            return "PE32 x86 válido · secciones=$sections · EntryPoint=0x${entry.toString(16)}"
        }
    }

    fun sha256File(file: File): String {
        val digest = MessageDigest.getInstance("SHA-256")
        FileInputStream(file).use { input ->
            val buffer = ByteArray(1024 * 1024)
            while (true) {
                val n = input.read(buffer)
                if (n < 0) break
                if (n > 0) digest.update(buffer, 0, n)
            }
        }
        return digest.digest().joinToString("") { "%02x".format(it) }
    }

    fun manifestForExtractedFile(
        gameName: String, installerFamily: String, relativePath: String,
        file: File, emulatorVersion: String
    ): GameManifest {
        verifyPe32File(file)
        val hash = sha256File(file)
        require(file.length() > 0L)
        return GameManifest(
            gameName, installerFamily, ExtractionSafety.validateRelativePath(relativePath),
            file.length(), hash, "PE32 x86-32", emulatorVersion, Instant.now().toString(),
            listOf(ManifestFile(ExtractionSafety.validateRelativePath(relativePath), file.length(), hash))
        )
    }

    /** Reads the portable manifest and rejects unknown schemas or unsafe paths. */
    fun decode(jsonText: String): GameManifest {
        val json = JSONObject(jsonText)
        require(json.getString("schema") == "dovahkiin.game-manifest") { "Formato de manifiesto desconocido." }
        require(json.getInt("schemaVersion") == 1) { "Versión de manifiesto no compatible." }
        val exe = json.getJSONObject("executable")
        val filesJson = json.optJSONArray("files") ?: JSONArray()
        val files = ArrayList<ManifestFile>(filesJson.length())
        require(filesJson.length() <= 50000) { "El manifiesto supera el límite de 50,000 archivos." }
        val seenPaths = HashSet<String>()
        for (i in 0 until filesJson.length()) {
            val item = filesJson.getJSONObject(i)
            val filePath = ExtractionSafety.validateRelativePath(item.getString("path"))
            val fileSize = item.getLong("size")
            val fileHash = item.getString("sha256")
            require(seenPaths.add(filePath.lowercase(Locale.ROOT))) { "Ruta duplicada en el manifiesto: $filePath" }
            require(fileSize >= 0L && fileHash.matches(Regex("(?i)^[0-9a-f]{64}$"))) {
                "Tamaño o SHA-256 inválido en el manifiesto: $filePath"
            }
            files.add(ManifestFile(filePath, fileSize, fileHash.lowercase(Locale.ROOT)))
        }
        val path = ExtractionSafety.validateRelativePath(exe.getString("path"))
        val hash = exe.getString("sha256")
        require(hash.matches(Regex("(?i)^[0-9a-f]{64}$"))) { "SHA-256 del manifiesto inválido." }
        require(exe.getLong("size") > 0L) { "Tamaño de EXE inválido en manifiesto." }
        require(exe.getString("architecture") == "PE32 x86-32") { "Arquitectura del manifiesto no compatible." }
        require(seenPaths.contains(path.lowercase(Locale.ROOT))) { "El EXE no está incluido en la lista de archivos del manifiesto." }
        val listedExe = files.single { it.relativePath.equals(path, true) }
        require(listedExe.size == exe.getLong("size") && listedExe.sha256.equals(hash, true)) {
            "Los datos del EXE no coinciden entre el índice y el encabezado del manifiesto."
        }
        return GameManifest(
            json.getString("gameName"), json.getString("installerFamily"), path,
            exe.getLong("size"), hash.lowercase(Locale.ROOT), exe.getString("architecture"),
            json.getString("emulatorVersion"), json.getString("createdUtc"), files
        )
    }

    /** Resolves only inside root, then checks size, SHA-256 and PE32 headers before use. */
    fun resolveAndVerify(root: File, manifest: GameManifest): File {
        val base = root.canonicalFile
        val candidate = File(base, ExtractionSafety.validateRelativePath(manifest.executableRelativePath)).canonicalFile
        require(candidate.path.startsWith(base.path + File.separator)) { "El manifiesto intenta salir de la carpeta del juego." }
        require(candidate.isFile && candidate.length() == manifest.executableSize) { "El EXE no coincide con el tamaño del manifiesto." }
        require(sha256File(candidate).equals(manifest.executableSha256, true)) { "SHA-256 del EXE no coincide con el manifiesto." }
        verifyPe32File(candidate)
        return candidate
    }

    /** Synthetic checks for PE32 validation and manifest round-trip/path containment. */
    fun selfTest(): String {
        val tempRoot = File.createTempFile("dovahkiin-manifest-test", ".dir")
        require(tempRoot.delete() && tempRoot.mkdirs()) { "No se pudo crear carpeta temporal de prueba." }
        try {
            val gameDir = File(tempRoot, "games/oblivion")
            require(gameDir.mkdirs())
            val exe = File(gameDir, "Oblivion.exe")
            val bytes = ByteArray(512)
            bytes[0] = 'M'.code.toByte(); bytes[1] = 'Z'.code.toByte()
            bytes[0x3C] = 0x80.toByte()
            bytes[0x80] = 'P'.code.toByte(); bytes[0x81] = 'E'.code.toByte()
            bytes[0x84] = 0x4C; bytes[0x85] = 0x01
            bytes[0x86] = 1
            bytes[0x94] = 0xE0.toByte()
            bytes[0x98] = 0x0B; bytes[0x99] = 0x01
            bytes[0xA8] = 1
            exe.writeBytes(bytes)
            val manifest = manifestForExtractedFile("Test", "INNO_SETUP", "games/oblivion/Oblivion.exe", exe, "8.13")
            val encoded = encode(manifest)
            val decoded = decode(encoded)
            val resolved = resolveAndVerify(tempRoot, decoded)
            require(resolved.canonicalFile == exe.canonicalFile)
            val traversalRejected = runCatching {
                resolveAndVerify(tempRoot, decoded.copy(executableRelativePath = "../escape.exe"))
            }.isFailure
            require(traversalRejected)
            return "Pruebas de manifiesto: PE32 sintético, SHA-256, lectura JSON y contención de rutas correctas."
        } finally {
            tempRoot.deleteRecursively()
        }
    }

    private fun u16(data: ByteArray, offset: Int): Int =
        (data[offset].toInt() and 255) or ((data[offset + 1].toInt() and 255) shl 8)

    private fun u32(data: ByteArray, offset: Int): Long =
        (data[offset].toLong() and 255) or ((data[offset + 1].toLong() and 255) shl 8) or
            ((data[offset + 2].toLong() and 255) shl 16) or ((data[offset + 3].toLong() and 255) shl 24)
}
