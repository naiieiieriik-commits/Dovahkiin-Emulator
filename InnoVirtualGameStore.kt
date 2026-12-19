package com.dovahkiin.emulator

import android.content.ContentResolver
import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import java.io.File
import java.io.RandomAccessFile
import java.security.MessageDigest
import java.util.Locale

/**
 * Read-only virtual view of an Inno Setup 5.5.0 game payload. Path indexing is defensive and reports rejected records.
 *
 * Files are decompressed only on first access and kept in an app-private,
 * persistent cache. Later launches reuse verified cache files. The ISO is
 * never modified and the full game is never expanded as a mandatory step.
 */
internal class InnoVirtualGameStore(
    private val context: Context,
    private val resolver: ContentResolver,
    private val isoUri: Uri
) {
    data class Status(
        val indexedFiles: Int,
        val executablePath: String?,
        val cacheBytes: Long,
        val cacheLimitBytes: Long
    )

    private data class VirtualFile(
        val path: String,
        val record: Iso9660Reader.InnoFileRecord,
        val size: Long
    )

    private val cacheLimitBytes = 2L * 1024L * 1024L * 1024L
    private var prepared = false
    private var isoEntries: List<Iso9660Reader.Entry> = emptyList()
    private var metadata: Iso9660Reader.InnoMetadataReport? = null
    private var files = emptyMap<String, VirtualFile>()
    private var executablePath: String? = null
    private val verifiedCachePaths = HashSet<String>()
    private val cacheRoot: File by lazy {
        File(File(context.filesDir, "virtual-inno-cache"), sourceIdentity()).apply { mkdirs() }
    }

    @Synchronized
    fun prepare(): Status {
        if (!prepared) {
            Iso9660Reader(resolver, isoUri).use { reader ->
                isoEntries = reader.scan()
                val setup = isoEntries.firstOrNull {
                    !it.isDirectory && it.path.substringAfterLast('/').equals("setup.exe", true)
                } ?: error("La ISO no contiene setup.exe.")
                val parsed = reader.inspectInno550Metadata(setup)
                require(parsed.offset1 == 0L) {
                    "Este instalador Inno usa datos embebidos; el montaje virtual actual requiere paquetes externos."
                }
                require(parsed.files.size <= 50000) { "El índice Inno supera el límite de 50,000 registros." }
                metadata = parsed
                // The current game image is Spanish. Apply Inno's Languages
                // filter before indexing so language-specific files cannot collide.
                val selectedLanguage = parsed.languages.firstOrNull { it.name.equals("spanish", true) }
                    ?: error("El instalador no contiene el idioma Spanish; no se puede montar con seguridad.")
                val knownLanguageIds = parsed.languages.map { it.name.lowercase(Locale.ROOT) }.toSet()
                val indexed = LinkedHashMap<String, VirtualFile>()
                val fileTypeCounts = parsed.files.groupingBy { it.fileType }.eachCount().toSortedMap()
                var normalFiles = 0
                var validLocations = 0
                var appPaths = 0
                val samples = ArrayList<String>()
                val recordSamples = ArrayList<String>()
                var duplicatePaths = 0
                var overwrittenPaths = 0
                for (record in parsed.files) {
                    val languageCondition = record.languages.trim()
                    if (languageCondition.isNotEmpty()) {
                        // Inno serializes a Languages condition as a whitespace-separated list
                        // of language identifiers (some installers also use semicolons).
                        val allowedLanguages = languageCondition.split(Regex("[;\\s]+"))
                            .map { it.trim().lowercase(Locale.ROOT) }
                            .filter { it.isNotEmpty() }
                        require(allowedLanguages.isNotEmpty() && allowedLanguages.all { it in knownLanguageIds }) {
                            "Condición Languages no reconocida para '${record.destination}': '${record.languages}'."
                        }
                        if (selectedLanguage.name.lowercase(Locale.ROOT) !in allowedLanguages) continue
                    }
                    if (recordSamples.size < 12) {
                        recordSamples.add("type=${record.fileType} loc=${record.locationEntry} sourceFilename='${record.source}' destNamePath='${record.destination}' installFontName='${record.destinationName}'")
                    }
                    if (record.fileType != 0) continue
                    normalFiles++
                    if (record.locationEntry == 0xFFFFFFFFL) continue
                    val location = parsed.locations.getOrNull(record.locationEntry.toInt()) ?: continue
                    validLocations++
                    if (location.originalSize !in 0L..(8L * 1024L * 1024L * 1024L)) continue
                    val path = appRelativePath(record)
                    if (path == null) {
                        if (samples.size < 8) samples.add("destNamePath='${record.destination}' installFontName='${record.destinationName}' sourceFilename='${record.source}'")
                        continue
                    }
                    appPaths++
                    val key = path.lowercase(Locale.ROOT)
                    val previous = indexed[key]
                    if (previous != null) {
                        duplicatePaths++
                        val previousLocation = parsed.locations[previous.record.locationEntry.toInt()]
                        val samePayload = previous.size == location.originalSize &&
                            previousLocation.sha1.equals(location.sha1, true)
                        if (!samePayload) {
                            // When only Languages differs, both records have
                            // already passed the Spanish filter. Inno processes
                            // file records in order, so the later matching entry
                            // is the effective destination payload.
                            val onlyLanguageConditions =
                                previous.record.components.isBlank() && record.components.isBlank() &&
                                previous.record.tasks.isBlank() && record.tasks.isBlank() &&
                                previous.record.check.isBlank() && record.check.isBlank()
                            if (onlyLanguageConditions) {
                                indexed[key] = VirtualFile(path, record, location.originalSize)
                                overwrittenPaths++
                                continue
                            }
                            val previousConditions = "Components='${previous.record.components}', Tasks='${previous.record.tasks}', Languages='${previous.record.languages}', Check='${previous.record.check}'"
                            val currentConditions = "Components='${record.components}', Tasks='${record.tasks}', Languages='${record.languages}', Check='${record.check}'"
                            val componentRefs = (previous.record.components + " " + record.components)
                                .split(Regex("\\s+")).filter { it.isNotBlank() }.toSet()
                            val taskRefs = (previous.record.tasks + " " + record.tasks)
                                .split(Regex("\\s+")).filter { it.isNotBlank() }.toSet()
                            val relevantComponents = parsed.components.filter { it.name in componentRefs }
                                .take(16).joinToString("; ") {
                                    "${it.name}{types=${it.types},languages=${it.languages},check=${it.check},level=${it.level},used=${it.used},options=0x${it.options.toString(16)}}"
                                }
                            val relevantTasks = parsed.tasks.filter { it.name in taskRefs }
                                .take(16).joinToString("; ") {
                                    "${it.name}{components=${it.components},languages=${it.languages},check=${it.check},level=${it.level},used=${it.used},options=0x${it.options.toString(16)}}"
                                }
                            val contextSummary = "Tipos=${parsed.types.take(12).joinToString { it.name + "(check=" + it.check + ",type=" + it.type + ")" }}; " +
                                "Componentes relevantes=$relevantComponents; Tareas relevantes=$relevantTasks; " +
                                "Idiomas=${parsed.languages.take(12).joinToString { it.name + "=" + it.languageName }}"
                            throw IllegalArgumentException(
                                "Conflicto de destino Inno: '$path' aparece con contenidos distintos. " +
                                "Anterior: source='${previous.record.source}', location=${previous.record.locationEntry}, " +
                                "size=${previous.size}, SHA1=${previousLocation.sha1}, $previousConditions. " +
                                "Nuevo: source='${record.source}', location=${record.locationEntry}, " +
                                "size=${location.originalSize}, SHA1=${location.sha1}, $currentConditions. " +
                                "$contextSummary. No se elegirá un registro sin evaluar las condiciones del instalador."
                            )
                        }
                        overwrittenPaths++
                    }
                    // Repeated destinations are safe to collapse only when both
                    // records resolve to byte-identical payloads (same size + SHA-1).
                    indexed[key] = VirtualFile(path, record, location.originalSize)
                }
                require(indexed.isNotEmpty()) {
                    "Índice Inno sin rutas utilizables: AppName='${parsed.appName}', AppVersion='${parsed.appVersion}', " +
                    "DefaultDirName='${parsed.defaultDirName}', CompressMethod=${parsed.compressionMethod}; " +
                    "registros=${parsed.files.size}, fileType=${fileTypeCounts}, archivos normales=${normalFiles}, " +
                    "ubicaciones válidas=${validLocations}, rutas bajo {app}=${appPaths}. " +
                    "Registros: " + recordSamples.joinToString(" | ") + ". Destinos rechazados: " + samples.joinToString(" | ")
                }
                if (duplicatePaths > 0 && recordSamples.size < 12) {
                    recordSamples.add("rutas duplicadas resueltas por orden Inno=$duplicatePaths (sobrescrituras=$overwrittenPaths)")
                }
                val exe = indexed.values.filter {
                    it.path.substringAfterLast('/').equals("Oblivion.exe", true)
                }
                require(exe.size == 1) {
                    "Se esperaba un único Oblivion.exe en el instalador; encontrados: " + exe.size
                }
                files = indexed.toMap()
                executablePath = exe.single().path
                prepared = true
            }
        }
        return status()
    }

    @Synchronized
    fun findExecutablePath(): String? {
        if (!prepared) prepare()
        return executablePath
    }

    @Synchronized
    fun contains(path: String): Boolean {
        if (!prepared) prepare()
        return resolve(path) != null
    }

    @Synchronized
    fun size(path: String): Long {
        if (!prepared) prepare()
        return resolve(path)?.size ?: -1L
    }

    @Synchronized
    fun read(path: String, offset: Long, requested: Int): ByteArray? {
        if (offset < 0L || requested < 0 || requested > 1024 * 1024) return null
        if (!prepared) prepare()
        val item = resolve(path) ?: return null
        if (offset >= item.size || requested == 0) return ByteArray(0)
        val cached = materialize(item)
        RandomAccessFile(cached, "r").use { file ->
            if (offset >= file.length()) return ByteArray(0)
            file.seek(offset)
            val count = minOf(requested.toLong(), file.length() - offset).toInt()
            val buffer = ByteArray(count)
            file.readFully(buffer)
            cached.setLastModified(System.currentTimeMillis())
            return buffer
        }
    }

    @Synchronized
    fun status(): Status {
        val bytes = if (cacheRoot.exists()) cacheRoot.walkTopDown().filter { it.isFile }.sumOf { it.length() } else 0L
        return Status(files.size, executablePath, bytes, cacheLimitBytes)
    }

    private fun resolve(path: String): VirtualFile? {
        val normalized = path.replace('\\', '/').trim('/').lowercase(Locale.ROOT)
        if (normalized.isEmpty()) return null
        files[normalized]?.let { return it }
        val matches = files.values.filter {
            val key = it.path.lowercase(Locale.ROOT)
            key.endsWith("/" + normalized) || normalized.endsWith("/" + key)
        }
        return matches.singleOrNull()
    }

    /**
     * Inno Setup 5.5.0 TSetupFileEntry has no separate DestDir field.
     * Its second serialized string is DestName and this ISO stores the full
     * destination path there, e.g. {app}\Data\Video\2k games.bik.
     * The third string is InstallFontName, not a destination filename.
     */
    private fun appRelativePath(record: Iso9660Reader.InnoFileRecord): String? {
        val target = record.destination.replace('\\', '/').trim()
        if (target.isBlank() || target.contains('*') || target.contains('?')) return null
        val lower = target.lowercase(Locale.ROOT)
        val relative = when {
            lower == "{app}" -> ""
            lower.startsWith("{app}/") -> target.substring(6).trim('/')
            else -> return null
        }
        if (relative.isBlank()) return null
        return runCatching { ExtractionSafety.validateRelativePath(relative) }.getOrNull()
    }

    private fun materialize(item: VirtualFile): File {
        val root = File(cacheRoot, "files")
        val target = File(root, item.path).canonicalFile
        val canonicalRoot = root.canonicalFile
        require(target.path.startsWith(canonicalRoot.path + File.separator)) {
            "La ruta de caché intenta salir del directorio virtual."
        }
        val cacheKey = item.path.lowercase(Locale.ROOT)
        if (target.isFile && target.length() == item.size && cacheKey in verifiedCachePaths) return target
        if (target.isFile && target.length() == item.size) {
            if (sha1File(target).equals(parsedSha1(item), true)) {
                verifiedCachePaths.add(cacheKey)
                return target
            }
        }
        if (target.exists()) require(target.delete()) { "No se pudo eliminar una caché dañada: " + item.path }
        target.parentFile?.mkdirs()
        if (target.exists()) require(target.delete()) { "No se pudo invalidar un archivo de caché incompleto." }
        val temporary = File(target.parentFile, target.name + ".partial")
        if (temporary.exists()) temporary.delete()
        val parsed = metadata ?: error("El índice Inno no está preparado.")
        try {
            Iso9660Reader(resolver, isoUri).use { reader ->
                temporary.outputStream().buffered().use { output ->
                    reader.extractInno550File(
                        isoEntries, parsed, item.record,
                        output, 8L * 1024L * 1024L * 1024L
                    )
                }
            }
            require(temporary.isFile && temporary.length() == item.size) {
                "El archivo virtual no coincide con el tamaño declarado: " + item.path
            }
            if (!temporary.renameTo(target)) {
                temporary.copyTo(target, overwrite = true)
                require(target.length() == item.size) { "Copia de caché incompleta: " + item.path }
                temporary.delete()
            }
            verifiedCachePaths.add(cacheKey)
            pruneCache(target)
            return target
        } catch (error: Exception) {
            temporary.delete()
            throw error
        }
    }

    private fun pruneCache(protected: File) {
        val root = File(cacheRoot, "files")
        if (!root.exists()) return
        var total = root.walkTopDown().filter { it.isFile }.sumOf { it.length() }
        if (total <= cacheLimitBytes) return
        val oldest = root.walkTopDown().filter { it.isFile && it != protected }
            .sortedBy { it.lastModified() }.toList()
        for (file in oldest) {
            if (total <= cacheLimitBytes) break
            val length = file.length()
            if (file.delete()) total -= length
        }
    }

    private fun parsedSha1(item: VirtualFile): String {
        val parsed = metadata ?: error("El índice Inno no está preparado.")
        return parsed.locations[item.record.locationEntry.toInt()].sha1
    }

    private fun sha1File(file: File): String {
        val digest = MessageDigest.getInstance("SHA-1")
        file.inputStream().buffered().use { input ->
            val buffer = ByteArray(64 * 1024)
            while (true) {
                val count = input.read(buffer)
                if (count < 0) break
                if (count > 0) digest.update(buffer, 0, count)
            }
        }
        return digest.digest().joinToString("") { "%02x".format(it) }
    }

    private fun sourceIdentity(): String {
        var size = -1L
        var modified = -1L
        runCatching {
            resolver.query(isoUri, arrayOf(OpenableColumns.SIZE, android.provider.DocumentsContract.Document.COLUMN_LAST_MODIFIED), null, null, null)?.use { cursor ->
                if (cursor.moveToFirst()) {
                    val sizeIndex = cursor.getColumnIndex(OpenableColumns.SIZE)
                    if (sizeIndex >= 0 && !cursor.isNull(sizeIndex)) size = cursor.getLong(sizeIndex)
                    val modifiedIndex = cursor.getColumnIndex(android.provider.DocumentsContract.Document.COLUMN_LAST_MODIFIED)
                    if (modifiedIndex >= 0 && !cursor.isNull(modifiedIndex)) modified = cursor.getLong(modifiedIndex)
                }
            }
        }
        val raw = isoUri.toString() + "|" + size + "|" + modified
        return MessageDigest.getInstance("SHA-256").digest(raw.toByteArray(Charsets.UTF_8))
            .take(16).joinToString("") { "%02x".format(it) }
    }
}
