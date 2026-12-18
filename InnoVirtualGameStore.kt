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
 * Read-only virtual view of an Inno Setup 5.5.0 game payload.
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

    private val cacheLimitBytes = 768L * 1024L * 1024L
    private var prepared = false
    private var isoEntries: List<Iso9660Reader.Entry> = emptyList()
    private var metadata: Iso9660Reader.InnoMetadataReport? = null
    private var files = emptyMap<String, VirtualFile>()
    private var executablePath: String? = null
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
                val indexed = LinkedHashMap<String, VirtualFile>()
                for (record in parsed.files) {
                    if (record.fileType != 0 || record.locationEntry == 0xFFFFFFFFL) continue
                    val path = appRelativePath(record) ?: continue
                    val location = parsed.locations.getOrNull(record.locationEntry.toInt()) ?: continue
                    if (location.originalSize !in 0L..(512L * 1024L * 1024L)) continue
                    val key = path.lowercase(Locale.ROOT)
                    require(!indexed.containsKey(key)) { "Ruta virtual duplicada en el instalador: " + path }
                    indexed[key] = VirtualFile(path, record, location.originalSize)
                }
                require(indexed.isNotEmpty()) { "No se encontraron archivos de juego bajo {app}." }
                files = indexed
                val exe = indexed.values.filter {
                    it.path.substringAfterLast('/').equals("Oblivion.exe", true)
                }
                require(exe.size == 1) {
                    "Se esperaba un único Oblivion.exe en el instalador; encontrados: " + exe.size
                }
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

    private fun appRelativePath(record: Iso9660Reader.InnoFileRecord): String? {
        val raw = (record.destination.ifBlank {
            record.source.substringAfterLast('\\').substringAfterLast('/')
        }).replace('\\', '/')
        val appPrefix = "{app}/"
        val path = when {
            raw.equals("{app}", true) -> return null
            raw.startsWith(appPrefix, true) -> raw.substring(appPrefix.length)
            raw.startsWith("{tmp}", true) -> return null
            raw.contains('{') || raw.contains('}') -> return null
            else -> raw
        }
        if (path.isBlank()) return null
        return runCatching { ExtractionSafety.validateRelativePath(path) }.getOrNull()
    }

    private fun materialize(item: VirtualFile): File {
        val root = File(cacheRoot, "files")
        val target = File(root, item.path).canonicalFile
        val canonicalRoot = root.canonicalFile
        require(target.path.startsWith(canonicalRoot.path + File.separator)) {
            "La ruta de caché intenta salir del directorio virtual."
        }
        if (target.isFile && target.length() == item.size) return target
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
                        output, 512L * 1024L * 1024L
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

    private fun sourceIdentity(): String {
        var size = -1L
        runCatching {
            resolver.query(isoUri, arrayOf(OpenableColumns.SIZE), null, null, null)?.use { cursor ->
                if (cursor.moveToFirst()) {
                    val index = cursor.getColumnIndex(OpenableColumns.SIZE)
                    if (index >= 0 && !cursor.isNull(index)) size = cursor.getLong(index)
                }
            }
        }
        val raw = isoUri.toString() + "|" + size
        return MessageDigest.getInstance("SHA-256").digest(raw.toByteArray(Charsets.UTF_8))
            .take(16).joinToString("") { "%02x".format(it) }
    }
}
