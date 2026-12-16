package com.dovahkiin.emulator

import android.content.ContentResolver
import android.net.Uri
import android.os.ParcelFileDescriptor
import java.io.FileInputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.channels.FileChannel

/** Read-only ISO-9660/Joliet scanner; scans sectors without copying the disc image. */
internal class Iso9660Reader(private val resolver: ContentResolver, private val uri: Uri) : AutoCloseable {
    data class Entry(val path: String, val size: Long, val extent: Long, val isDirectory: Boolean)
    data class PeInfo(val architecture: String, val machine: Int, val optionalMagic: Int, val sections: Int, val entryRva: Long)
    private var pfd: ParcelFileDescriptor? = null
    private var input: FileInputStream? = null
    private var channel: FileChannel? = null
    private var joliet = false
    private var volumeBytes = 0L
    private val sectorSize = 2048L

    fun scan(): List<Entry> {
        pfd = resolver.openFileDescriptor(uri, "r") ?: throw IllegalStateException("No se pudo abrir la imagen ISO.")
        input = FileInputStream(pfd!!.fileDescriptor)
        channel = input!!.channel
        volumeBytes = channel!!.size()
        if (volumeBytes < 17L * sectorSize) throw IllegalArgumentException("El archivo es demasiado pequeño para ser un ISO.")
        var root: Entry? = null
        var primaryRoot: Entry? = null
        for (sector in 16L..63L) {
            val descriptor = readBytes(sector * sectorSize, sectorSize.toInt())
            val type = descriptor[0].toInt() and 0xFF
            if (String(descriptor, 1, 5, Charsets.US_ASCII) != "CD001") {
                if (sector == 16L) throw IllegalArgumentException("No se reconoce ISO-9660 (firma CD001 ausente).")
                break
            }
            if (type == 255) break
            val isJoliet = type == 2 && descriptor[88] == 0x25.toByte() && descriptor[89] == 0x2F.toByte()
            if (isJoliet) joliet = true
            if (type == 1) primaryRoot = parseRecord(descriptor.copyOfRange(156, 190), "", false)
            if (isJoliet) root = parseRecord(descriptor.copyOfRange(156, 190), "", true)
        }
        if (root == null) root = primaryRoot
        if (root == null || !root.isDirectory) throw IllegalArgumentException("El ISO no contiene un directorio raíz válido.")
        val results = ArrayList<Entry>()
        walk(root, "", 0, HashSet(), results)
        return results.sortedBy { it.path.lowercase() }
    }


    /** Reads PE headers by ISO offset; does not load the complete executable. */
    fun inspectPe(entry: Entry): PeInfo? {
        if (entry.isDirectory || entry.size < 64L) return null
        val base = entry.extent * sectorSize
        val dos = readBytes(base, 64)
        if (dos[0] != 'M'.code.toByte() || dos[1] != 'Z'.code.toByte()) return null
        val peOffset = u32(dos, 0x3C)
        if (peOffset < 64L || peOffset > 1024L * 1024L || peOffset + 26L > entry.size) return null
        val coff = readBytes(base + peOffset, 24)
        if (u32(coff, 0) != 0x00004550L) return null
        val machine = u16(coff, 4)
        val sections = u16(coff, 6)
        val optionalSize = u16(coff, 20)
        if (optionalSize < 20 || peOffset + 24L + optionalSize > entry.size) return null
        val optional = readBytes(base + peOffset + 24L, 20)
        val magic = u16(optional, 0)
        val architecture = when {
            machine == 0x014C && magic == 0x010B -> "PE32 x86-32"
            machine == 0x8664 && magic == 0x020B -> "PE32+ x86-64"
            else -> "PE no compatible (máquina 0x%04X, formato 0x%04X)".format(machine, magic)
        }
        return PeInfo(architecture, machine, magic, sections, u32(optional, 16))
    }

    fun readFile(entry: Entry, maxBytes: Long = 128L * 1024 * 1024): ByteArray {
        if (entry.isDirectory) throw IllegalArgumentException("No se puede extraer una carpeta como archivo.")
        if (entry.size > maxBytes) throw IllegalArgumentException("El archivo supera el límite de ${maxBytes / (1024 * 1024)} MB.")
        if (entry.extent * sectorSize + entry.size > volumeBytes || entry.size > Int.MAX_VALUE) throw IllegalArgumentException("Archivo fuera de los límites permitidos.")
        return readBytes(entry.extent * sectorSize, entry.size.toInt())
    }

    private fun walk(dir: Entry, parent: String, depth: Int, visited: MutableSet<Long>, out: MutableList<Entry>) {
        if (depth > 16 || !visited.add(dir.extent)) return
        if (dir.size > 64L * 1024 * 1024) throw IllegalArgumentException("Directorio ISO anormalmente grande.")
        val data = readBytes(dir.extent * sectorSize, dir.size.toInt())
        var offset = 0
        while (offset < data.size && out.size < 100000) {
            val length = data[offset].toInt() and 0xFF
            if (length == 0) {
                offset = ((offset / sectorSize.toInt()) + 1) * sectorSize.toInt()
                continue
            }
            if (length < 34 || offset + length > data.size) break
            val record = data.copyOfRange(offset, offset + length)
            val idLength = record[32].toInt() and 0xFF
            val raw = if (idLength > 0 && 33 + idLength <= record.size) record.copyOfRange(33, 33 + idLength) else byteArrayOf()
            val special = raw.size == 1 && (raw[0].toInt() == 0 || raw[0].toInt() == 1)
            if (!special) {
                val name = decodeName(raw)
                if (name.isNotBlank() && name != "." && name != "..") {
                    val path = if (parent.isEmpty()) name else "$parent/$name"
                    val entry = parseRecord(record, path, joliet)
                    if (entry != null) {
                        if (entry.isDirectory) walk(entry, path, depth + 1, visited, out)
                        else if (name.substringAfterLast('.', "").uppercase() in setOf("EXE", "DLL", "CAB", "MSI", "INI", "BSA")) out.add(entry)
                    }
                }
            }
            offset += length
        }
    }

    private fun parseRecord(record: ByteArray, path: String, useJoliet: Boolean): Entry? {
        if (record.size < 34) return null
        val extent = le32(record, 2).toLong() + (record[1].toInt() and 0xFF)
        val size = le32(record, 10).toLong()
        val directory = (record[25].toInt() and 2) != 0
        if (extent < 0 || size < 0 || extent * sectorSize + size > volumeBytes) return null
        return Entry(path, size, extent, directory)
    }

    private fun decodeName(raw: ByteArray): String {
        val decoded = if (joliet && raw.size % 2 == 0) String(raw, Charsets.UTF_16BE) else String(raw, Charsets.US_ASCII)
        return decoded.substringBefore(';').removeSuffix(".").trim()
    }

    private fun u16(bytes: ByteArray, offset: Int): Int =
        ByteBuffer.wrap(bytes, offset, 2).order(ByteOrder.LITTLE_ENDIAN).short.toInt() and 0xFFFF

    private fun u32(bytes: ByteArray, offset: Int): Long =
        ByteBuffer.wrap(bytes, offset, 4).order(ByteOrder.LITTLE_ENDIAN).int.toLong() and 0xFFFFFFFFL

    private fun le32(bytes: ByteArray, offset: Int): Int =
        ByteBuffer.wrap(bytes, offset, 4).order(ByteOrder.LITTLE_ENDIAN).int

    private fun readBytes(position: Long, length: Int): ByteArray {
        if (position < 0 || length < 0 || position + length > volumeBytes) throw IllegalArgumentException("Lectura fuera de los límites de la imagen.")
        val buffer = ByteBuffer.allocate(length)
        var cursor = position
        while (buffer.hasRemaining()) {
            val count = channel!!.read(buffer, cursor)
            if (count <= 0) throw IllegalArgumentException("No se pudo leer un sector del ISO.")
            cursor += count
        }
        return buffer.array()
    }

    override fun close() {
        try { input?.close() } finally {
            input = null
            channel = null
            try { pfd?.close() } finally { pfd = null }
        }
    }
}
