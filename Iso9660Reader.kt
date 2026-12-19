package com.dovahkiin.emulator

import android.content.ContentResolver
import android.net.Uri
import android.os.ParcelFileDescriptor
import java.io.FileInputStream
import java.io.InputStream
import java.io.ByteArrayOutputStream
import java.io.BufferedInputStream
import org.tukaani.xz.LZMAInputStream
import org.tukaani.xz.LZMA2InputStream
import org.apache.commons.compress.compressors.bzip2.BZip2CompressorInputStream
import java.util.zip.InflaterInputStream
import java.io.OutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.channels.FileChannel

/** Read-only ISO-9660/Joliet scanner. PE data is read by bounded offsets, not copied wholesale. */
internal class Iso9660Reader(private val resolver: ContentResolver, private val uri: Uri) : AutoCloseable {
    data class Entry(val path: String, val size: Long, val extent: Long, val isDirectory: Boolean)
    data class PeInfo(val architecture: String, val machine: Int, val optionalMagic: Int, val sections: Int, val entryRva: Long)
    private data class Section(val virtualAddress: Long, val virtualSize: Long, val rawPointer: Long, val rawSize: Long)
    private var pfd: ParcelFileDescriptor? = null
    private var input: FileInputStream? = null
    private var channel: FileChannel? = null
    private var joliet = false
    private var volumeBytes = 0L
    private val sectorSize = 2048L

    data class ImportReport(val dllCount: Int, val symbolCount: Int, val dlls: List<String>, val details: List<String>, val truncated: Boolean)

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

    /**
     * Streams one ISO file to a caller-owned destination in bounded chunks.
     * This avoids allocating the complete CAB/MSI/game archive in memory.
     * The caller owns and closes the OutputStream.
     */
    fun copyEntryTo(entry: Entry, output: OutputStream, maximumBytes: Long = 4L * 1024L * 1024L * 1024L) {
        if (entry.isDirectory) throw IllegalArgumentException("No se puede extraer un directorio como archivo.")
        if (entry.size < 0L || entry.size > maximumBytes) {
            throw IllegalArgumentException("El archivo supera el límite de extracción configurado.")
        }
        val chunkSize = 1024 * 1024
        var offset = 0L
        while (offset < entry.size) {
            val count = minOf(chunkSize.toLong(), entry.size - offset).toInt()
            val chunk = readEntryBytes(entry, offset, count)
            if (chunk.size != count) throw IllegalStateException("Lectura ISO incompleta durante la extracción.")
            output.write(chunk)
            offset += count.toLong()
        }
        output.flush()
    }

    /** Identifies PE headers by ISO offset without loading the executable. */
    fun inspectPe(entry: Entry): PeInfo? {
        if (entry.isDirectory || entry.size < 64L) return null
        val dos = readEntryBytes(entry, 0, 64)
        if (dos[0] != 'M'.code.toByte() || dos[1] != 'Z'.code.toByte()) return null
        val peOffset = u32(dos, 0x3C)
        if (peOffset < 64L || peOffset > 1024L * 1024L || peOffset + 24L > entry.size) return null
        val coff = readEntryBytes(entry, peOffset, 24)
        if (u32(coff, 0) != 0x00004550L) return null
        val machine = u16(coff, 4)
        val sections = u16(coff, 6)
        val optionalSize = u16(coff, 20)
        if (optionalSize < 20 || peOffset + 24L + optionalSize > entry.size) return null
        val optional = readEntryBytes(entry, peOffset + 24L, minOf(optionalSize, 96))
        val magic = u16(optional, 0)
        val architecture = when {
            machine == 0x014C && magic == 0x010B -> "PE32 x86-32"
            machine == 0x8664 && magic == 0x020B -> "PE32+ x86-64"
            else -> "PE no compatible (máquina 0x%04X, formato 0x%04X)".format(machine, magic)
        }
        return PeInfo(architecture, machine, magic, sections, u32(optional, 16))
    }

    data class InstallerInfo(val family: String, val version: String?, val zlbCount: Int, val zlbOffsets: List<Long>, val externalSliceCount: Int, val hasLegacyLoaderMagic: Boolean)
    data class InnoSliceInfo(val name: String, val size: Long, val signature: String, val valid: Boolean)
    data class InnoPackageReport(val slices: List<InnoSliceInfo>, val missingNumbers: List<Int>, val totalBytes: Long)

    /** Bounded streaming scan for Inno Setup markers; never loads the installer into RAM. */
    fun inspectInstaller(entry: Entry): InstallerInfo {
        if (entry.isDirectory) throw IllegalArgumentException("No se puede analizar una carpeta.")
        val marker = "Inno Setup Setup Data".toByteArray(Charsets.US_ASCII)
        val zlb = byteArrayOf(0x7A, 0x6C, 0x62, 0x1A)
        val slice = "idska32".toByteArray(Charsets.US_ASCII) + byteArrayOf(0x1A)
        val zlbOffsets = ArrayList<Long>()
        var sliceCount = 0
        var version: String? = null
        var legacy = false
        val chunkSize = 64 * 1024
        val overlap = 256
        var position = 0L
        while (position < entry.size) {
            val length = minOf((chunkSize + overlap).toLong(), entry.size - position).toInt()
            val bytes = readEntryBytes(entry, position, length)
            if (position == 0L && bytes.size >= 0x34) {
                legacy = bytes[0x30] == 'I'.code.toByte() && bytes[0x31] == 'n'.code.toByte() &&
                    bytes[0x32] == 'n'.code.toByte() && bytes[0x33] == 'o'.code.toByte()
            }
            if (version == null) {
                val at = indexOf(bytes, marker)
                if (at >= 0) {
                    val start = at
                    val end = (start until minOf(bytes.size, start + 96)).firstOrNull { bytes[it] == 0.toByte() } ?: minOf(bytes.size, start + 96)
                    version = String(bytes, start, end - start, Charsets.US_ASCII).trim()
                }
            }
            var i = 0
            while (i <= bytes.size - 4) {
                if (bytes[i] == zlb[0] && bytes[i+1] == zlb[1] && bytes[i+2] == zlb[2] && bytes[i+3] == zlb[3]) {
                    val absolute = position + i
                    if (absolute < entry.size && (zlbOffsets.isEmpty() || zlbOffsets.last() != absolute)) {
                        if (zlbOffsets.size < 64) zlbOffsets.add(absolute)
                    }
                }
                if (i <= bytes.size - 8 && slice.indices.all { bytes[i+it] == slice[it] }) sliceCount++
                i++
            }
            position += chunkSize.toLong()
        }
        val family = when {
            version != null || legacy || zlbOffsets.isNotEmpty() || sliceCount > 0 -> "Inno Setup (indicadores encontrados)"
            else -> "Formato Inno Setup no confirmado"
        }
        return InstallerInfo(family, version, zlbOffsets.size, zlbOffsets, sliceCount, legacy)
    }


    /**
     * Inspects external Inno Setup disk slices without loading their contents.
     * Inno slices begin with "idska32" or "idska16", followed by 0x1A.
     * This is a structural check only; it does not claim to decompress them.
     */
    fun inspectInnoPackage(entries: List<Entry>): InnoPackageReport {
        val candidates = entries.filter {
            !it.isDirectory && Regex("(?i)^setup-[0-9]+\\.bin$").matches(it.path.substringAfterLast('/'))
        }.mapNotNull { entry ->
            val number = entry.path.substringAfterLast('/').substringAfter("setup-").substringBefore('.').toIntOrNull()
            if (number == null || entry.size < 8L) return@mapNotNull null
            val header = readEntryBytes(entry, 0L, 8)
            val signature = when {
                header.contentEquals("idska32".toByteArray(Charsets.US_ASCII) + byteArrayOf(0x1A)) -> "idska32"
                header.contentEquals("idska16".toByteArray(Charsets.US_ASCII) + byteArrayOf(0x1A)) -> "idska16"
                else -> header.joinToString(" ") { "%02X".format(it.toInt() and 0xFF) }
            }
            InnoSliceInfo(entry.path, entry.size, signature, signature == "idska32" || signature == "idska16") to number
        }.sortedBy { it.second }
        val numbers = candidates.map { it.second }.toSet()
        val maxNumber = numbers.maxOrNull() ?: 0
        val missing = if (maxNumber == 0) emptyList() else (1..maxNumber).filter { it !in numbers }
        return InnoPackageReport(candidates.map { it.first }, missing, candidates.sumOf { it.first.size })
    }


    /**
     * Builds a bounded diagnostic report for Inno Setup installers and external slices.
     * It hashes setup.exe by streaming and samples only the first 256 KiB of each BIN.
     * This is diagnostic only: no extraction and no compression algorithm is guessed.
     */
    fun buildInnoDiagnosticReport(entries: List<Entry>): String {
        val setup = entries.firstOrNull {
            !it.isDirectory && it.path.substringAfterLast('/').equals("setup.exe", true)
        } ?: throw IllegalStateException("No se encontró setup.exe en el ISO.")
        val bins = entries.filter {
            !it.isDirectory && Regex("(?i)^setup-[0-9]+\\.bin$").matches(it.path.substringAfterLast('/'))
        }.sortedBy {
            it.path.substringAfterLast('/').substringAfter("setup-").substringBefore('.').toIntOrNull() ?: Int.MAX_VALUE
        }
        val digest = java.security.MessageDigest.getInstance("SHA-256")
        var hashed = 0L
        while (hashed < setup.size) {
            val count = minOf(1024L * 1024L, setup.size - hashed).toInt()
            digest.update(readEntryBytes(setup, hashed, count))
            hashed += count.toLong()
        }
        val hash = digest.digest().joinToString("") { "%02x".format(it) }
        val pe = inspectPe(setup)
        val setup0LzmaProbeResult = runCatching { probeInnoSetup0Lzma(setup) }
        val installer = inspectInstaller(setup)
        val setupSample = readEntryBytes(setup, 0L, minOf(setup.size, 16L * 1024L * 1024L).toInt())
        val loaderMagic = byteArrayOf(0x72, 0x44, 0x6C, 0x50, 0x74, 0x53, 0xCD.toByte(), 0xE6.toByte(), 0xD7.toByte(), 0x7B, 0x0B, 0x2A)
        var loaderTableOffset = -1
        if (setupSample.size >= loaderMagic.size) {
            for (i in 0..(setupSample.size - loaderMagic.size)) {
                if (loaderMagic.indices.all { setupSample[i + it] == loaderMagic[it] }) { loaderTableOffset = i; break }
            }
        }
        val loaderTable = if (loaderTableOffset >= 0 && loaderTableOffset + 44 <= setupSample.size) setupSample.copyOfRange(loaderTableOffset, loaderTableOffset + 44) else null
        val offset0 = loaderTable?.let { u32(it, 32) }
        val offset1 = loaderTable?.let { u32(it, 36) }
        val offset0Preview = if (offset0 != null && offset0 > 0L && offset0 + 160L <= setup.size)
            readEntryBytes(setup, offset0, 160) else null
        val offset1Preview = if (offset1 != null && offset1 > 0L && offset1 + 96L <= setup.size)
            readEntryBytes(setup, offset1, 96) else null
        val tableCrcStored = loaderTable?.let { u32(it, 40) }
        val tableCrcCalculated = loaderTable?.let { crc32(it, 0, 40) }
        val setup0HeaderCrcStored = offset0Preview?.takeIf { it.size >= 73 }?.let { u32(it, 64) }
        val setup0HeaderCrcCalculated = offset0Preview?.takeIf { it.size >= 73 }?.let { crc32(it, 68, 5) }
        val setup0StoredSize = offset0Preview?.takeIf { it.size >= 73 }?.let { u32(it, 68) }
        val setup0CompressedFlag = offset0Preview?.takeIf { it.size >= 73 }?.get(72)?.toInt()?.and(0xFF)
        val setup0FirstChunkOffset = (offset0 ?: -1L) + 73L
        var setup0ChunksChecked = 0
        var setup0ChunksValid = 0
        var setup0ChunksInvalid = 0
        var setup0ChunkBytesChecked = 0L
        var setup0ChunkScanComplete = false
        var setup0FirstChunkCrcStored: Long? = null
        var setup0FirstChunkCrcCalculated: Long? = null
        // Each framed subchunk is [CRC32 little-endian][up to 4096 data bytes].
        // Scan the complete setup-0 block with a strict bound and constant memory.
        if (offset0 != null && setup0StoredSize != null && setup0StoredSize >= 5L &&
            setup0StoredSize <= 256L * 1024L * 1024L &&
            setup0FirstChunkOffset >= 0L &&
            setup0FirstChunkOffset <= setup.size - setup0StoredSize) {
            var consumed = 0L
            while (consumed < setup0StoredSize) {
                val remaining = setup0StoredSize - consumed
                if (remaining < 5L) {
                    setup0ChunksInvalid++
                    break
                }
                val frameOffset = setup0FirstChunkOffset + consumed
                val crcBytes = readEntryBytes(setup, frameOffset, 4)
                val dataLength = minOf(4096L, remaining - 4L).toInt()
                if (dataLength <= 0) {
                    setup0ChunksInvalid++
                    break
                }
                val data = readEntryBytes(setup, frameOffset + 4L, dataLength)
                if (data.size != dataLength) {
                    setup0ChunksInvalid++
                    break
                }
                val expected = u32(crcBytes, 0)
                val actual = java.util.zip.CRC32().apply { update(data) }.value
                if (setup0ChunksChecked == 0) {
                    setup0FirstChunkCrcStored = expected
                    setup0FirstChunkCrcCalculated = actual
                }
                setup0ChunksChecked++
                if (expected == actual) setup0ChunksValid++ else setup0ChunksInvalid++
                setup0ChunkBytesChecked += dataLength.toLong()
                consumed += 4L + dataLength.toLong()
            }
            setup0ChunkScanComplete = consumed == setup0StoredSize
        }
        // Inno 5.5.0 setup-0 contains two consecutive CRC-framed blocks:
        // block 1 = TSetupHeader and typed records; block 2 = file-location records.
        // Locate and validate block 2 only after block 1's declared StoredSize.
        var setup0Block2HeaderOffset: Long? = null
        var setup0Block2StoredSize: Long? = null
        var setup0Block2CompressedFlag: Int? = null
        var setup0Block2HeaderCrcValid: Boolean? = null
        var setup0Block2ChunksChecked = 0
        var setup0Block2ChunksValid = 0
        var setup0Block2ChunksInvalid = 0
        var setup0Block2BytesChecked = 0L
        var setup0Block2ScanComplete = false
        if (offset0 != null && setup0StoredSize != null && setup0StoredSize >= 5L) {
            val secondHeader = setup0FirstChunkOffset + setup0StoredSize
            if (secondHeader >= 0L && secondHeader <= setup.size - 9L) {
                val header = readEntryBytes(setup, secondHeader, 9)
                val secondSize = u32(header, 4)
                setup0Block2HeaderOffset = secondHeader
                setup0Block2StoredSize = secondSize
                setup0Block2CompressedFlag = header[8].toInt() and 0xFF
                setup0Block2HeaderCrcValid = u32(header, 0) == crc32(header, 4, 5)
                val dataStart = secondHeader + 9L
                if (secondSize >= 5L && secondSize <= 256L * 1024L * 1024L &&
                    dataStart <= setup.size - secondSize) {
                    var consumed = 0L
                    while (consumed < secondSize) {
                        val remaining = secondSize - consumed
                        if (remaining < 5L) { setup0Block2ChunksInvalid++; break }
                        val frameOffset = dataStart + consumed
                        val crcBytes = readEntryBytes(setup, frameOffset, 4)
                        val dataLength = minOf(4096L, remaining - 4L).toInt()
                        if (dataLength <= 0) { setup0Block2ChunksInvalid++; break }
                        val data = readEntryBytes(setup, frameOffset + 4L, dataLength)
                        if (data.size != dataLength) { setup0Block2ChunksInvalid++; break }
                        val expected = u32(crcBytes, 0)
                        val actual = java.util.zip.CRC32().apply { update(data) }.value
                        setup0Block2ChunksChecked++
                        if (expected == actual) setup0Block2ChunksValid++ else setup0Block2ChunksInvalid++
                        setup0Block2BytesChecked += dataLength.toLong()
                        consumed += 4L + dataLength.toLong()
                    }
                    setup0Block2ScanComplete = consumed == secondSize
                }
            }
        }
        return buildString {
            appendLine("DOVAHKIIN EMULATOR - INFORME DE DIAGNOSTICO INNO SETUP")
            appendLine("Generado desde la ISO; no se ejecutó setup.exe ni se modificó el disco.")
            appendLine()
            appendLine("[SETUP.EXE]")
            appendLine("Ruta: ${setup.path}")
            appendLine("Tamaño: ${setup.size} bytes")
            appendLine("SHA-256: $hash")
            appendLine("PE: ${pe?.architecture ?: "no identificado"}")
            appendLine("Marcador de versión: ${installer.version ?: "no localizado"}")
            appendLine("Indicadores zlb en EXE (máximo 64): ${installer.zlbOffsets.joinToString { "0x" + it.toString(16) }}")
            appendLine("Loader antiguo 'Inno' en offset 0x30: ${installer.hasLegacyLoaderMagic}")
            if (loaderTable != null) {
                appendLine("Tabla SetupLdr (ID de 12 bytes) en offset 0x${loaderTableOffset.toString(16)}")
                appendLine("  Version=${u32(loaderTable, 12)} TotalSize=${u32(loaderTable, 16)} OffsetEXE=${u32(loaderTable, 20)}")
                appendLine("  UncompressedSizeEXE=${u32(loaderTable, 24)} CRCEXE=0x${u32(loaderTable, 28).toString(16)}")
                appendLine("  Offset0=${u32(loaderTable, 32)} Offset1=${u32(loaderTable, 36)} TableCRC=0x${u32(loaderTable, 40).toString(16)}")
                appendLine("  CRC tabla calculado: ${tableCrcCalculated?.let { "0x" + it.toString(16) } ?: "no disponible"}")
                appendLine("  Validación CRC tabla: ${if (tableCrcStored != null && tableCrcCalculated == tableCrcStored) "CORRECTA" else "NO VALIDADA / NO COINCIDE"}")
                appendLine("  Offset1=0: ${if (u32(loaderTable, 36) == 0L) "datos de setup-1 en slices externos" else "datos setup-1 incrustados"}")
                if (setup0HeaderCrcStored != null && setup0HeaderCrcCalculated != null) {
                    appendLine("  setup-0 bloque inicial: StoredSize=${setup0StoredSize} CompressedFlag=${setup0CompressedFlag}")
                    appendLine("  CRC cabecera bloque setup-0 almacenado=0x${setup0HeaderCrcStored.toString(16)} calculado=0x${setup0HeaderCrcCalculated.toString(16)}")
                    appendLine("  Validación CRC cabecera setup-0: ${if (setup0HeaderCrcStored == setup0HeaderCrcCalculated) "CORRECTA" else "NO COINCIDE"}")
                    appendLine("  Primer sub-bloque CRC almacenado=${setup0FirstChunkCrcStored?.let { "0x" + it.toString(16) } ?: "no disponible"} calculado=${setup0FirstChunkCrcCalculated?.let { "0x" + it.toString(16) } ?: "no disponible"}")
                    appendLine("  Sub-bloques CRC revisados=$setup0ChunksChecked correctos=$setup0ChunksValid incorrectos=$setup0ChunksInvalid")
                    appendLine("  Bytes de datos comprobados=$setup0ChunkBytesChecked")
                    appendLine("  Escaneo CRC completo del bloque setup-0: ${if (setup0ChunkScanComplete && setup0ChunksInvalid == 0) "COMPLETO Y CORRECTO" else if (setup0ChunkScanComplete) "COMPLETO CON ERRORES" else "INCOMPLETO / FUERA DE LIMITE"}")
                    appendLine("  Segundo bloque setup-0: offsetCabecera=${setup0Block2HeaderOffset ?: "no localizado"} StoredSize=${setup0Block2StoredSize ?: "no disponible"} CompressedFlag=${setup0Block2CompressedFlag ?: "no disponible"}")
                    appendLine("  CRC cabecera segundo bloque: ${when (setup0Block2HeaderCrcValid) { true -> "CORRECTO"; false -> "NO COINCIDE"; null -> "NO VALIDADO" }}")
                    appendLine("  Segundo bloque sub-bloques CRC: revisados=$setup0Block2ChunksChecked correctos=$setup0Block2ChunksValid incorrectos=$setup0Block2ChunksInvalid bytes=$setup0Block2BytesChecked")
                    appendLine("  Escaneo CRC segundo bloque: ${if (setup0Block2ScanComplete && setup0Block2ChunksInvalid == 0 && setup0Block2HeaderCrcValid == true) "COMPLETO Y CORRECTO" else if (setup0Block2ScanComplete) "COMPLETO CON ERRORES" else "INCOMPLETO / NO LOCALIZADO"}")
                } else {
                    appendLine("  CRC cabecera bloque setup-0: no hay bytes suficientes para validarlo.")
                }
                if (offset0Preview != null) {
                    appendLine("  Offset0 primeros 160 bytes HEX: ${offset0Preview.joinToString(" ") { "%02X".format(it.toInt() and 0xFF) }}")
                    appendLine("  Offset0 ASCII: ${offset0Preview.map { val v = it.toInt() and 0xFF; if (v in 32..126) v.toChar() else '.' }.joinToString("")}")
                }
                if (offset1Preview != null) {
                    appendLine("  Offset1 primeros 96 bytes HEX: ${offset1Preview.joinToString(" ") { "%02X".format(it.toInt() and 0xFF) }}")
                }
            } else {
                appendLine("Tabla SetupLdr (ID de 12 bytes) no localizada en los primeros 16 MiB del EXE.")
            }
            appendLine()
            appendLine("[PAQUETES EXTERNOS]")
            appendLine("Cantidad: ${bins.size}")
            appendLine("Tamaño total: ${bins.sumOf { it.size }} bytes")
            appendLine("Muestras: primeros 256 KiB de cada BIN; no representa un escaneo completo.")
            appendLine()
            bins.forEach { bin ->
                val sampleLength = minOf(256L * 1024L, bin.size).toInt()
                val sample = readEntryBytes(bin, 0L, sampleLength)
                val signature = String(sample.copyOfRange(0, minOf(8, sample.size)), Charsets.US_ASCII)
                    .map { if (it.code in 32..126) it else '.' }.joinToString("")
                val sliceSize = if (sample.size >= 12) u32(sample, 8) else -1L
                val zlbOffsets = ArrayList<Int>()
                val zlb = byteArrayOf(0x7A, 0x6C, 0x62, 0x1A)
                for (i in 0..(sample.size - 4).coerceAtLeast(-1)) {
                    if (sample[i] == zlb[0] && sample[i + 1] == zlb[1] &&
                        sample[i + 2] == zlb[2] && sample[i + 3] == zlb[3]) {
                        if (zlbOffsets.size < 32) zlbOffsets.add(i)
                    }
                }
                appendLine("Archivo: ${bin.path}")
                appendLine("Tamaño: ${bin.size} bytes")
                appendLine("Primeros 8 bytes ASCII: $signature")
                appendLine("Primeros 64 bytes HEX: ${sample.copyOfRange(0, minOf(64, sample.size)).joinToString(" ") { "%02X".format(it.toInt() and 0xFF) }}")
                appendLine("DWORD LE en offset 8 (TDiskSliceHeader.TotalSize): ${if (sliceSize >= 0) sliceSize else "no disponible"}")
                appendLine("Marcadores zlb en muestra (máximo 32): ${zlbOffsets.joinToString { "0x" + it.toString(16) }.ifEmpty { "ninguno" }}")
                appendLine()
            }
            appendLine("[LIMITES Y SIGUIENTE PASO]")
            appendLine("Este informe no descomprime ni reconstruye archivos.")
            appendLine("La firma idska32 identifica el tipo de slice, no el algoritmo de compresión.")
            appendLine("Inno Setup 5.5.0 define Stored, Zip, Bzip, LZMA y LZMA2; el codec real se determina leyendo el metadato de compresión de cada bloque.")
            appendLine("Los marcadores zlb señalan bloques/chunks, pero no identifican por sí solos el codec.")
            appendLine("La validación CRC de la tabla SetupLdr y de la primera cabecera comprimida de setup-0 se calcula sobre los bytes leídos.")
            appendLine("El flag Compressed de setup-0 describe su bloque de metadatos; no revela por sí solo el codec de los archivos de setup-1.")
            appendLine("El método de compresión de los archivos se obtiene del campo CompressMethod dentro del TSetupHeader descomprimido.")
            appendLine("Prueba streaming LZMA1 de setup-0: ${setup0LzmaProbeResult.getOrNull()?.let { "CORRECTA; bytes decodificados=${it.decodedBytes}; SHA-256=${it.sha256}; subbloques CRC=${it.chunkCount}; diccionario=${it.dictionaryBytes}" } ?: "NO COMPLETADA: ${setup0LzmaProbeResult.exceptionOrNull()?.message ?: "error desconocido"}"}")
            setup0LzmaProbeResult.getOrNull()?.let { appendLine("Prefijo metadatos descomprimidos (96 bytes máx.): ${it.previewHex}") }
            appendLine("El primer sub-bloque de setup-0 se valida con CRC-32 sobre hasta 4096 bytes, precedidos por su DWORD CRC.")
            appendLine("Formato de bloque confirmado para esta familia: CRC32 + StoredSize + bandera Compressed; los datos se almacenan en sub-bloques de hasta 4096 bytes con CRC32 propio.")
            val metadata = runCatching { inspectInno550Metadata(setup) }
            appendLine()
            appendLine("[METADATOS INNO 5.5.0]")
            if (metadata.isSuccess) {
                val m=metadata.getOrThrow()
                val methods=listOf("Stored","ZIP","BZIP2","LZMA","LZMA2")
                appendLine("TSetupHeader: CORRECTO")
                appendLine("AppName="+m.appName+" | AppVersion="+m.appVersion+" | DefaultDirName="+m.defaultDirName+" | DefaultGroupName="+m.defaultGroupName)
                appendLine("CompressMethod="+m.compressionMethod+" ("+methods.getOrElse(m.compressionMethod){"desconocido"}+")")
                appendLine("Conteos: idiomas="+m.counts[0]+" mensajes="+m.counts[1]+" permisos="+m.counts[2]+" tipos="+m.counts[3]+" componentes="+m.counts[4]+" tareas="+m.counts[5]+" directorios="+m.counts[6]+" archivos="+m.counts[7]+" ubicaciones="+m.counts[8])
                appendLine("Registros de archivos recorridos="+m.filesFound+"; ubicaciones verificadas="+m.locationsFound)
                appendLine("Bloques: principal="+m.firstBlockBytes+" bytes; ubicaciones="+m.secondBlockBytes+" bytes; sobrantes="+m.trailingBytes)
                if(m.targetFiles.isEmpty())appendLine("Oblivion.exe/OblivionLauncher.exe: no localizado en registros.")
                else m.targetFiles.forEach{appendLine("  "+it)}
                m.locationDetails.forEach{appendLine("  "+it)}
                appendLine("Parser de encabezado, archivos e índice: CORRECTO")
            } else appendLine("NO COMPLETADA: "+(metadata.exceptionOrNull()?.message ?: "error desconocido"))
            appendLine("Siguiente paso: lectura de chunks setup-1 y extracción selectiva segura de Oblivion.exe y DLLs.")
        }
    }


    data class InnoFileRecord(
        val source:String,val destination:String,val destinationName:String,
        val components:String,val tasks:String,val languages:String,val check:String,
        val afterInstall:String,val beforeInstall:String,
        val locationEntry:Long,val attributes:Long,val externalSize:Long,
        val permissions:Int,val options:Long,val fileType:Int
    )
    data class InnoLocationRecord(
        val firstSlice:Long,val lastSlice:Long,val startOffset:Long,val chunkSuboffset:Long,
        val originalSize:Long,val compressedSize:Long,val sha1:String,val flags:Int
    )
    data class InnoTypeRecord(val name:String,val check:String,val type:Int)
    data class InnoComponentRecord(
        val name:String,val types:String,val languages:String,val check:String,
        val extraDiskSpace:Long,val level:Int,val used:Boolean,val options:Int
    )
    data class InnoTaskRecord(
        val name:String,val components:String,val languages:String,val check:String,
        val level:Int,val used:Boolean,val options:Int
    )
    data class InnoLanguageRecord(val name:String,val languageName:String)
    data class InnoMetadataReport(
        val appName:String,val appVersion:String,val defaultDirName:String,val defaultGroupName:String,val compressionMethod:Int,val counts:List<Long>,
        val filesFound:Int,val locationsFound:Int,val targetFiles:List<String>,val locationDetails:List<String>,
        val firstBlockBytes:Int,val secondBlockBytes:Int,val trailingBytes:Int,
        val files:List<InnoFileRecord>,val locations:List<InnoLocationRecord>,val offset1:Long,
        val types:List<InnoTypeRecord>,val components:List<InnoComponentRecord>,
        val tasks:List<InnoTaskRecord>,val languages:List<InnoLanguageRecord>
    )

    /** Parses the real Inno Setup 5.5.0 Unicode header, file records and location table. */
    fun inspectInno550Metadata(entry:Entry):InnoMetadataReport {
        val sample=readEntryBytes(entry,0L,minOf(entry.size,16L*1024L*1024L).toInt())
        val magic=byteArrayOf(0x72,0x44,0x6C,0x50,0x74,0x53,0xCD.toByte(),0xE6.toByte(),0xD7.toByte(),0x7B,0x0B,0x2A)
        var at=-1
        for(i in 0..(sample.size-magic.size).coerceAtLeast(-1)) if(magic.indices.all{sample[i+it]==magic[it]}){at=i;break}
        require(at>=0 && at+44<=sample.size){"Tabla SetupLdr no localizada."}
        val table=sample.copyOfRange(at,at+44)
        require(u32(table,40)==crc32(table,0,40)){"CRC SetupLdr incorrecto."}
        val offset0=u32(table,32)
        val h1=readEntryBytes(entry,offset0+64L,9)
        require(u32(h1,0)==crc32(h1,4,5)){"CRC cabecera bloque 1 incorrecto."}
        val stored1=u32(h1,4)
        val block1=decodeInnoFramedBlock(entry,offset0+73L,stored1,h1[8].toInt()!=0,8*1024*1024)
        class Cur(val b:ByteArray){
            var p=0
            fun need(n:Int){require(n>=0 && p<=b.size-n){"Metadatos truncados en offset "+p}}
            fun u8():Int{need(1);return b[p++].toInt() and 255}
            fun u16():Int{need(2);val v=(b[p].toInt() and 255) or ((b[p+1].toInt() and 255) shl 8);p+=2;return v}
            fun u32():Long{need(4);val v=(b[p].toLong() and 255) or ((b[p+1].toLong() and 255) shl 8) or ((b[p+2].toLong() and 255) shl 16) or ((b[p+3].toLong() and 255) shl 24);p+=4;return v}
            fun i64():Long{need(8);var v=0L;for(i in 0..7)v=v or ((b[p+i].toLong() and 255L) shl (8*i));p+=8;return v}
            fun skip(n:Int){need(n);p+=n}
            fun str(w:Boolean):String{val n=u32();require(n<=4L*1024*1024 && n<=b.size-p){"Cadena fuera de límites: "+n};val x=b.copyOfRange(p,p+n.toInt());p+=n.toInt();return if(w)String(x,Charsets.UTF_16LE).trimEnd('\u0000') else String(x,Charsets.ISO_8859_1).trimEnd('\u0000')}
            fun strings(w:Int,a:Int=0):List<String>{val r=ArrayList<String>();repeat(w){r.add(str(true))};repeat(a){r.add(str(false))};return r}
            fun skipStrings(w:Int,a:Int=0){repeat(w){str(true)};repeat(a){str(false)}}
            fun blob(){val n=u32();require(n<=b.size-p){"Blob fuera de bloque."};skip(n.toInt())}
        }
        val c=Cur(block1)
        val hs=c.strings(27)
        c.skipStrings(0,4)
        val counts=ArrayList<Long>(16);repeat(16){counts.add(c.u32())}
        require(counts.all{it<=200000L}){"Contador de registros excesivo."}
        // Inno 5.5.0 Unicode TSetupHeader tail is 96 bytes after the 16 DWORD counts.
        // Offsets: versions(20), colors(12), SHA1(20), salt(8), disk space(8),
        // slices(4), six one-byte enums(6), architecture sets(2), disable pages(2),
        // uninstall display size(8), header options set(6).
        val tailStart=c.p
        require(tailStart+96<=block1.size){"TSetupHeader incompleto."}
        val methodAt=tailStart+77
        val method=block1[methodAt].toInt() and 255
        require(method in 0..4){"CompressMethod no reconocido: "+method}
        // Inno 5.5.0 option order places shEncryptionUsed at bit 36:
        // byte 4, bit 4, in the six-byte Options set at tailStart+90.
        val encryptionUsed=((block1[tailStart+94].toInt() and 255) and 0x10)!=0
        c.skip(96)
        val parsedLanguages=ArrayList<InnoLanguageRecord>()
        repeat(counts[0].toInt()){
            val ss=c.strings(6,4);c.skip(21)
            parsedLanguages.add(InnoLanguageRecord(ss.getOrElse(0){""},ss.getOrElse(1){""}))
        }
        repeat(counts[1].toInt()){c.skipStrings(2);c.skip(4)}
        repeat(counts[2].toInt()){c.skipStrings(0,1)}
        // TSetupTypeEntry: four strings, two 10-byte version ranges, options, type, Int64 size.
        val parsedTypes=ArrayList<InnoTypeRecord>()
        repeat(counts[3].toInt()){
            val ss=c.strings(4);c.skip(20);c.u8();val typ=c.u8();c.i64()
            parsedTypes.add(InnoTypeRecord(ss[0],ss[3],typ))
        }
        // TSetupComponentEntry: strings, Int64 extra space, level, Used,
        // two 10-byte version ranges, options byte, Int64 calculated size.
        val parsedComponents=ArrayList<InnoComponentRecord>()
        repeat(counts[4].toInt()){
            val ss=c.strings(5);val extra=c.i64();val level=c.u32().toInt();val used=c.u8()!=0
            c.skip(20);val options=c.u8();c.i64()
            parsedComponents.add(InnoComponentRecord(ss[0],ss[2],ss[3],ss[4],extra,level,used,options))
        }
        // TSetupTaskEntry: six strings, level, Used, two version ranges, options.
        val parsedTasks=ArrayList<InnoTaskRecord>()
        repeat(counts[5].toInt()){
            val ss=c.strings(6);val level=c.u32().toInt();val used=c.u8()!=0
            c.skip(20);val options=c.u8()
            parsedTasks.add(InnoTaskRecord(ss[0],ss[3],ss[4],ss[5],level,used,options))
        }
        repeat(counts[6].toInt()){c.skipStrings(7);c.skip(27)}
        val targets=ArrayList<String>();val parsedFiles=ArrayList<InnoFileRecord>();var fileCount=0
        repeat(counts[7].toInt()){
            val ss=c.strings(10);c.skip(20);val loc=c.u32();val attribs=c.u32();val externalSize=c.i64()
            val permissions=c.u16();val options=c.u32();val typ=c.u8();fileCount++
            val source=ss[0];val dest=ss[1];val destName=ss[2]
            parsedFiles.add(InnoFileRecord(
                source,dest,destName,ss[4],ss[5],ss[6],ss[7],ss[8],ss[9],
                loc,attribs,externalSize,permissions,options,typ
            ))
            if(source.contains(".exe",true)||dest.contains(".exe",true))
                targets.add("Source="+source+" | Dest="+dest+" | LocationEntry="+loc+" | FileType="+typ+" | Options=0x"+options.toString(16))
        }
        repeat(counts[9].toInt()){c.skipStrings(13);c.skip(32)}
        repeat(counts[10].toInt()){c.skipStrings(10);c.skip(21)}
        repeat(counts[11].toInt()){c.skipStrings(9);c.skip(29)}
        repeat(counts[12].toInt()){c.skipStrings(7);c.skip(21)}
        repeat(counts[13].toInt()){c.skipStrings(7);c.skip(21)}
        repeat(counts[14].toInt()){c.skipStrings(13);c.skip(27)}
        repeat(counts[15].toInt()){c.skipStrings(13);c.skip(27)}
        // Inno 5.5.0 (before counted wizard-image lists): large and small images.
        c.blob();c.blob()
        // Setup embeds the matching decompressor DLL for ZIP/BZIP2 methods.
        if(method==1||method==2)c.blob()
        // EncryptionUsed embeds ISCrypt.dll in releases 4.2.2 through 6.3.x.
        if(encryptionUsed)c.blob()
        val trailing=block1.size-c.p
        require(trailing==0){"Quedaron "+trailing+" bytes: registro stream no alineado."}
        val h2off=offset0+73L+stored1
        val h2=readEntryBytes(entry,h2off,9)
        require(u32(h2,0)==crc32(h2,4,5)){"CRC cabecera bloque 2 incorrecto."}
        val stored2=u32(h2,4)
        val block2=decodeInnoFramedBlock(entry,h2off+9L,stored2,h2[8].toInt()!=0,4*1024*1024)
        val locationCount=counts[8].toInt()
        val recordSize=74
        require(block2.size==locationCount*recordSize){"Bloque 2="+block2.size+" bytes; esperados="+(locationCount*recordSize)+" para "+locationCount+" ubicaciones."}
        val details=ArrayList<String>();val parsedLocations=ArrayList<InnoLocationRecord>()
        for(index in 0 until locationCount){
            val p=index*recordSize
            val first=u32(block2,p);val last=u32(block2,p+4);val start=u32(block2,p+8)
            val chunkOffset=readLongLE(block2,p+12);val original=readLongLE(block2,p+20);val compressed=readLongLE(block2,p+28)
            require(first<=last){"Ubicación $index tiene rango de slices invertido."}
            require(chunkOffset>=0L && original>=0L && compressed>=0L){"Ubicación $index contiene tamaño negativo."}
            require(p+74<=block2.size){"Registro de ubicación $index truncado."}
            val sha=block2.copyOfRange(p+36,p+56).joinToString(""){"%02x".format(it.toInt() and 255)}
            val flags=(block2[p+72].toInt() and 255) or ((block2[p+73].toInt() and 255) shl 8)
            parsedLocations.add(InnoLocationRecord(first,last,start,chunkOffset,original,compressed,sha,flags))
            if(index<12) details.add("Location[$index]: slices=$first..$last start=$start chunkOffset=$chunkOffset original=$original compressed=$compressed flags=0x"+flags.toString(16))
        }
        parsedFiles.forEach { file ->
            require(file.locationEntry==0xFFFFFFFFL || file.locationEntry<locationCount.toLong()){"LocationEntry ${file.locationEntry} fuera de rango para ${file.destination}."}
        }
        val offset1=u32(table,36)
        // Struct5500.pas TSetupHeader order: AppVersion=9, DefaultDirName=10, DefaultGroupName=11.
        return InnoMetadataReport(hs[0],hs[9],hs[10],hs[11],method,counts,fileCount,locationCount,targets,details,block1.size,block2.size,trailing,parsedFiles,parsedLocations,offset1,parsedTypes,parsedComponents,parsedTasks,parsedLanguages)
    }

    private fun readLongLE(b:ByteArray,p:Int):Long {
        require(p>=0 && p<=b.size-8)
        var v=0L;for(i in 0..7)v=v or ((b[p+i].toLong() and 255L) shl (8*i));return v
    }
    /**
     * Extracts one compiled Inno Setup file from the external setup-N.bin slices.
     * Reads/decompresses only the required prefix of its chunk and verifies SHA-1
     * before reporting success. Encrypted chunks are deliberately refused.
     */
    fun extractInno550File(
        entries: List<Entry>,
        metadata: InnoMetadataReport,
        file: InnoFileRecord,
        output: OutputStream,
        maximumFileBytes: Long = 8L * 1024L * 1024L * 1024L
    ): String {
        require(metadata.offset1 == 0L) { "Este instalador usa datos embebidos en setup.exe; el extractor externo aún no acepta ese modo." }
        require(file.fileType == 0) { "El registro seleccionado no es un archivo normal del juego." }
        require(file.locationEntry != 0xFFFFFFFFL) { "El archivo no tiene datos compilados dentro del instalador." }
        require(file.locationEntry >= 0L && file.locationEntry < metadata.locations.size.toLong()) { "LocationEntry fuera del índice." }
        val location = metadata.locations[file.locationEntry.toInt()]
        require(location.originalSize in 1L..maximumFileBytes) { "Tamaño del archivo fuera del límite seguro: ${location.originalSize}." }
        require(location.chunkSuboffset >= 0L && location.chunkSuboffset <= 8L * 1024L * 1024L * 1024L) { "Desplazamiento del archivo fuera del límite seguro." }
        require(location.compressedSize in 1L..(8L * 1024L * 1024L * 1024L)) { "Tamaño del chunk comprimido no válido." }
        require((location.flags and 0x40) == 0) { "El chunk está cifrado. No se intentará eludir la contraseña." }
        val sliceFiles = entries.filter { !it.isDirectory && Regex("(?i)^setup-[0-9]+\\.bin$").matches(it.path.substringAfterLast('/')) }
            .associateBy { it.path.substringAfterLast('/').lowercase(java.util.Locale.ROOT).substringAfter("setup-").substringBefore('.').toIntOrNull() ?: -1 }
        val firstNumber = location.firstSlice.toInt() + 1
        val lastNumber = location.lastSlice.toInt() + 1
        require(firstNumber in 1..999 && lastNumber in firstNumber..999) { "Rango de slices inválido." }
        for (number in firstNumber..lastNumber) require(sliceFiles.containsKey(number)) { "Falta setup-$number.bin requerido por el chunk." }
        val totalStored = 4L + location.compressedSize
        val chunk = openInnoSliceRange(sliceFiles, location.firstSlice.toInt(), location.lastSlice.toInt(), location.startOffset, totalStored)
        chunk.use { source ->
            val magic = ByteArray(4)
            readFully(source, magic)
            require(magic.contentEquals(byteArrayOf(0x7A,0x6C,0x62,0x1A))) { "El chunk no comienza con la firma zlb." }
            val compressed = (location.flags and 0x80) != 0
            val needed = Math.addExact(location.chunkSuboffset, location.originalSize)
            require(needed in 1L..(16L * 1024L * 1024L * 1024L)) { "El tamaño descomprimido requerido supera el límite." }
            val decoder: InputStream = if (!compressed) {
                source
            } else when (metadata.compressionMethod) {
                0 -> throw IllegalArgumentException("El registro marca compresión, pero CompressMethod es Stored.")
                1 -> InflaterInputStream(source)
                2 -> BZip2CompressorInputStream(source, true)
                3 -> {
                    val props = ByteArray(5); readFully(source, props)
                    val dict = (props[1].toLong() and 255) or ((props[2].toLong() and 255) shl 8) or
                        ((props[3].toLong() and 255) shl 16) or ((props[4].toLong() and 255) shl 24)
                    require(dict in 1L..(64L * 1024L * 1024L)) { "Diccionario LZMA fuera del límite seguro." }
                    LZMAInputStream(source, needed, props[0], dict.toInt())
                }
                4 -> {
                    val prop = source.read()
                    require(prop in 0..40) { "Propiedad LZMA2 no válida." }
                    val dictLong = if (prop == 40) 0xFFFFFFFFL else
                        ((2L or (prop.toLong() and 1L)) shl (prop / 2 + 11))
                    require(dictLong in 1L..(64L * 1024L * 1024L)) {
                        "Diccionario LZMA2 supera el límite seguro de 64 MiB para el dispositivo."
                    }
                    LimitedInnoInputStream(LZMA2InputStream(source, dictLong.toInt()), needed)
                }
                else -> throw IllegalArgumentException("CompressMethod no soportado: ${metadata.compressionMethod}.")
            }
            val buffer = ByteArray(64 * 1024)
            var skip = location.chunkSuboffset
            while (skip > 0L) {
                val n = decoder.read(buffer, 0, minOf(buffer.size.toLong(), skip).toInt())
                if (n < 0) throw java.io.EOFException("El chunk terminó antes del inicio del archivo.")
                if (n == 0) continue
                skip -= n.toLong()
            }
            val digest = java.security.MessageDigest.getInstance("SHA-1")
            var remaining = location.originalSize
            while (remaining > 0L) {
                val n = decoder.read(buffer, 0, minOf(buffer.size.toLong(), remaining).toInt())
                if (n < 0) throw java.io.EOFException("El chunk terminó antes de completar el archivo.")
                if (n == 0) continue
                output.write(buffer, 0, n)
                digest.update(buffer, 0, n)
                remaining -= n.toLong()
            }
            output.flush()
            val actual = digest.digest().joinToString("") { "%02x".format(it) }
            require(actual.equals(location.sha1, true)) { "SHA-1 no coincide. Esperado ${location.sha1}; obtenido $actual." }
            return "Extracción y SHA-1 correctos. Archivo: ${file.destination.ifBlank { file.source }}; bytes: ${location.originalSize}; SHA-1: $actual"
        }
    }

    private fun openInnoSliceRange(
        slices: Map<Int, Entry>, first: Int, last: Int, startOffset: Long, length: Long
    ): InputStream {
        require(first in 0..last && startOffset >= 12L && length >= 0L)
        val firstEntry = slices[first] ?: throw java.io.EOFException("No está disponible setup-${first + 1}.bin.")
        require(startOffset < firstEntry.size) {
            "El desplazamiento inicial del chunk queda fuera de setup-${first + 1}.bin."
        }
        require((first..last).all { index -> slices.containsKey(index) }) {
            "Falta uno de los slices declarados para el chunk."
        }
        return object : InputStream() {
            private var current = first
            private var position = startOffset
            private var remaining = length
            override fun read(): Int {
                val one = ByteArray(1)
                val n = read(one, 0, 1)
                return if (n < 0) -1 else one[0].toInt() and 255
            }
            override fun read(target: ByteArray, offset: Int, len: Int): Int {
                if (len == 0) return 0
                if (remaining == 0L) return -1
                while (true) {
                    val entry = slices[current] ?: throw java.io.EOFException("No está disponible setup-${current + 1}.bin.")
                    if (position >= entry.size) {
                        if (current >= last) throw java.io.EOFException("El chunk excede el último slice declarado.")
                        current++
                        position = 12L
                        continue
                    }
                    val count = minOf(len.toLong(), remaining, entry.size - position).toInt()
                    if (count <= 0) throw java.io.EOFException("No se pudo avanzar en el slice.")
                    val bytes = readEntryBytes(entry, position, count)
                    System.arraycopy(bytes, 0, target, offset, count)
                    position += count.toLong()
                    remaining -= count.toLong()
                    return count
                }
            }
        }
    }

    private fun readFully(input: InputStream, target: ByteArray) {
        var offset = 0
        while (offset < target.size) {
            val n = input.read(target, offset, target.size - offset)
            if (n < 0) throw java.io.EOFException("Datos comprimidos truncados.")
            if (n == 0) continue
            offset += n
        }
    }

    private class LimitedInnoInputStream(input: InputStream, limit: Long) : java.io.FilterInputStream(input) {
        private var remaining = limit
        override fun read(): Int {
            if (remaining <= 0L) return -1
            val value = super.read()
            if (value >= 0) remaining--
            return value
        }
        override fun read(b: ByteArray, off: Int, len: Int): Int {
            if (remaining <= 0L) return -1
            val n = super.read(b, off, minOf(len.toLong(), remaining).toInt())
            if (n > 0) remaining -= n.toLong()
            return n
        }
    }


    /** Decodes one CRC-framed setup-0 block, validating every frame before use. */
    private fun decodeInnoFramedBlock(entry:Entry,start:Long,stored:Long,compressed:Boolean,maxOutput:Int):ByteArray {
        require(stored in 5L..(256L*1024L*1024L) && start>=0L && start<=entry.size-stored)
        var consumed=0L
        val framed=object:InputStream(){
            var frame=ByteArray(0);var pos=0
            override fun read():Int{val b=ByteArray(1);val n=read(b,0,1);return if(n<0)-1 else b[0].toInt() and 255}
            override fun read(b:ByteArray,o:Int,l:Int):Int{
                if(l==0)return 0
                if(pos>=frame.size){if(consumed>=stored)return -1
                    val rem=stored-consumed;if(rem<5)throw java.io.IOException("Frame CRC truncado.")
                    val cb=readEntryBytes(entry,start+consumed,4);val n=minOf(4096L,rem-4).toInt()
                    frame=readEntryBytes(entry,start+consumed+4,n)
                    if(u32(cb,0)!=crc32(frame,0,frame.size))throw java.io.IOException("CRC incorrecto en frame.")
                    consumed+=4L+n;pos=0}
                val n=minOf(l,frame.size-pos);System.arraycopy(frame,pos,b,o,n);pos+=n;return n
            }
        }
        val payload:InputStream=if(compressed){
            val props=ByteArray(5);var got=0
            while(got<5){val n=framed.read(props,got,5-got);if(n<0)throw java.io.IOException("Propiedades LZMA truncadas.");got+=n}
            val dict=(props[1].toLong() and 255) or ((props[2].toLong() and 255) shl 8) or ((props[3].toLong() and 255) shl 16) or ((props[4].toLong() and 255) shl 24)
            require(dict in 1L..(64L*1024L*1024L)){"Diccionario LZMA mayor de 64 MiB."}
            object:InputStream(){val decoder=LZMAInputStream(BufferedInputStream(framed),-1L,props[0],dict.toInt());override fun read()=decoder.read();override fun read(b:ByteArray,o:Int,l:Int)=decoder.read(b,o,l);override fun close()=decoder.close()}
        }else framed
        val out=ByteArrayOutputStream()
        payload.use{stream->val buf=ByteArray(64*1024);while(true){val n=stream.read(buf);if(n<0)break;if(n==0)continue;require(out.size()<=maxOutput-n){"Bloque supera límite de memoria."};out.write(buf,0,n)}}
        require(consumed==stored){"Bloque CRC-framed no consumido completamente."}
        return out.toByteArray()
    }

    data class InnoLzmaProbe(val decodedBytes: Long, val sha256: String, val previewHex: String, val chunkCount: Int, val dictionaryBytes: Long)

    /**
     * Streams and validates the first CRC-framed setup-0 block, then probes its raw LZMA1 stream.
     * Output is hashed and only a tiny prefix is retained; decoded metadata is never accumulated in RAM.
     */
    fun probeInnoSetup0Lzma(entry: Entry, maximumDecodedBytes: Long = 64L * 1024L * 1024L,
                            maximumDictionaryBytes: Int = 64 * 1024 * 1024): InnoLzmaProbe {
        require(!entry.isDirectory && maximumDecodedBytes in 1L..256L * 1024L * 1024L)
        val sample = readEntryBytes(entry, 0L, minOf(entry.size, 16L * 1024L * 1024L).toInt())
        val loaderMagic = byteArrayOf(0x72, 0x44, 0x6C, 0x50, 0x74, 0x53, 0xCD.toByte(), 0xE6.toByte(), 0xD7.toByte(), 0x7B, 0x0B, 0x2A)
        var tableAt = -1
        for (i in 0..(sample.size - loaderMagic.size).coerceAtLeast(-1)) {
            if (loaderMagic.indices.all { sample[i + it] == loaderMagic[it] }) { tableAt = i; break }
        }
        if (tableAt < 0 || tableAt + 44 > sample.size) throw IllegalArgumentException("Tabla SetupLdr no localizada.")
        val table = sample.copyOfRange(tableAt, tableAt + 44)
        if (u32(table, 40) != crc32(table, 0, 40)) throw IllegalArgumentException("CRC de tabla SetupLdr incorrecto.")
        val offset0 = u32(table, 32)
        if (offset0 < 0L || offset0 > entry.size - 73L) throw IllegalArgumentException("Offset0 fuera del instalador.")
        // SetupID belongs to the embedded setup-0 data at Offset0, not byte zero of setup.exe.
        val setupId = readEntryBytes(entry, offset0, 64)
        val expectedId = "Inno Setup Setup Data (5.5.0) (u)".toByteArray(Charsets.US_ASCII)
        if (setupId.size < 64 || !setupId.copyOfRange(0, expectedId.size).contentEquals(expectedId))
            throw IllegalArgumentException("SetupID en Offset0 no corresponde a Inno Setup 5.5.0 Unicode.")
        val blockHeader = readEntryBytes(entry, offset0 + 64L, 9)
        if (u32(blockHeader, 0) != crc32(blockHeader, 4, 5)) throw IllegalArgumentException("CRC de cabecera setup-0 incorrecto.")
        val storedSize = u32(blockHeader, 4)
        val compressed = blockHeader[8].toInt() != 0
        val dataStart = offset0 + 73L
        if (storedSize < 5L || storedSize > 256L * 1024L * 1024L || dataStart > entry.size - storedSize)
            throw IllegalArgumentException("Tamaño del bloque setup-0 no válido.")
        var remaining = storedSize
        var frameData = ByteArray(0)
        var framePosition = 0
        var chunks = 0
        val framed = object : InputStream() {
            override fun read(): Int {
                val one = ByteArray(1)
                val n = read(one, 0, 1)
                return if (n < 0) -1 else one[0].toInt() and 0xFF
            }
            override fun read(target: ByteArray, offset: Int, length: Int): Int {
                if (length == 0) return 0
                if (framePosition >= frameData.size) {
                    if (remaining == 0L) return -1
                    if (remaining < 5L) throw java.io.IOException("Subbloque CRC truncado.")
                    val frameOffset = dataStart + (storedSize - remaining)
                    val crcBytes = readEntryBytes(entry, frameOffset, 4)
                    val payloadLength = minOf(4096L, remaining - 4L).toInt()
                    frameData = readEntryBytes(entry, frameOffset + 4L, payloadLength)
                    if (frameData.size != payloadLength) throw java.io.IOException("Subbloque incompleto.")
                    if (u32(crcBytes, 0) != crc32(frameData, 0, frameData.size))
                        throw java.io.IOException("CRC incorrecto en subbloque $chunks.")
                    remaining -= 4L + payloadLength
                    framePosition = 0
                    chunks++
                }
                val count = minOf(length, frameData.size - framePosition)
                System.arraycopy(frameData, framePosition, target, offset, count)
                framePosition += count
                return count
            }
        }
        val payload: InputStream = if (compressed) {
            val props = ByteArray(5)
            var got = 0
            while (got < props.size) {
                val n = framed.read(props, got, props.size - got)
                if (n < 0) throw java.io.IOException("Propiedades LZMA truncadas.")
                got += n
            }
            val dict = (props[1].toLong() and 0xFF) or ((props[2].toLong() and 0xFF) shl 8) or
                ((props[3].toLong() and 0xFF) shl 16) or ((props[4].toLong() and 0xFF) shl 24)
            if (dict <= 0L || dict > maximumDictionaryBytes.toLong())
                throw java.io.IOException("Diccionario LZMA fuera del límite seguro: $dict bytes.")
            object : InputStream() {
                private val decoder = LZMAInputStream(BufferedInputStream(framed), -1L, props[0], dict.toInt())
                override fun read(): Int = decoder.read()
                override fun read(b: ByteArray, off: Int, len: Int): Int = decoder.read(b, off, len)
                override fun close() = decoder.close()
            }
        } else framed
        val digest = java.security.MessageDigest.getInstance("SHA-256")
        val prefix = ByteArrayOutputStream()
        val buffer = ByteArray(64 * 1024)
        var decoded = 0L
        payload.use { stream ->
            while (true) {
                val n = stream.read(buffer)
                if (n < 0) break
                if (n == 0) continue
                decoded += n.toLong()
                if (decoded > maximumDecodedBytes) throw java.io.IOException("Metadatos superan el límite de $maximumDecodedBytes bytes.")
                digest.update(buffer, 0, n)
                if (prefix.size() < 96) prefix.write(buffer, 0, minOf(n, 96 - prefix.size()))
            }
        }
        val hash = digest.digest().joinToString("") { "%02x".format(it) }
        val preview = prefix.toByteArray().joinToString(" ") { "%02X".format(it.toInt() and 0xFF) }
        return InnoLzmaProbe(decoded, hash, preview, chunks, if (compressed) {
            (readEntryBytes(entry, dataStart + 4L, 5)[1].toLong() and 0xFF) or
                ((readEntryBytes(entry, dataStart + 4L, 5)[2].toLong() and 0xFF) shl 8) or
                ((readEntryBytes(entry, dataStart + 4L, 5)[3].toLong() and 0xFF) shl 16) or
                ((readEntryBytes(entry, dataStart + 4L, 5)[4].toLong() and 0xFF) shl 24)
        } else 0L)
    }

    /** CRC-32/ISO-HDLC for bounded Inno metadata validation. */
    private fun crc32(bytes: ByteArray, offset: Int, length: Int): Long {
        if (offset < 0 || length < 0 || offset + length < offset || offset + length > bytes.size)
            throw IllegalArgumentException("Rango CRC fuera de los límites.")
        val crc = java.util.zip.CRC32()
        crc.update(bytes, offset, length)
        return crc.value
    }

    private fun indexOf(data: ByteArray, pattern: ByteArray): Int {
        if (pattern.isEmpty() || data.size < pattern.size) return -1
        for (i in 0..data.size - pattern.size) {
            var match = true
            for (j in pattern.indices) if (data[i+j] != pattern[j]) { match = false; break }
            if (match) return i
        }
        return -1
    }

    /** Parses PE32 import descriptors and thunk names directly from the ISO, with strict bounds. */
    fun inspectPeImports(entry: Entry): ImportReport {
        val info = inspectPe(entry) ?: throw IllegalArgumentException("El archivo no contiene una cabecera PE válida.")
        if (info.architecture != "PE32 x86-32") throw IllegalArgumentException("El análisis de dependencias actual requiere PE32 x86-32.")
        val dos = readEntryBytes(entry, 0, 64)
        val peOffset = u32(dos, 0x3C)
        val coff = readEntryBytes(entry, peOffset, 24)
        val sectionCount = u16(coff, 6)
        val optionalSize = u16(coff, 20)
        if (sectionCount !in 1..96 || optionalSize < 96) throw IllegalArgumentException("Cabeceras PE32 incompletas o número de secciones no válido.")
        val optional = readEntryBytes(entry, peOffset + 24L, optionalSize)
        if (u16(optional, 0) != 0x010B || optionalSize < 104) throw IllegalArgumentException("Cabecera opcional PE32 no válida.")
        val directoryCount = u32(optional, 92)
        if (directoryCount < 2L) return ImportReport(0, 0, emptyList(), emptyList(), false)
        val importRva = u32(optional, 104)
        val importSize = u32(optional, 108)
        if (importRva == 0L || importSize < 20L) return ImportReport(0, 0, emptyList(), emptyList(), false)
        val sectionTable = peOffset + 24L + optionalSize
        if (sectionTable + sectionCount * 40L > entry.size) throw IllegalArgumentException("Tabla de secciones fuera del archivo.")
        val sections = ArrayList<Section>()
        repeat(sectionCount) { index ->
            val raw = readEntryBytes(entry, sectionTable + index * 40L, 40)
            sections.add(Section(u32(raw, 12), u32(raw, 8), u32(raw, 20), u32(raw, 16)))
        }
        fun rvaOffset(rva: Long, length: Long): Long {
            if (rva < 0 || length < 0 || rva + length < rva) throw IllegalArgumentException("RVA inválido.")
            for (section in sections) {
                val span = maxOf(section.virtualSize, section.rawSize)
                if (rva >= section.virtualAddress && rva - section.virtualAddress <= span &&
                    length <= span - (rva - section.virtualAddress)) {
                    val delta = rva - section.virtualAddress
                    if (delta + length > section.rawSize) throw IllegalArgumentException("RVA apunta a datos no presentes en el archivo.")
                    val offset = section.rawPointer + delta
                    if (offset + length > entry.size) throw IllegalArgumentException("RVA fuera del ejecutable.")
                    return offset
                }
            }
            if (rva < 0x1000L && rva + length <= entry.size) return rva
            throw IllegalArgumentException("No se pudo traducir RVA 0x${rva.toString(16)} a un desplazamiento del archivo.")
        }
        fun readRva(rva: Long, length: Int): ByteArray = readEntryBytes(entry, rvaOffset(rva, length.toLong()), length)
        fun cString(rva: Long, max: Int = 260): String {
            val out = ByteArrayOutputStreamCompat()
            for (i in 0 until max) {
                val b = readEntryBytes(entry, rvaOffset(rva + i.toLong(), 1L), 1)[0]
                if (b.toInt() == 0) return out.toStringAscii()
                out.add(b)
            }
            throw IllegalArgumentException("Cadena PE sin terminador dentro del límite.")
        }
        val dlls = ArrayList<String>()
        val details = ArrayList<String>()
        var symbols = 0
        var truncated = false
        val descriptorLimit = minOf(importSize / 20L, 128L)
        var descriptorIndex = 0L
        while (descriptorIndex < descriptorLimit) {
            val descriptor = readRva(importRva + descriptorIndex * 20L, 20)
            val originalThunk = u32(descriptor, 0)
            val nameRva = u32(descriptor, 12)
            val firstThunk = u32(descriptor, 16)
            if (originalThunk == 0L && nameRva == 0L && firstThunk == 0L) break
            if (nameRva == 0L) throw IllegalArgumentException("Descriptor de importación sin nombre de DLL.")
            val dll = cString(nameRva).ifBlank { "(DLL sin nombre)" }
            dlls.add(dll)
            details.add("[$dll]")
            val thunkRva = if (originalThunk != 0L) originalThunk else firstThunk
            if (thunkRva == 0L) throw IllegalArgumentException("Tabla thunk ausente para $dll.")
            var thunkIndex = 0L
            while (thunkIndex < 4096L) {
                val thunk = u32(readRva(thunkRva + thunkIndex * 4L, 4), 0)
                if (thunk == 0L) break
                val name = if ((thunk and 0x80000000L) != 0L) {
                    "#ordinal ${thunk and 0xFFFFL}"
                } else {
                    val hintName = readRva(thunk, 2)
                    val function = cString(thunk + 2L)
                    "0x${u16(hintName, 0).toString(16)} $function"
                }
                symbols++
                if (details.size < 320) details.add("  $name") else truncated = true
                thunkIndex++
            }
            if (thunkIndex == 4096L) throw IllegalArgumentException("Tabla de importaciones anormalmente extensa.")
            descriptorIndex++
        }
        if (descriptorIndex == descriptorLimit && descriptorLimit < 128L) truncated = true
        if (descriptorIndex == 128L) truncated = true
        return ImportReport(dlls.size, symbols, dlls.distinct(), details, truncated)
    }

    fun readFile(entry: Entry, maxBytes: Long = 128L * 1024 * 1024): ByteArray {
        if (entry.isDirectory) throw IllegalArgumentException("No se puede extraer una carpeta como archivo.")
        if (entry.size > maxBytes) throw IllegalArgumentException("El archivo supera el límite de ${maxBytes / (1024 * 1024)} MB.")
        return readEntryBytes(entry, 0, entry.size.toInt())
    }

    /** Reads a bounded byte range from a scanned ISO entry for the native PE loader. */
    fun readEntryRange(entry: Entry, offset: Long, length: Int): ByteArray {
        if (length > 1024 * 1024) throw IllegalArgumentException("La lectura ISO por bloque no puede superar 1 MB.")
        return readEntryBytes(entry, offset, length)
    }

    private fun readEntryBytes(entry: Entry, offset: Long, length: Int): ByteArray {
        if (entry.isDirectory || offset < 0 || length < 0 || offset + length < offset || offset + length > entry.size)
            throw IllegalArgumentException("Lectura fuera de los límites del archivo ISO.")
        val base = entry.extent * sectorSize
        if (base < 0 || base + offset + length > volumeBytes) throw IllegalArgumentException("Archivo fuera de los límites de la imagen.")
        return readBytes(base + offset, length)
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
                        else if (name.substringAfterLast('.', "").uppercase() in setOf("EXE", "DLL", "CAB", "MSI", "INI", "BSA", "BIN")) out.add(entry)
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
        if (position < 0 || length < 0 || position + length < position || position + length > volumeBytes)
            throw IllegalArgumentException("Lectura fuera de los límites de la imagen.")
        val buffer = ByteBuffer.allocate(length)
        var cursor = position
        while (buffer.hasRemaining()) {
            val count = channel!!.read(buffer, cursor)
            if (count <= 0) throw IllegalArgumentException("No se pudo leer un sector del ISO.")
            cursor += count
        }
        return buffer.array()
    }

    /** Small bounded ASCII accumulator; avoids platform charset surprises. */
    private class ByteArrayOutputStreamCompat {
        private val bytes = ArrayList<Byte>()
        fun add(value: Byte) { bytes.add(value) }
        fun toStringAscii(): String = bytes.map { (it.toInt() and 0xFF).toChar() }.joinToString("")
    }

    override fun close() {
        try { input?.close() } finally {
            input = null
            channel = null
            try { pfd?.close() } finally { pfd = null }
        }
    }
}
