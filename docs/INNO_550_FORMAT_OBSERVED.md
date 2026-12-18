# Inno Setup 5.5.0 — formato observado y estado de implementación

Este documento separa datos observados en el código/diagnósticos del proyecto de los puntos que aún requieren validación con la ISO concreta de Oblivion. No es una especificación universal de todas las versiones de Inno Setup.

## Evidencia disponible en el proyecto

- `setup.exe` contiene el marcador `Inno Setup Setup Data (5.5.0) (u)` y una tabla SetupLdr validada mediante CRC32.
- La tabla SetupLdr expone Offset0 y Offset1. El flujo actual de extracción exige `Offset1 == 0` y utiliza los slices externos `setup-1.bin` a `setup-12.bin`.
- Los slices observados usan la firma `idska32\x1A`; el DWORD little-endian en el offset 8 declara el tamaño del slice.
- Los bloques de metadatos de setup-0 se almacenan con cabecera CRC32/StoredSize/Compressed y subbloques con CRC32. El proyecto ha validado el primer flujo de setup-0 con LZMA1.
- El parser lee el TSetupHeader Unicode, 27 cadenas UTF-16, 4 cadenas ANSI, 16 contadores y el bloque final de 96 bytes.
- El método de compresión se lee del campo CompressMethod del TSetupHeader. Los valores manejados por el código son Stored, ZIP, BZIP2, LZMA y LZMA2.
- La tabla de ubicaciones usa registros de 74 bytes con firstSlice, lastSlice, startOffset, chunkSuboffset, originalSize, compressedSize, SHA-1 y flags.
- Los flags que utiliza el extractor incluyen bit 6 para cifrado y bit 7 para compresión.
- Los datos de cada archivo se localizan mediante LocationEntry y el flujo extrae desde chunkSuboffset hasta originalSize, verificando SHA-1.

## Corrección del TSetupHeader

La tabla de cadenas se interpreta así en el parser actual:

- índice 0: AppName
- índice 9: AppVersion
- índice 10: DefaultDirName
- índice 11: DefaultGroupName

Se corrigió una asignación previa que trataba la cadena 9 como AppVersion. La aplicación ahora expone por separado AppVersion, DefaultDirName y DefaultGroupName.

La corrección permite diagnosticar el directorio de instalación predeterminado. No significa que todas las constantes de Inno estén resueltas ni que el montaje virtual ya esté validado.

## Resolución de destinos

En el formato binario TSetupFileEntry de Inno Setup 5.5.0 no existe un campo DestDir independiente. Sus diez cadenas son SourceFilename, DestName, InstallFontName, StrongAssemblyName, Components, Tasks, Languages, Check, AfterInstall y BeforeInstall. En la ISO de Oblivion, la segunda cadena (DestName) contiene ya la ruta completa de destino, por ejemplo {app}\Data\Video\2k games.bik; la tercera cadena es InstallFontName y puede estar vacía. SourceFilename también puede estar vacío en archivos compilados dentro del instalador.

La ruta del VFS se obtiene directamente de DestName cuando está anclada en {app}:

1. Leer la segunda cadena como ruta de destino completa.
2. Aceptar únicamente {app} o el prefijo {app}\.
3. Retirar el prefijo {app}, normalizar separadores y validar que la ruta permanezca dentro del árbol virtual.
4. No concatenar InstallFontName ni exigir SourceFilename cuando el contenido está embebido.

Las constantes como {commonappdata}, {userappdata}, {sys}, {win} y {pf} no deben clasificarse como contenido bajo {app} por simple coincidencia de texto. Deben quedar separadas o resolverse con un contexto explícito.

## VFS: estado real y siguiente arquitectura

Estado implementado:
- Índice de archivos normales del payload.
- Lectura virtual de solo lectura.
- Extracción bajo demanda de cada archivo completo a caché privada.
- Verificación SHA-1 antes de reutilizar el archivo cacheado.
- Lecturas posteriores por offset sobre el archivo materializado.
- Límite de caché configurado en 2 GiB y expulsión por antigüedad de archivos cuando se materializa contenido nuevo.

Limitación:
- No existe todavía una caché LRU de bloques comprimidos de Inno ni lectura directa aleatoria dentro del flujo LZMA original.
- El lector actual descomprime el prefijo del bloque hasta chunkSuboffset y después el archivo solicitado. Un flujo LZMA sólido no permite saltar arbitrariamente a un offset descomprimido sin reconstruir el estado del diccionario desde el inicio del bloque.
- Por tanto, no se debe anunciar que la opción de lectura aleatoria por bloques ya está implementada.

Diseño objetivo:
- Índice de bloques con offsets comprimidos/descomprimidos y tamaños.
- Descompresión secuencial de cada bloque sólido, conservando los límites de archivo.
- Caché de bloques descomprimidos con clave (slice/chunk, bloque) y LRU real.
- ReadFile(offset, size) ensamblando los bloques que cubren el rango.
- Fallback a extracción completa por archivo cuando la estructura del bloque no permita acceso parcial eficiente.

## BSA de Bethesda

El BSA es un contenedor interno independiente del payload Inno. La implementación futura debe validar su versión y cabecera, leer la tabla de carpetas/archivos, comprobar offsets y tamaños, e implementar acceso por posición a sus entradas. Primero se obtiene el flujo del BSA desde el VFS Inno; después se interpreta el índice interno BSA. No se debe confundir la tabla de ubicaciones Inno con la tabla de archivos BSA.

## Pruebas pendientes obligatorias

- Ejecutar v8.31 o posterior en el Honor 50 y guardar el error completo si el índice {app} sigue vacío.
- Comparar AppVersion y DefaultDirName con los valores decodificados de la ISO.
- Registrar muestras reales de Source, DestDir, DestName, FileType y LocationEntry.
- Verificar SHA-1 de un archivo pequeño y de Meshes.bsa.
- Leer offsets iniciales, medios y finales de un BSA mediante el puente nativo/VFS.
- Solo después de esas pruebas, decidir si hace falta rediseñar el índice de bloques.

## Referencias técnicas externas

- Estructura histórica de Inno Setup 5.3.10: https://github.com/YenForYang/innounp/blob/master/Struct5310.pas
- Documentación de DefaultDirName: https://documentation.help/Inno-Setup/topic_setup_defaultdirname.htm

Estas referencias orientan el análisis de estructuras históricas, pero la ISO concreta sigue siendo la autoridad para validar el parser.


## Corrección basada en el diagnóstico real de Oblivion (v8.33)

El diagnóstico v8.32 mostró 318 archivos normales y 318 ubicaciones válidas, pero cero rutas aceptadas. La causa fue doble: el parser asignaba mal los índices del encabezado (Struct5500.pas: AppVersion=9, DefaultDirName=10, DefaultGroupName=11), y confundía la segunda cadena de TSetupFileEntry (DestName, ruta completa) con DestDir. La tercera cadena es InstallFontName. La ISO guarda rutas completas `{app}\...` en DestName. La corrección v8.33 indexa directamente esa ruta y no exige SourceFilename no vacío. Pendiente validar con la APK que aparezca un único Oblivion.exe.
