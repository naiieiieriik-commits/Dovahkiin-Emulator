# Dovahkiin Emulator v8.5

Proyecto Android experimental para construir un entorno propio de compatibilidad con ejecutables Windows x86 de 32 bits. El objetivo de referencia es The Elder Scrolls IV: Oblivion clásico.

## Estado de v6.7
- Núcleo intérprete x86-32 con subconjunto de instrucciones, registros, flags, pila y memoria huésped aislada.
- Lector y mapeador PE32 con validación de secciones, punto de entrada, reubicaciones e importaciones.
- Selector Android para elegir EXE/DLL directamente.
- Selector persistente de carpeta del juego mediante el selector SAF de Android; inventaría de forma recursiva EXE/DLL/BSA/ESP/ESM/INI y conserva el permiso de lectura para futuras sesiones.
- Lector ISO-9660/Joliet de solo lectura: recorre directorios del disco sin copiar el ISO completo, localiza EXE/DLL/CAB/MSI/INI/BSA y permite extraer archivos individuales de hasta 128 MB para analizarlos. No admite imágenes UDF-only ni archivos ISO multi-extent.
- Nuevo análisis real del archivo elegido: arquitectura, ImageBase, punto de entrada, secciones, DLL y símbolos importados; separa las APIs reconocidas por el catálogo de dependencias pendientes.
- Nuevo intento de arranque PE32 dentro de memoria huésped aislada, con pila virtual, APIs simuladas y presupuesto máximo de 250.000 instrucciones. Informa la instrucción o dependencia que impide continuar; no ejecuta código nativo Android.
- Sistema de archivos virtual aislado y catálogo inicial de APIs Kernel32/KernelBase.
- Traductor x86-32 a AArch64 y JIT experimental restringido a bloques de prueba.
- Demostración gráfica OpenGL ES 2.0, monitor de FPS/RAM/CPU, controles de calidad y frecuencia de pantalla, audio de prueba y detección básica de mando.

## Cómo usar el análisis
1. Abre Dovahkiin Emulator.
2. Pulsa **Seleccionar archivo EXE / DLL**.
3. Selecciona un ejecutable Windows x86-32 (por ejemplo, Oblivion.exe si ya está extraído).
4. Lee el informe de arquitectura, DLL y funciones importadas.
5. Si las dependencias importadas están cubiertas, pulsa **Intentar arranque x86-32 limitado** para probar el punto de entrada dentro del entorno aislado.

El análisis por sí solo no ejecuta el EXE. La prueba de arranque intenta ejecutar el punto de entrada solo dentro del intérprete huésped y se detiene si falta una DLL/API, una instrucción o se agota el presupuesto.

## Limitaciones actuales
- Todavía no se ejecuta un juego comercial completo.
- Las APIs Windows son simuladas y parciales; DLL como User32, Advapi32, MSVCRT, D3D9, DInput8, DSOUND y otras no están implementadas como entornos funcionales.
- No existe renderizador Direct3D 9 ni traducción completa de DirectX a OpenGL/Vulkan. Aunque el punto de entrada de un PE llegue a ejecutarse, eso no significa que el juego haya mostrado imagen o sea jugable.
- El JIT no ejecuta PE arbitrarios; solo bloques de prueba generados por el traductor.
- El lector de discos admite ISO-9660/Joliet estándar; no instala automáticamente paquetes InstallShield ni extrae el contenido interno de CAB/MSI. Si el disco contiene un instalador y no Oblivion.exe, todavía hará falta implementar el formato de instalación o extraerlo con una herramienta compatible.
- El VFS nativo ya puede solicitar lectura bajo demanda de archivos existentes mediante SAF, incluidos archivos en subcarpetas y rutas Windows absolutas cuando se resuelven sin ambigüedad dentro del árbol elegido. El acceso sigue siendo de solo lectura; no copia ni instala automáticamente el juego.
- Los FPS actuales corresponden a la interfaz y a la demo OpenGL, no a un juego Windows.

**No considerar Oblivion ejecutable** hasta que el EXE real pase el análisis, sus DLL se resuelvan, el punto de entrada pueda ejecutarse y se complete la capa gráfica/audio/entrada necesaria.


## v6.7 — puente SAF al VFS de lectura
- El índice de carpeta guarda rutas relativas y sus URI SAF.
- Las llamadas huésped `CreateFileA`, `ReadFile`, `SetFilePointer`, `GetFileSize` y `GetFileSizeEx` pueden abrir archivos existentes en modo solo lectura.
- Los datos se solicitan por bloques de hasta 1 MiB mediante `ContentResolver`; no se copia la carpeta del juego ni se carga un BSA completo en RAM.
- Escrituras sobre archivos SAF externos, instalación automática, DirectX y compatibilidad real con Oblivion siguen pendientes.


## v6.7 — resolución de rutas Windows
- `CreateFileA` y `GetFileAttributesA` aceptan rutas relativas y rutas absolutas Windows con letra de unidad o raíz.
- Android compara la ruta con el índice SAF y permite resolver un sufijo único, por ejemplo `C:\\Program Files\\Oblivion\\Data\\foo.bsa` contra `Data/foo.bsa` dentro de la carpeta seleccionada.
- Si hay más de una coincidencia posible, no elige arbitrariamente: la ruta se considera no resuelta.
- `..` sigue bloqueado para impedir salir de la carpeta seleccionada. Lectura externa únicamente.


## v6.7 — diagnóstico directo del puente JNI + SAF
- Añade el botón **Probar puente de archivos SAF**. Después de seleccionar la carpeta del juego, toma una ruta indexada y ejecuta una prueba nativa que consulta el tamaño y lee hasta 32 bytes a través de JNI y Android SAF.
- El resultado muestra ruta, tamaño y bytes iniciales en hexadecimal. Permite distinguir un índice SAF creado de una lectura real desde el código nativo.
- La prueba solo valida lectura de archivos; no ejecuta Oblivion ni confirma soporte de sus APIs o gráficos.


## v6.7 — diagnóstico del traductor y firma ISO

- El informe separa `self_test`, `extended_test`, `register_ops_test`, `immediate_test` y `branch_test` para identificar exactamente qué prueba del traductor AArch64 falla.
- El diagnóstico SAF lee también 7 bytes en el desplazamiento `0x8000` y comprueba el descriptor primario ISO-9660 (`01 CD001 01`). La ausencia de esa firma no demuestra por sí sola que el archivo esté dañado: podría usar otro formato o estructura.
- Estas pruebas no ejecutan Oblivion ni implementan Windows/DirectX.


## v6.8 — diagnóstico global de pruebas

- Se amplía el reporte para mostrar pruebas de núcleo que antes podían fallar sin aparecer individualmente en pantalla: LEA, DIV/IDIV, división por cero, MUL/IMUL, operaciones extendidas, desplazamientos, rutas Windows y protecciones de memoria huésped.
- El encabezado del informe ahora identifica la versión 6.8.
- El objetivo es identificar exactamente qué condición mantiene el estado global en FALLO cuando las pruebas visibles aparecen en OK.


## v6.9 — preparación de arranque PE32 limitado

- El entorno huésped prepara una dirección de retorno en la pila del proceso y un centinela `HLT` dentro de la región de stubs reservada. Esto permite distinguir un retorno normal del punto de entrada de una parada del programa.
- El presupuesto de ejecución de la prueba se amplía a 1.000.000 de despachos y el informe muestra registros EAX/ECX/EDX/ESP.
- El arranque continúa limitado al intérprete x86-32 y al catálogo parcial de APIs Kernel32/KernelBase. No implementa todavía el entorno completo de Windows, CRT, DirectX ni ejecución gráfica de juegos.


## v7.0 — análisis PE32+ AMD64 (preparación x86-64)

- Se añade un lector PE32+ independiente para ejecutables AMD64 de 64 bits.
- Valida cabeceras DOS/NT, máquina AMD64, formato opcional PE32+, directorios de importación/reubicación, rangos de secciones, solapamientos, punto de entrada ejecutable y límites de memoria.
- Mapea la imagen en memoria de análisis y extrae DLL, funciones importadas e importaciones por ordinal usando thunks de 64 bits.
- El analizador distingue PE32 (I386) de PE32+ (AMD64). Los PE32+ se pueden inspeccionar, pero no se ejecutan.
- La ejecución x86-64, el enlazador de DLL de 64 bits, el contexto de registros/stack x64 y sus APIs siguen pendientes. No se presenta la inspección como compatibilidad de ejecución.


## v7.1 — reubicaciones AMD64

- Implementa reubicaciones PE32+ tipo DIR64 al mapear una imagen en una base distinta a ImageBase.
- Valida bloques, tamaños, RVA de destino, límites de memoria y desbordamientos de direcciones de 64 bits.
- Rechaza explícitamente tipos de reubicación AMD64 no soportados en lugar de modificar memoria incorrectamente.
- La prueba interna crea una imagen PE32+ sintética, aplica un desplazamiento de base y comprueba el puntero absoluto reubicado.
- Sigue siendo una fase de análisis/carga en memoria: todavía no ejecuta código x86-64 ni enlaza sus DLL.


## v7.2 — runtime C de Windows (x86-32)

- Añade enlaces de importación para funciones habituales de MSVCRT/UCRT: memcpy, memmove, memset, memcmp, strlen, strcpy, strcmp, malloc, calloc, realloc y free.
- Implementa memoria y cadenas sobre el espacio huésped aislado; asignaciones con límites y liberación controlada.
- Respeta la convención de llamada cdecl del CRT: el llamador limpia los argumentos. Las APIs Win32 stdcall conservan su limpieza por parte del emulador.
- Añade pruebas de ejecución para memset, memcpy, memcmp, strlen, malloc/free y conservación de ESP.
- No equivale a un CRT completo: faltan inicialización de runtime, manejo de excepciones C/C++, streams, locale y muchas funciones adicionales.

- Las versiones MSVCR71/80/90, MSVCR100/110/120/140, MSVCRT y UCRTBASE comparten este subconjunto de funciones. También se habilita su carga dinámica básica y GetProcAddress para las funciones CRT implementadas.


## v7.5 — validación de enumeración de archivos y preparación de compatibilidad

- Se agregan pruebas de ejecución dentro del espacio huésped para \`FindFirstFileA\`, \`FindNextFileA\` y \`FindClose\`.
- Las pruebas cubren rutas Windows absolutas bajo el directorio de trabajo, comodines \`*\` y \`?\`, orden de resultados, fin de enumeración, cierre de handles y rechazo de handles inválidos.
- El analizador PE32 reconoce explícitamente estas tres funciones en su catálogo de dependencias.
- La enumeración continúa limitada al VFS virtual. No enumera todavía carpetas SAF reales; la lectura individual de archivos SAF sigue funcionando por el puente existente.
- Se conserva el análisis PE32+ y las reubicaciones AMD64 DIR64. Esta versión no ejecuta código x86-64.
- La revisión de Skyrim se usa como referencia arquitectónica: intérprete x86 separado de los servicios Windows, capa de APIs explícita y separación entre CPU, gráficos, audio y entrada. No se copia código de esa APK.
- No se añade una falsa implementación de Direct3D 9: el renderizador D3D9→OpenGL ES requiere una capa COM amplia y debe desarrollarse y probarse como subsistema independiente.


## v7.9 — corrección de GetDiskFreeSpaceExW

- Respeta que los tres punteros de salida de `GetDiskFreeSpaceExW` son opcionales y solo escribe en los buffers proporcionados.
- Valida la ruta UTF-16 cuando se proporciona y comprueba desbordamientos de direcciones antes de escribir los valores de 64 bits.
- El espacio disponible sigue siendo un valor virtual fijo de 8 GiB; no representa el almacenamiento real del teléfono ni del árbol de archivos SAF.
- Esta corrección mejora compatibilidad del instalador, pero no significa que el instalador o el juego ya se ejecuten.


## v8.0 — pruebas de GetDiskFreeSpaceExW

- Añade una prueba de ejecución para las ocho combinaciones de punteros de salida opcionales de `GetDiskFreeSpaceExW`.
- Comprueba los valores de 64 bits escritos en cada salida y el rechazo de una ruta UTF-16 no mapeada.
- La capacidad reportada sigue siendo virtual (8 GiB); no representa el almacenamiento real del teléfono ni demuestra que el instalador se ejecute.


## v8.1 — Unicode UTF-16

- Conversión correcta entre UTF-16 huésped y UTF-8 interno, incluidos pares sustitutos.
- Rechazo de secuencias Unicode mal formadas y truncado seguro sin separar pares sustitutos.
- GetLongPathNameW informa longitud en unidades UTF-16.
- Pruebas de ida y vuelta con texto japonés y un carácter suplementario.
- La escritura SAF y la extracción del instalador siguen pendientes.


## v8.2 — estado de compatibilidad Win32

- SetDllDirectoryW conserva la ruta configurada por el proceso; pasar NULL restaura el valor vacío.
- SetSearchPathMode conserva los flags válidos en el estado del proceso.
- SetProcessDEPPolicy conserva la política solicitada como estado virtual; todavía no aplica protecciones DEP reales a páginas huésped.
- Wow64DisableWow64FsRedirection genera cookies únicos por llamada y Wow64RevertWow64FsRedirection solo acepta cookies activas.
- La redirección WOW64 del sistema Android/SAF no se modifica: esta compatibilidad es estado interno del proceso emulado.


## v8.3 — escritura SAF autorizada
- El selector de carpeta solicita permisos de lectura y escritura persistentes.
- El puente SAF puede crear archivos y subdirectorios dentro del árbol elegido por el usuario.
- WriteFile para handles externos escribe por bloques de hasta 1 MiB mediante escritura posicional del proveedor SAF; si el proveedor no admite escritura posicional, la operación falla explícitamente.
- CreateFileA conecta creación/apertura/truncado de archivos del VFS externo con el árbol SAF autorizado.
- ReadFile externo conserva lectura por bloques; SetFilePointer/GetFileSize continúan usando el estado del handle.
- Limitaciones: no se anuncia compatibilidad completa de CreateFileW, SetEndOfFile externo ni de todos los proveedores SAF. No es todavía un instalador Windows funcional ni ejecución de Oblivion.


## v8.4 — identificación de ejecutables dentro del ISO
- El inventario ISO inspecciona cabeceras DOS/PE de EXE/DLL por desplazamiento, sin cargar el ejecutable completo en RAM.
- Distingue PE32 x86-32, PE32+ x86-64 y archivos sin cabecera PE válida.
- Marca un archivo llamado `Oblivion.exe` como candidato, pero valida MZ/PE, máquina y formato antes de tratarlo como ejecutable.
- Separa EXE, DLL, CAB y MSI para evitar pasar paquetes de instalación al cargador PE.
- Solo al elegir un EXE PE32 x86-32 de hasta 128 MB se lee completo para obtener DLL y funciones importadas con el analizador nativo.
- No añade soporte UDF-only, ISO multi-extent, extracción CAB/MSI ni ejecución completa de Oblivion.


## v8.5 — análisis de importaciones PE32 desde ISO por bloques
- Lee cabeceras, secciones, directorios de importación, nombres de DLL y tablas thunk directamente desde el desplazamiento del archivo dentro del ISO.
- Traduce RVA a offsets de archivo con validación de rangos; reconoce importaciones por nombre y ordinal.
- Limita el número de secciones, descriptores, símbolos y longitud de cadenas para rechazar estructuras anormales.
- El análisis no carga el EXE entero en RAM ni depende del límite anterior de 128 MB para identificar sus dependencias.
- El botón de arranque queda deshabilitado en esta ruta: analizar imports no significa que el EXE se haya cargado o que sus DLL estén resueltas.


## Bloque de desarrollo: entorno huésped, gráficos y extracción (experimental)

- Se añadió una primera estructura x86 para PEB, TEB y RTL_USER_PROCESS_PARAMETERS. Incluye ImageBaseAddress, ProcessParameters, referencias TEB→PEB y descriptores UTF-16 de CurrentDirectory, ImagePathName y CommandLine.
- La estructura se crea en direcciones virtuales huésped separadas de la imagen PE, la pila y los stubs. Hay una prueba estructural en la batería nativa.
- Límite explícito: todavía no se configura FS:[0x18]/FS:[0x30] desde el intérprete, no hay lista PEB_LDR_DATA ni carga real de DLL en módulos huésped. Por tanto, esto es la base del entorno de proceso, no un PEB/TEB completo compatible con Windows.
- Se añadió una tabla inicial de conversión D3DFORMAT→VkFormat para formatos de color, profundidad y DXT1/3/5, con prueba de traducción.
- Límite explícito: todavía no existe IDirect3D9/IDirect3DDevice9, COM/vtables, creación de recursos, shaders, render states, presentación D3D9 ni ejecución de juegos. La tabla de formatos no equivale a soporte Direct3D 9.
- El lector ISO ahora puede copiar una entrada a un OutputStream en bloques de 1 MiB y con límite de tamaño, evitando cargar un CAB/MSI/archivo de juego completo en RAM.
- Límite explícito: falta conectar ese flujo a un destino SAF desde la interfaz y falta implementar el desempaquetado real de Inno Setup/CAB/MSI. Detectar marcadores del instalador no extrae ni instala el juego.
- La ampliación de APIs Windows continúa siendo incremental: las APIs del catálogo solo se consideran implementadas cuando tienen semántica huésped y pruebas; los nombres reconocidos no garantizan compatibilidad del instalador o del juego.


## v8.32 — correcciones del índice Inno y diagnóstico de montaje

- La compilación v8.31 fue correcta; v8.32 incluye la corrección del parser y los diagnósticos ampliados, pendiente de compilación.
- El parser distingue ahora correctamente los campos del encabezado Unicode: AppVersion (cadena 8), DefaultDirName (cadena 9) y DefaultGroupName (cadena 10). Antes se etiquetaba erróneamente la cadena 9 como AppVersion.
- El diagnóstico del montaje virtual ahora incluye AppName, AppVersion, DefaultDirName, CompressMethod y muestras de los registros Source/DestDir/DestName/FileType/LocationEntry si no logra construir rutas bajo {app}.
- La resolución virtual de destinos acepta únicamente rutas explícitamente relativas a {app}; constantes no resueltas como {tmp}, {pf}, {sys}, {win}, {commonappdata} y {userappdata} no se incorporan por coincidencia accidental.
- El límite de archivo individual para el extractor Inno está elevado a 8 GiB; el montaje virtual conserva caché privada con techo configurado de 2 GiB y expulsión por antigüedad al materializar archivos.
- La extracción virtual sigue siendo por archivo completo a caché. **No existe todavía lectura aleatoria por bloques comprimidos de Inno ni caché LRU de bloques.**
- El montaje virtual y la extracción de Meshes.bsa todavía requieren validación con la ISO real en el dispositivo.

Documento técnico: [INNO_550_FORMAT_OBSERVED.md](docs/INNO_550_FORMAT_OBSERVED.md).
