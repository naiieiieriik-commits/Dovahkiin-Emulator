# Dovahkiin Emulator v5.9

Proyecto Android experimental para construir, por etapas, un entorno propio de compatibilidad con ejecutables Windows x86 de 32 bits.

## Estado de v5.9

- Intérprete x86-32 con subconjunto de instrucciones, registros, flags, pila y memoria huésped aislada.
- Lector y mapeador PE32, reubicaciones e importaciones de un catálogo inicial de APIs Windows simuladas.
- Espacio de direcciones huésped y sistema de archivos virtual aislado.
- Traductor inicial de bloques x86-32 a AArch64: MOV registro/inmediato y entre registros; ADD, SUB, AND, OR, XOR entre registros; INC/DEC; CMP; saltos condicionales JZ/JNZ cortos y largos; NOP y retorno de bloque. Incluye pruebas de regresión y un ejecutor JIT ARM64 restringido: reserva memoria RW, copia únicamente bloques producidos por el traductor, cambia a RX, limpia caché y ejecuta pruebas aritméticas, saltos condicionales, operaciones lógicas e INC/DEC. En ARM64 las pruebas JIT ejecutan esos bloques nativos; en otras ABI se informa NO EJECUTADO. No es un JIT general ni ejecuta código PE arbitrario.
- Superficie de demostración 3D con OpenGL ES 2.0, selección de resolución del búfer por calidad, FPS/tiempo medio del bucle de render y datos del fabricante/modelo GPU.
- Prueba de tono mediante AudioTrack y lectura inicial de ejes/botones de mandos Bluetooth o USB.
- Monitor de FPS de interfaz, RAM y CPU de la aplicación, ABI, hardware y núcleos lógicos Android.

## Compilar

GitHub Actions compila el APK debug en cada push a `main` o mediante ejecución manual del workflow.

## Limitaciones importantes

- La demostración OpenGL es un cubo de prueba, no un renderizador DirectX ni un motor de juegos.
- El tono de AudioTrack no es audio de Windows ni de los juegos.
- La lectura del mando todavía no traduce las entradas a DirectInput/XInput huésped.
- Las APIs Windows están simuladas y son incompletas; el sistema de archivos huésped sigue aislado.
- El JIT actual solo valida bloques aritméticos y de salto de prueba; no ejecuta programas PE generales. No hay Windows completo, DirectX, DirectInput, DirectSound ni compatibilidad con Oblivion.
- El contador mostrado mide FPS de la interfaz Android, no FPS de un juego.

El objetivo sigue siendo Oblivion clásico, pero no se debe considerar ejecutable hasta superar pruebas reales de carga y compatibilidad.


## Ampliación del traductor v5.9
- MOV r32, imm32 mediante C7 /0 (solo destino registro).
- CMP r/m32, imm32 mediante 81 /7 y CMP r/m32, sign-extended imm8 mediante 83 /7 (solo registros).
- TEST r/m32, r32 mediante 85 (solo registros), actualizando NZCV mediante ANDS.
- Las formas de memoria aún no soportadas se rechazan explícitamente.
- Autoprueba de traducción inmediata integrada.


## Ampliación del traductor v5.9
- ADD/SUB/CMP inmediatos con opcodes 81/83, solo operandos registro y extensiones /0, /5 y /7.
- Las operaciones ADD/SUB de registro y acumulador ahora emiten instrucciones AArch64 que actualizan NZCV, para que JZ/JNZ puedan usar el resultado de esas operaciones.
- Se rechazan explícitamente los grupos inmediatos y operandos de memoria todavía no soportados.


## Corrección de validación JIT v5.9
- En ABI distintas de AArch64, la autoprueba JIT devuelve falso y el informe indica `NO EJECUTADO`; ya no simula un éxito.
- En ARM64, la prueba JIT sigue siendo obligatoria para que el bloque de autopruebas se marque como correcto.


## Traductor ARM64 v5.9
- AND de registro actualiza Z/N mediante ANDS.
- OR y XOR de registro actualizan Z/N mediante TST posterior al resultado.
- INC/DEC usan ADDS/SUBS inmediato para actualizar NZCV, haciendo fiables los saltos JZ/JNZ posteriores.
- Se mantienen fuera del subconjunto instrucciones de memoria y condiciones x86 no implementadas.
