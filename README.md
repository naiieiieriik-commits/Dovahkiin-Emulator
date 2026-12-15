# Dovahkiin Emulator v5.0

Proyecto Android experimental para construir, por etapas, un entorno propio de compatibilidad con ejecutables Windows x86 de 32 bits.

## Estado de v5.0

- Intérprete x86-32 con subconjunto de instrucciones, registros, flags, pila y memoria huésped aislada.
- Lector y mapeador PE32, reubicaciones e importaciones de un catálogo inicial de APIs Windows simuladas.
- Espacio de direcciones huésped y sistema de archivos virtual aislado.
- Primer traductor de bloques x86-32 a palabras de máquina AArch64. Actualmente cubre un subconjunto muy pequeño (MOV registro/inmediato, ADD/SUB EAX inmediato reducido, XOR EAX,EAX, NOP y HLT). Genera y verifica instrucciones; todavía NO reserva memoria ejecutable ni ejecuta bloques JIT.
- Superficie de demostración 3D con OpenGL ES 2.0 para comprobar la GPU Android.
- Prueba de tono mediante AudioTrack y lectura inicial de ejes/botones de mandos Bluetooth o USB.
- Monitor de FPS de interfaz, RAM y CPU de la aplicación.

## Compilar

GitHub Actions compila el APK debug en cada push a `main` o mediante ejecución manual del workflow.

## Limitaciones importantes

- La demostración OpenGL es un cubo de prueba, no un renderizador DirectX ni un motor de juegos.
- El tono de AudioTrack no es audio de Windows ni de los juegos.
- La lectura del mando todavía no traduce las entradas a DirectInput/XInput huésped.
- Las APIs Windows están simuladas y son incompletas; el sistema de archivos huésped sigue aislado.
- No hay todavía JIT ejecutable, Windows completo, DirectX, DirectInput, DirectSound, ni compatibilidad con Oblivion.
- El contador mostrado mide FPS de la interfaz Android, no FPS de un juego.

El objetivo sigue siendo Oblivion clásico, pero no se debe considerar ejecutable hasta superar pruebas reales de carga y compatibilidad.
