# Dovahkiin Emulator v6.0

Proyecto Android experimental para construir un entorno propio de compatibilidad con ejecutables Windows x86 de 32 bits. El objetivo de referencia es The Elder Scrolls IV: Oblivion clásico.

## Estado de v6.0
- Núcleo intérprete x86-32 con subconjunto de instrucciones, registros, flags, pila y memoria huésped aislada.
- Lector y mapeador PE32 con validación de secciones, punto de entrada, reubicaciones e importaciones.
- Nuevo selector Android de archivos para elegir EXE/DLL desde el almacenamiento mediante el selector del sistema.
- Nuevo análisis real del archivo elegido: arquitectura, ImageBase, punto de entrada, secciones, DLL y símbolos importados; separa las APIs reconocidas por el catálogo de dependencias pendientes.
- Sistema de archivos virtual aislado y catálogo inicial de APIs Kernel32/KernelBase.
- Traductor x86-32 a AArch64 y JIT experimental restringido a bloques de prueba.
- Demostración gráfica OpenGL ES 2.0, monitor de FPS/RAM/CPU, controles de calidad y frecuencia de pantalla, audio de prueba y detección básica de mando.

## Cómo usar el análisis
1. Abre Dovahkiin Emulator.
2. Pulsa **Seleccionar archivo EXE / DLL**.
3. Selecciona un ejecutable Windows x86-32 (por ejemplo, Oblivion.exe si ya está extraído).
4. Lee el informe de arquitectura, DLL y funciones importadas.

El análisis no ejecuta el EXE: identifica con precisión qué dependencias faltan para decidir qué capa implementar después.

## Limitaciones actuales
- Todavía no se ejecuta un juego comercial completo.
- Las APIs Windows son simuladas y parciales; DLL como User32, Advapi32, MSVCRT, D3D9, DInput8, DSOUND y otras no están implementadas como entornos funcionales.
- No existe renderizador Direct3D 9 ni traducción completa de DirectX a OpenGL/Vulkan.
- El JIT no ejecuta PE arbitrarios; solo bloques de prueba generados por el traductor.
- El sistema de archivos huésped todavía no está conectado a una carpeta de juego elegida por el usuario.
- Los FPS actuales corresponden a la interfaz y a la demo OpenGL, no a un juego Windows.

**No considerar Oblivion ejecutable** hasta que el EXE real pase el análisis, sus DLL se resuelvan, el punto de entrada pueda ejecutarse y se complete la capa gráfica/audio/entrada necesaria.
