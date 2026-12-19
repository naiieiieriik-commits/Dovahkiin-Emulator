# Dovahkiin Emulator — ruta de compatibilidad gráfica para Oblivion

## Decisión técnica

El objetivo inmediato es ejecutar **Oblivion clásico de Windows x86 de 32 bits** en Android ARM64. No se deben copiar DLL de Direct3D al directorio del juego esperando que funcionen: el proceso huésped es x86 y el sistema anfitrión es ARM64. Una DLL Windows x86 no se convierte en código ARM por estar dentro del APK.

Tampoco se puede conectar DXVK directamente al intérprete actual. DXVK implementa interfaces D3D sobre Vulkan, pero necesita un entorno de ejecución Windows compatible (normalmente Wine) y una ruta de ejecución x86 coherente. El proyecto todavía no tiene ese entorno completo.

## Orden de implementación obligatorio

1. **Proceso Windows persistente**
   - Separar la ejecución del EXE del hilo de interfaz Android.
   - Mantener CPU, memoria huésped, módulos y handles vivos durante toda la sesión.
   - Implementar parada, reanudación y cierre ordenado.
   - Evitar tratar la llamada al entry point como si fuera una sesión completa del juego.

2. **Win32 de ventana y mensajes**
   - Registrar clases y crear una ventana huésped asociada a la superficie Android.
   - Implementar cola de mensajes y las operaciones de lectura/espera/despacho.
   - Traducir ciclo de vida, tamaño, foco y cierre de Android a eventos Win32.
   - Entregar teclado, ratón y mando a la misma cola y al estado de entrada.

3. **ABI COM de Direct3D 9**
   - Implementar Direct3DCreate9 y los objetos COM con vtables en memoria huésped x86.
   - Respetar QueryInterface, AddRef, Release y el orden exacto de métodos de cada interfaz.
   - Comenzar por IDirect3D9 y IDirect3DDevice9; después recursos, buffers, texturas, shaders y estados.
   - Las direcciones de funciones en vtables deben ser trampolines reconocidos por el intérprete; nunca punteros ARM expuestos al código x86.

4. **Backend Vulkan anfitrión**
   - Reutilizar el dispositivo/superficie Vulkan Android existente.
   - Convertir estados, formatos, recursos y comandos D3D9 a recursos y comandos Vulkan.
   - Mantener sincronización, presentación, pérdida/restauración de dispositivo y límites de memoria.
   - d3d9_vk_formats.h es solo una base de conversión de formatos; por sí solo no implementa D3D9.

5. **Audio y entrada**
   - Añadir las rutas Win32/DirectInput/DirectSound requeridas por el juego, conectadas al mismo proceso persistente.
   - Priorizar compatibilidad funcional antes de optimizar rendimiento.

## Condiciones para declarar un hito

- **D3D9 ABI:** una prueba huésped x86 llama a Direct3DCreate9, consulta capacidades y libera correctamente los objetos.
- **Dispositivo:** una prueba crea una ventana, un dispositivo D3D9 y presenta un fotograma real por Vulkan.
- **Recursos:** pruebas separadas de vertex/index buffers, texturas, render targets y shaders.
- **Oblivion:** el EXE y sus DLL superan el análisis de imports; luego arranca hasta menú y se valida entrada, audio y renderizado en el dispositivo Android.

## Estado conocido al iniciar esta ruta

- Existe un cargador PE32, intérprete x86 y mapeo de dependencias.
- Existe una superficie/presentación Vulkan Android de prueba.
- Existe una conversión inicial de formatos D3D9.
- Los imports de d3d9.dll todavía se representan mediante stubs provisionales. No existe todavía IDirect3D9 ni IDirect3DDevice9 funcional.
- La ejecución del EXE todavía no constituye un proceso Windows persistente completo.

**Regla:** no marcar una API como implementada por reconocer su nombre o devolver un stub. Solo cuenta cuando la ABI, los argumentos, memoria, ciclo de vida y comportamiento han sido probados.
