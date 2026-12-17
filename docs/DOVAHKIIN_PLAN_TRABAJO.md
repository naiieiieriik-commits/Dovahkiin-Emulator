# Dovahkiin Emulator — Plan de trabajo oficial

Fecha de referencia: 17 de diciembre de 2026  
Baseline funcional: v8.7 corregida  
Commit de referencia: `fc38e33d31a807a5d7238184633239908909d94d`

## Principio rector

Cada etapa responde a una pregunta: ¿qué le falta al emulador para que el Oblivion.exe real avance un paso más? No se declara una etapa superada por tener código escrito: exige evidencia y criterio de aceptación comprobado en el Honor 50. No se declara compatibilidad sin prueba real.

## Estado inicial conocido

La batería x86-32 recibida el 17-12-2026 reporta todas las pruebas listadas como CORRECTAS, incluida «Línea de comandos y módulos Kernel32». Esto valida únicamente las pruebas incluidas; el propio informe advierte que el JIT está limitado a bloques de prueba y todavía no ejecuta Windows ni Oblivion.

El ISO seleccionado contiene setup.exe y setup-1.bin a setup-12.bin. El lector ISO puede inventariar y examinar entradas y firmas, pero NO existe todavía un extractor completo Inno Setup ni se ha obtenido Oblivion.exe.

## Etapa 0 — Preparación (bloqueante)

- [ ] 0.1 Congelar v8.7 en Git mediante etiqueta `v8.7-baseline`.
  - Criterio: etiqueta visible apuntando al commit exacto de baseline.
- [ ] 0.2 Crear copia del ISO fuera del dispositivo y verificarla por hash.
  - Criterio: copia externa y hash coincidente. Requiere acción del usuario; no afirmar completado sin evidencia.
- [x] 0.3 Incorporar plantilla de registro de fallos al repositorio.
  - Criterio: archivo `docs/TEST_LOG_TEMPLATE.md`.
- [x] 0.4 Verificar instalación, arranque y batería de pruebas de v8.7 en Honor 50.
  - Evidencia: el usuario reportó la batería completa como CORRECTA el 17-12-2026.
  - Nota: conservar la captura o informe del dispositivo junto al registro de pruebas.

La creación de la etiqueta debe hacerse desde GitHub o Git con permisos de escritura de refs; si la integración disponible no expone esa operación, queda pendiente y no se simula mediante un archivo.

## Etapa 1 — Identificación y extractor Inno Setup

### 1A. Identificación (no escribir extractor antes de cerrar esta fase)

- [ ] 1.1 Identificar la versión exacta de Inno Setup en setup.exe mediante strings, recursos y datos del loader.
- [ ] 1.2 Confirmar el formato real de setup-N.bin para esa versión, con estructura observada de cabecera, tabla/chunks y offsets.
- [ ] 1.3 Confirmar algoritmo de compresión por chunk con evidencia.
- [ ] 1.4 Determinar si el payload contiene un segundo empaquetado (por ejemplo BSA/CAB) y documentarlo.

Regla: no implementar el extractor hasta cerrar 1.1–1.4 con evidencia verificable. No asumir que todos los BIN comparten formato ni concatenarlos a ciegas.

### 1B. Implementación (solo tras identificación)

- [ ] 1.5 Parser de cabecera/setup y tabla de archivos; producir nombres y tamaños.
- [ ] 1.6 Parser de chunks y offsets/tamaños.
- [ ] 1.7 Descompresión por chunk con streaming; verificar tamaño y CRC cuando exista.
- [ ] 1.8 Escritura por bloques a Android SAF, sin cargar el paquete completo en RAM. Meta: archivo >100 MB y pico de RAM <200 MB.
- [ ] 1.9 Bloquear rutas maliciosas: `..`, rutas absolutas, `: `, NUL y separadores peligrosos.
- [ ] 1.10 Verificar integridad por archivo y reportar corrupción.
- [ ] 1.11 Extraer árbol completo y comparar inventario con el instalador.
- [ ] 1.12 Documentar rutas exactas de Oblivion.exe y DLL.

Cierre de etapa: Oblivion.exe real extraído por el emulador, con tamaño y hash registrados.

## Etapa 2 — Análisis estático del ejecutable real

- [ ] 2.1 Ficha PE32: entry point, secciones, subsistema y arquitectura.
- [ ] 2.2 Lista completa de importaciones DLL/función.
- [ ] 2.3 Veredicto DRM: SafeDisc, SecuROM, Steam/GOG u otro/ninguno. Si hay DRM de disco, detenerse y decidir el origen de una versión legítima sin ese DRM; no implementar bypass.
- [ ] 2.4 Detectar empaquetador/protección (UPX, Themida u otros).
- [ ] 2.5 Detectar TLS y documentar callbacks/datos.
- [ ] 2.6 Analizar OblivionLauncher.exe y DLL del juego.
- [ ] 2.7 Comparar APIs requeridas con implementaciones existentes y priorizar faltantes.
- [ ] 2.8 Documentar carga dinámica visible mediante LoadLibrary/GetProcAddress.

Salida: lista priorizada de APIs faltantes y veredicto DRM. No pasar a Etapa 3 sin este punto de decisión.

## Etapa 3 — Arranque de proceso real

- [ ] 3.1 Cargar Oblivion.exe real con PE32 loader y resolver entry point.
- [ ] 3.2 Construir PEB/TEB del proceso real, FS:[0x18]/FS:[0x30] y LDR.
- [ ] 3.3 Resolver todos los imports a implementación o stub explícito, nunca null silencioso.
- [ ] 3.4 Implementar CreateThread, TLS básico (TlsAlloc/Set/Get) y WaitForSingleObject; probar ciclo de vida de thread huésped.
- [ ] 3.5 SEH mínimo con manejo de excepción huésped seguro.
- [ ] 3.6 Ejecutar entry point con intérprete x86; JIT no es requisito.
- [ ] 3.7 Registrar primer bloqueo: instrucción, API o acceso de memoria, con dirección y contexto.

Cierre: entry point real alcanzado y primer bloqueo diagnosticado sin crash mudo.

## Etapa 4 — Compatibilidad guiada por el binario

- [ ] 4.1 Implementar APIs faltantes en orden de aparición.
- [ ] 4.2 Añadir instrucciones x86 que el binario realmente use; test nuevo y regresión completa.
- [ ] 4.3 Completar CRT/MSVCRT requerido: _initterm, security cookie, excepciones, stdio y locale según evidencia.
- [ ] 4.4 Integrar GetModuleHandleA, LoadLibraryA y GetProcAddress con cargador modular real.
- [ ] 4.5 Añadir QueryPerformanceCounter, GetSystemInfo y GlobalMemoryStatus según demanda.
- [ ] 4.6 Mantener bitácora de punto de parada por iteración.

Cierre: llegar a WinMain o función inmediatamente anterior a crear ventana.

## Etapa 5 — Ventana y gráficos

- [ ] 5.1 USER32 mínimo: RegisterClassEx, CreateWindowEx, ShowWindow, GetMessage/DispatchMessage, WndProc y PeekMessage.
- [ ] 5.2 Direct3DCreate9 y objeto D3D9 huésped.
- [ ] 5.3 IDirect3D9::CreateDevice y swapchain asociados a SurfaceView/ANativeWindow.
- [ ] 5.4 Hito triángulo: Clear, BeginScene/EndScene y Present.
- [ ] 5.5 Textura 2D.
- [ ] 5.6 Render targets, state blocks y shaders SM2.0 básicos.
- [ ] 5.7 Funciones D3DX9 realmente importadas/usadas.

Cierre: primer frame visible presentado por el juego. La traducción inicial de formatos D3D9 a Vulkan existente no equivale a D3D9 funcional completo.

## Etapa 6 — Audio, entrada y periféricos

- [ ] 6.1 DirectSound/XAudio mínimo o stub según demanda real.
- [ ] 6.2 Teclado/ratón virtual táctil.
- [ ] 6.3 Mando Bluetooth/USB mediante InputDevice Android.
- [ ] 6.4 Foco de ventana, pausa y reanudación Android.

Cierre: menú principal con entrada funcional.

## Etapa 7 — Rendimiento y estabilidad

- [ ] 7.1 Perfilar CPU intérprete/JIT y GPU en Snapdragon 778G.
- [ ] 7.2 Optimizar JIT para instrucciones calientes con mejora FPS medida.
- [ ] 7.3 Memoria huésped y prueba sin OOM con 8 GB físicos.
- [ ] 7.4 Sesión prolongada sin crash.

Cierre: juego estable y jugable en Honor 50.

## Hitos ejecutivos

- H1: Oblivion.exe extraído con hash.
- H2: imports y veredicto DRM documentados.
- H3: entry point real ejecutado y primer fallo diagnosticado.
- H4: WinMain.
- H5: primer frame.
- H6: menú con input.
- H7: sesión jugable estable.

## Reglas operativas

1. Mantener el objetivo x86-32; x86-64 es posterior.
2. No declarar compatibilidad sin evidencia en dispositivo.
3. No ejecutar setup.exe como si fuera el juego.
4. Investigar formatos antes de implementar.
5. No usar stubs/pruebas simuladas como evidencia de compatibilidad real.
6. Agrupar avances antes de compilar APK.
7. Verificar GitHub Actions antes de pedir instalación.
8. El usuario prueba en Honor 50; dar instrucciones concretas.
9. Mantener originales y backups.
10. El intérprete correcto y el diagnóstico del binario mandan; JIT avanzado es optimización posterior.
11. D3D9 completo no bloquea el hito de arranque de proceso.
12. No avanzar de etapa sin cumplir su criterio de aceptación.

## Riesgos y mitigación

- DRM de disco: detenerse en Etapa 2 y decidir sobre versión legítima sin DRM; no crear bypass.
- Formato Inno distinto: identificación obligatoria antes de programar.
- JIT incompleto: usar intérprete para el arranque.
- D3D9 complejo: comenzar por el hito triángulo.
- Threads/SEH: incorporarlos explícitamente en Etapa 3.
- ISO de ~10 GB y RAM de 8 GB: streaming obligatorio, nunca cargar todo en RAM.
