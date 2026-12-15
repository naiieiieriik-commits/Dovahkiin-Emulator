# Dovahkiin Emulator v0.6 — paquete de compilación en la nube

Este repositorio contiene una reconstrucción mínima del proyecto v0.6 y un workflow de GitHub Actions para intentar generar un APK Android.

## Compilar
El workflow se ejecuta al hacer push a `main` o manualmente desde la pestaña Actions. El APK se publica como Artifact llamado `dovahkiin-emulator-v0.6-debug`.

## Estado y límites
- El proyecto incluye un intérprete educativo x86-32 con un conjunto pequeño de instrucciones.
- El APK NO ejecuta Windows ni Oblivion.
- No incluye traductor x86-32 a ARM64, cargador PE, Win32, DirectX, audio ni compatibilidad de juegos.
- El workflow y el proyecto aún deben pasar una compilación real en GitHub Actions; no se afirma que ya compilen.
- Este ZIP es una reconstrucción de la base v0.6 descrita en la conversación, no una recuperación binaria del ZIP anterior.
