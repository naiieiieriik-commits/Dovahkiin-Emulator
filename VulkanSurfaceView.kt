package com.dovahkiin.emulator

import android.content.Context
import android.graphics.Color
import android.view.Surface
import android.view.SurfaceHolder
import android.view.SurfaceView
import android.os.Handler
import android.os.Looper
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicLong

/**
 * Superficie de presentación Vulkan. Las operaciones de creación y destrucción
 * se serializan para que un callback tardío no reactive una superficie antigua.
 */
class VulkanSurfaceView(context: Context) : SurfaceView(context), SurfaceHolder.Callback {
    private val handler = Handler(Looper.getMainLooper())
    private val lifecycleExecutor = Executors.newSingleThreadExecutor()
    private val generation = AtomicLong(0L)
    @Volatile private var active = false
    @Volatile private var nativeReady = false
    var statusListener: ((String) -> Unit)? = null

    init {
        setBackgroundColor(Color.rgb(8, 14, 24))
        holder.addCallback(this)
    }

    override fun surfaceCreated(holder: SurfaceHolder) {
        active = true
        nativeReady = false
        val request = generation.incrementAndGet()
        val surface = holder.surface
        lifecycleExecutor.execute {
            val result = try { nativeInitVulkan(surface) }
            catch (e: Exception) { "Vulkan Android: error al iniciar: ${e.message ?: "desconocido"}" }
            post {
                if (generation.get() != request || !active) return@post
                nativeReady = result.startsWith("VULKAN_PRESENT_READY")
                statusListener?.invoke(result.removePrefix("VULKAN_PRESENT_READY").trim())
                if (nativeReady) handler.post(frameTask)
            }
        }
    }

    override fun surfaceChanged(holder: SurfaceHolder, format: Int, width: Int, height: Int) {
        if (width > 0 && height > 0 && nativeReady) {
            handler.removeCallbacks(frameTask)
            handler.post(frameTask)
        }
    }

    override fun surfaceDestroyed(holder: SurfaceHolder) {
        active = false
        nativeReady = false
        generation.incrementAndGet()
        handler.removeCallbacks(frameTask)
        lifecycleExecutor.execute { nativeDestroyVulkan() }
    }

    private val frameTask = object : Runnable {
        override fun run() {
            if (!active || !nativeReady) return
            val result = try { nativeRenderVulkanFrame() } catch (e: Exception) { "Vulkan frame: ${e.message ?: "error"}" }
            if (!result.isNullOrBlank() && result != "OK") {
                // Stop a failing frame loop; continuing after OUT_OF_DATE or a submit error
                // can repeatedly hit a stale swapchain or an unsignaled fence.
                nativeReady = false
                statusListener?.invoke("$result\nPresentación detenida para evitar errores repetidos. Recrea la superficie al cambiar de pantalla.")
                return
            }
            if (active && nativeReady) handler.postDelayed(this, 16L)
        }
    }

    private external fun nativeInitVulkan(surface: Surface): String
    private external fun nativeRenderVulkanFrame(): String
    private external fun nativeDestroyVulkan()
}
