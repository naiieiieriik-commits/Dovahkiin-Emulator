package com.dovahkiin.emulator

import android.content.Context
import android.graphics.Color
import android.view.Surface
import android.view.SurfaceHolder
import android.view.SurfaceView
import android.os.Handler
import android.os.Looper

/**
 * Real Vulkan presentation test. The native renderer owns the Vulkan instance,
 * Android surface, swapchain and presentation queue for this Surface lifecycle.
 */
class VulkanSurfaceView(context: Context) : SurfaceView(context), SurfaceHolder.Callback {
    private val handler = Handler(Looper.getMainLooper())
    private var active = false
    private var nativeReady = false
    var statusListener: ((String) -> Unit)? = null

    init {
        setBackgroundColor(Color.rgb(8, 14, 24))
        holder.addCallback(this)
    }

    override fun surfaceCreated(holder: SurfaceHolder) {
        active = true
        Thread {
            val result = try { nativeInitVulkan(holder.surface) }
            catch (e: Exception) { "Vulkan Android: error al iniciar: ${e.message ?: "desconocido"}" }
            post {
                nativeReady = result.startsWith("VULKAN_PRESENT_READY")
                statusListener?.invoke(result.removePrefix("VULKAN_PRESENT_READY").trim())
                if (nativeReady) handler.post(frameTask)
            }
        }.start()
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
        handler.removeCallbacks(frameTask)
        Thread { nativeDestroyVulkan() }.start()
    }

    private val frameTask = object : Runnable {
        override fun run() {
            if (!active || !nativeReady) return
            val result = try { nativeRenderVulkanFrame() } catch (e: Exception) { "Vulkan frame: ${e.message ?: "error"}" }
            if (!result.isNullOrBlank() && result != "OK") statusListener?.invoke(result)
            handler.postDelayed(this, 16L)
        }
    }

    private external fun nativeInitVulkan(surface: Surface): String
    private external fun nativeRenderVulkanFrame(): String
    private external fun nativeDestroyVulkan()
}
