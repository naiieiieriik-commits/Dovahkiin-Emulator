package com.dovahkiin.emulator

import android.app.Activity
import android.os.Bundle
import android.view.Gravity
import android.widget.LinearLayout
import android.widget.TextView

class MainActivity : Activity() {
    private external fun nativeSelfTest(): String

    companion object {
        init { System.loadLibrary("dovahkiin") }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val layout = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER
            setPadding(28, 28, 28, 28)
        }
        val title = TextView(this).apply {
            text = "Dovahkiin Emulator v0.6"
            textSize = 24f
        }
        val result = TextView(this).apply {
            textSize = 16f
            text = try { nativeSelfTest() } catch (e: Exception) {
                "Error en prueba nativa: ${e.message}"
            }
        }
        layout.addView(title)
        layout.addView(result)
        setContentView(layout)
    }
}
