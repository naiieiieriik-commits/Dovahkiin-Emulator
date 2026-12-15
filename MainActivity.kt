package com.dovahkiin.emulator

import android.app.Activity
import android.os.Bundle
import android.view.Gravity
import android.view.ViewGroup
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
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
            gravity = Gravity.TOP
            setPadding(28, 36, 28, 28)
        }

        val title = TextView(this).apply {
            text = "Dovahkiin Emulator v0.7"
            textSize = 24f
        }
        val subtitle = TextView(this).apply {
            text = "Diagnóstico del núcleo x86-32"
            textSize = 16f
            setPadding(0, 12, 0, 20)
        }
        val runButton = Button(this).apply {
            text = "Ejecutar pruebas x86"
        }
        val result = TextView(this).apply {
            textSize = 16f
            setPadding(0, 20, 0, 0)
            text = "Pulsa el botón para comprobar registros, memoria y pila."
        }

        runButton.setOnClickListener {
            runButton.isEnabled = false
            result.text = try {
                nativeSelfTest()
            } catch (e: Exception) {
                "Error en prueba nativa: ${e.message}"
            }
            runButton.isEnabled = true
        }

        layout.addView(title)
        layout.addView(subtitle)
        layout.addView(runButton, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
        ))
        layout.addView(result)
        val scroll = ScrollView(this).apply { addView(layout) }
        setContentView(scroll)
    }
}
