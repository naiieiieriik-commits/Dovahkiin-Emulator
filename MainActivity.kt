package com.dovahkiin.emulator
import android.app.Activity
import android.os.Bundle
import android.view.Gravity
import android.view.ViewGroup
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
class MainActivity: Activity(){
 private external fun nativeSelfTest():String
 companion object{init{System.loadLibrary("dovahkiin")}}
 override fun onCreate(savedInstanceState:Bundle?){super.onCreate(savedInstanceState)
 val layout=LinearLayout(this).apply{orientation=LinearLayout.VERTICAL;gravity=Gravity.TOP;setPadding(28,36,28,28)}
 val title=TextView(this).apply{text="Dovahkiin Emulator v1.9";textSize=24f}
 val sub=TextView(this).apply{text="Procesador x86-32, carga PE32 y ejecución x86-32 conectada a memoria virtual huésped y datos de 8 bits y pila huésped";textSize=16f;setPadding(0,12,0,20)}
 val button=Button(this).apply{text="Ejecutar pruebas x86"}
 val result=TextView(this).apply{textSize=16f;setPadding(0,20,0,0);text="Comprueba la ejecución de código PE32 desde su dirección virtual real, memoria huésped, límites de acceso y movimientos de datos de 8 bits."}
 button.setOnClickListener{button.isEnabled=false;result.text=try{nativeSelfTest()}catch(e:Exception){"Error en prueba nativa"};button.isEnabled=true}
 layout.addView(title);layout.addView(sub);layout.addView(button,LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT,ViewGroup.LayoutParams.WRAP_CONTENT));layout.addView(result)
 setContentView(ScrollView(this).apply{addView(layout)})
 }}
