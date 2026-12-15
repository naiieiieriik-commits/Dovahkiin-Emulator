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
 val title=TextView(this).apply{text="Dovahkiin Emulator v1.5";textSize=24f}
 val sub=TextView(this).apply{text="Procesador x86-32, carga PE32 y traducción segura de direcciones virtuales PE32";textSize=16f;setPadding(0,12,0,20)}
 val button=Button(this).apply{text="Ejecutar pruebas x86"}
 val result=TextView(this).apply{textSize=16f;setPadding(0,20,0,0);text="Comprueba el análisis PE32, el mapeo virtual y la traducción entre RVA y direcciones virtuales PE32."}
 button.setOnClickListener{button.isEnabled=false;result.text=try{nativeSelfTest()}catch(e:Exception){"Error en prueba nativa"};button.isEnabled=true}
 layout.addView(title);layout.addView(sub);layout.addView(button,LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT,ViewGroup.LayoutParams.WRAP_CONTENT));layout.addView(result)
 setContentView(ScrollView(this).apply{addView(layout)})
 }}
