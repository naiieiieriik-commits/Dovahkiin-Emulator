package com.dovahkiin.emulator
import android.app.Activity
import android.app.ActivityManager
import android.os.Bundle
import android.os.Debug
import android.os.Process
import android.os.SystemClock
import android.view.Choreographer
import android.view.Gravity
import android.view.ViewGroup
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import java.util.Locale

class MainActivity: Activity(), Choreographer.FrameCallback {
 private external fun nativeSelfTest():String
 companion object{init{System.loadLibrary("dovahkiin")}}
 private lateinit var stats:TextView
 private var running=false
 private var frames=0
 private var lastFrameTime=0L
 private var lastCpuTime=0L
 private var lastStatsTime=0L

 override fun onCreate(savedInstanceState:Bundle?){
  super.onCreate(savedInstanceState)
  val layout=LinearLayout(this).apply{orientation=LinearLayout.VERTICAL;gravity=Gravity.TOP;setPadding(28,36,28,28)}
  val title=TextView(this).apply{text="Dovahkiin Emulator v2.0";textSize=24f}
  val sub=TextView(this).apply{text="Procesador x86-32, carga PE32, memoria huésped y diagnóstico del dispositivo";textSize=16f;setPadding(0,12,0,16)}
  stats=TextView(this).apply{textSize=17f;setPadding(0,8,0,20);text="FPS: calculando...\nRAM: calculando...\nCPU: calculando..."}
  val button=Button(this).apply{text="Ejecutar pruebas x86"}
  val result=TextView(this).apply{textSize=16f;setPadding(0,20,0,0);text="Pruebas del procesador x86-32 y del espacio de memoria virtual huésped."}
  button.setOnClickListener{button.isEnabled=false;result.text=try{nativeSelfTest()}catch(e:Exception){"Error en prueba nativa"};button.isEnabled=true}
  layout.addView(title);layout.addView(sub);layout.addView(stats)
  layout.addView(button,LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT,ViewGroup.LayoutParams.WRAP_CONTENT))
  layout.addView(result)
  setContentView(ScrollView(this).apply{addView(layout)})
 }
 override fun onResume(){super.onResume();startMonitor()}
 override fun onPause(){stopMonitor();super.onPause()}
 private fun startMonitor(){
  if(running)return
  running=true
  frames=0
  lastFrameTime=SystemClock.elapsedRealtime()
  lastStatsTime=lastFrameTime
  lastCpuTime=Process.getElapsedCpuTime()
  Choreographer.getInstance().postFrameCallback(this)
 }
 private fun stopMonitor(){
  running=false
  Choreographer.getInstance().removeFrameCallback(this)
 }
 override fun doFrame(frameTimeNanos:Long){
  if(!running)return
  frames++
  val now=SystemClock.elapsedRealtime()
  val elapsed=now-lastStatsTime
  if(elapsed>=1000L){
   val fps=frames*1000.0/elapsed.toDouble()
   val cpuNow=Process.getElapsedCpuTime()
   val cpuDelta=(cpuNow-lastCpuTime).coerceAtLeast(0L)
   val cpuPercent=cpuDelta*100.0/elapsed.toDouble()
   val am=getSystemService(ACTIVITY_SERVICE) as ActivityManager
   val mi=ActivityManager.MemoryInfo()
   am.getMemoryInfo(mi)
   val processRam=Debug.getPss()/1024.0
   val totalRam=mi.totalMem/1048576.0
   val usedRam=(mi.totalMem-mi.availMem)/1048576.0
   stats.text=String.format(Locale.US,
    "FPS de la interfaz: %.1f\nRAM de la app (PSS): %.1f MB\nRAM del dispositivo: %.0f / %.0f MB\nCPU de la app: %.1f%% de un núcleo",
    fps,processRam,usedRam,totalRam,cpuPercent)
   frames=0
   lastStatsTime=now
   lastCpuTime=cpuNow
  }
  Choreographer.getInstance().postFrameCallback(this)
 }
}
