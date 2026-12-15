package com.dovahkiin.emulator
import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.app.ActivityManager
import android.os.Bundle
import android.os.Debug
import android.os.Process
import android.os.SystemClock
import android.view.Choreographer
import android.view.Gravity
import android.view.ViewGroup
import android.widget.ArrayAdapter
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.Spinner
import android.widget.TextView
import android.widget.Toast
import java.util.Locale

class MainActivity: Activity(), Choreographer.FrameCallback {
 private external fun nativeSelfTest():String
 companion object{init{System.loadLibrary("dovahkiin")}
  private const val PREFS="dovahkiin_graphics"
  private const val QUALITY="quality"
  private const val DISPLAY_HZ="display_hz"}
 private lateinit var stats:TextView
 private lateinit var qualityInfo:TextView
 private lateinit var displayInfo:TextView
 private var selectedDisplayHz=0
 private var running=false
 private var frames=0
 private var lastCpuTime=0L
 private var lastStatsTime=0L

 private data class QualityPreset(val name:String,val renderScale:Float,val textureScale:Float,val targetFps:Int,val effects:Boolean)
 private val presets=listOf(
  QualityPreset("Alto",1.0f,1.0f,60,true),
  QualityPreset("Normal",0.85f,0.75f,45,true),
  QualityPreset("Bajo",0.65f,0.5f,30,false)
 )
 override fun onCreate(savedInstanceState:Bundle?){
  super.onCreate(savedInstanceState)
  val layout=LinearLayout(this).apply{orientation=LinearLayout.VERTICAL;gravity=Gravity.TOP;setPadding(28,36,28,28)}
  val title=TextView(this).apply{text="Dovahkiin Emulator v4.7";textSize=24f}
  val sub=TextView(this).apply{text="Núcleo x86-32 · PE32 · API Kernel32 · Heap · entorno · archivos · diagnóstico";textSize=16f;setPadding(0,12,0,16)}
  val qualityTitle=TextView(this).apply{text="Calidad gráfica";textSize=19f}
  val qualitySpinner=Spinner(this)
  qualitySpinner.adapter=ArrayAdapter(this,android.R.layout.simple_spinner_dropdown_item,presets.map{it.name})
  val saved= getSharedPreferences(PREFS,MODE_PRIVATE).getString(QUALITY,"Normal") ?: "Normal"
  val initial=presets.indexOfFirst{it.name==saved}.let{if(it<0)1 else it}
  qualitySpinner.setSelection(initial)
  qualityInfo=TextView(this).apply{textSize=14f;setPadding(0,8,0,18)}
  fun updateQuality(index:Int){
   val p=presets[index.coerceIn(presets.indices)]
   qualityInfo.text=String.format(Locale.US,
    "%s · Escala de renderizado %.0f%% · Texturas %.0f%% · Objetivo %d FPS · Efectos %s",
    p.name,p.renderScale*100,p.textureScale*100,p.targetFps,if(p.effects)"activados" else "reducidos")
   getSharedPreferences(PREFS,MODE_PRIVATE).edit().putString(QUALITY,p.name).apply()
  }
  updateQuality(initial)
  qualitySpinner.onItemSelectedListener=object:android.widget.AdapterView.OnItemSelectedListener{
   override fun onNothingSelected(parent:android.widget.AdapterView<*>?){}
   override fun onItemSelected(parent:android.widget.AdapterView<*>?,view:android.view.View?,position:Int,id:Long){updateQuality(position)}
  }
  val qualityNote=TextView(this).apply{text="La selección queda guardada. Los ajustes se aplicarán al renderizador cuando esté integrado; todavía no cambian los gráficos de juegos.";textSize=13f;setPadding(0,0,0,18)}
  val displayTitle=TextView(this).apply{text="Frecuencia de pantalla";textSize=19f}
  val displaySpinner=Spinner(this)
  val supportedHz=windowManager.defaultDisplay.supportedModes
   .filter{it.physicalWidth==windowManager.defaultDisplay.mode.physicalWidth && it.physicalHeight==windowManager.defaultDisplay.mode.physicalHeight}
   .map{it.refreshRate.toInt()}.filter{it>=50}.distinct().sorted()
  val displayChoices=listOf("Automático")+supportedHz.map{"${it} Hz"}
  displaySpinner.adapter=ArrayAdapter(this,android.R.layout.simple_spinner_dropdown_item,displayChoices)
  val savedHz=getSharedPreferences(PREFS,MODE_PRIVATE).getInt(DISPLAY_HZ,0)
  val savedIndex=if(savedHz==0)0 else displayChoices.indexOf("${savedHz} Hz").let{if(it<0)0 else it}
  displaySpinner.setSelection(savedIndex)
  selectedDisplayHz=if(savedIndex==0)0 else supportedHz.getOrElse(savedIndex-1){0}
  displayInfo=TextView(this).apply{textSize=14f;setPadding(0,8,0,18)}
  fun applyDisplayChoice(index:Int){
   val hz=if(index==0)0 else supportedHz.getOrElse(index-1){0}
   selectedDisplayHz=hz
   getSharedPreferences(PREFS,MODE_PRIVATE).edit().putInt(DISPLAY_HZ,hz).apply()
   val current=windowManager.defaultDisplay
   val target=if(hz==0)null else current.supportedModes
    .filter{it.physicalWidth==current.mode.physicalWidth && it.physicalHeight==current.mode.physicalHeight}
    .minByOrNull{kotlin.math.abs(it.refreshRate-hz.toFloat())}
   val params=window.attributes
   params.preferredDisplayModeId=target?.modeId ?: 0
   window.attributes=params
   val actual=current.refreshRate
   displayInfo.text=if(hz==0)String.format(Locale.US,"Automático · pantalla detectada: %.0f Hz",actual)
    else String.format(Locale.US,"Solicitado: %d Hz · pantalla actual: %.0f Hz",hz,actual)
  }
  displaySpinner.onItemSelectedListener=object:android.widget.AdapterView.OnItemSelectedListener{
   override fun onNothingSelected(parent:android.widget.AdapterView<*>?){}
   override fun onItemSelected(parent:android.widget.AdapterView<*>?,view:android.view.View?,position:Int,id:Long){applyDisplayChoice(position)}
  }
  val displayNote=TextView(this).apply{text="Solo aparecen frecuencias compatibles con la resolución actual del teléfono. Hz de pantalla y FPS del emulador son valores diferentes.";textSize=13f;setPadding(0,0,0,20)}
  stats=TextView(this).apply{textSize=17f;setPadding(0,8,0,20);text="FPS: calculando...\nRAM: calculando...\nCPU: calculando..."}
  val button=Button(this).apply{text="Ejecutar pruebas x86"}
  val result=TextView(this).apply{textSize=16f;setPadding(0,20,0,0);setTextIsSelectable(true);text="Pruebas del procesador x86-32 y del espacio de memoria virtual huésped."}
  button.setOnClickListener{button.isEnabled=false;result.text=try{nativeSelfTest()}catch(e:Exception){"Error en prueba nativa: "+(e.message ?: "desconocido")};button.isEnabled=true}
  val copyButton=Button(this).apply{
   text="Copiar resultado"
   setOnClickListener{
    val clipboard=getSystemService(CLIPBOARD_SERVICE) as ClipboardManager
    clipboard.setPrimaryClip(ClipData.newPlainText("Resultado de pruebas x86-32",result.text))
    Toast.makeText(this@MainActivity,"Resultado copiado",Toast.LENGTH_SHORT).show()
   }
  }
  layout.addView(title);layout.addView(sub);layout.addView(qualityTitle)
  layout.addView(qualitySpinner,LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT,ViewGroup.LayoutParams.WRAP_CONTENT))
  layout.addView(qualityInfo);layout.addView(qualityNote);layout.addView(displayTitle);layout.addView(displaySpinner,LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT,ViewGroup.LayoutParams.WRAP_CONTENT));layout.addView(displayInfo);layout.addView(displayNote);layout.addView(stats)
  layout.addView(button,LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT,ViewGroup.LayoutParams.WRAP_CONTENT))
  layout.addView(copyButton,LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT,ViewGroup.LayoutParams.WRAP_CONTENT))
  layout.addView(result)
  setContentView(ScrollView(this).apply{addView(layout)})
 }
 override fun onResume(){super.onResume();startMonitor()}
 override fun onPause(){stopMonitor();super.onPause()}
 private fun startMonitor(){
  if(running)return
  running=true;frames=0
  lastStatsTime=SystemClock.elapsedRealtime()
  lastCpuTime=Process.getElapsedCpuTime()
  Choreographer.getInstance().postFrameCallback(this)
 }
 private fun stopMonitor(){running=false;Choreographer.getInstance().removeFrameCallback(this)}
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
   val mi=ActivityManager.MemoryInfo();am.getMemoryInfo(mi)
   val processRam=Debug.getPss()/1024.0
   val totalRam=mi.totalMem/1048576.0
   val usedRam=(mi.totalMem-mi.availMem)/1048576.0
   stats.text=String.format(Locale.US,
    "FPS de la interfaz: %.1f\nRAM de la app (PSS): %.1f MB\nRAM del dispositivo: %.0f / %.0f MB\nCPU de la app: %.1f%% de un núcleo",
    fps,processRam,usedRam,totalRam,cpuPercent)
   frames=0;lastStatsTime=now;lastCpuTime=cpuNow
  }
  Choreographer.getInstance().postFrameCallback(this)
 }
}
