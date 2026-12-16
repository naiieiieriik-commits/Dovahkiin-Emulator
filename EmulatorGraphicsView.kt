package com.dovahkiin.emulator

import android.content.Context
import android.opengl.GLES20
import android.opengl.GLSurfaceView
import android.opengl.Matrix
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.FloatBuffer
import javax.microedition.khronos.egl.EGLConfig
import javax.microedition.khronos.opengles.GL10

class EmulatorGraphicsView(context: Context) : GLSurfaceView(context) {
    private val cubeRenderer = CubeRenderer()
    @Volatile private var renderScale = 0.85f

    init {
        setEGLContextClientVersion(3)
        setRenderer(cubeRenderer)
        renderMode = RENDERMODE_CONTINUOUSLY
        preserveEGLContextOnPause = true
    }
    fun setQualityPreset(name: String) {
        renderScale = when (name) { "Alto" -> 1.0f; "Normal" -> 0.85f; else -> 0.65f }
        post { applySurfaceScale() }
    }

    fun setPerformanceListener(listener: (Float, Float) -> Unit) {
        queueEvent { cubeRenderer.performanceListener = listener }
    }

    fun setGpuInfoListener(listener: (String) -> Unit) {
        queueEvent {
            cubeRenderer.gpuInfoListener = listener
            cubeRenderer.gpuInfoText?.let { listener(it) }
        }
    }

    private fun applySurfaceScale() {
        if (width <= 0 || height <= 0) return
        val bufferWidth = (width * renderScale).toInt().coerceAtLeast(1)
        val bufferHeight = (height * renderScale).toInt().coerceAtLeast(1)
        holder.setFixedSize(bufferWidth, bufferHeight)
    }

    override fun onSizeChanged(w: Int, h: Int, oldw: Int, oldh: Int) {
        super.onSizeChanged(w, h, oldw, oldh)
        post { applySurfaceScale() }
    }

    private class CubeRenderer : GLSurfaceView.Renderer {
        @Volatile var rotationStep = 0.7f
        @Volatile var performanceListener: ((Float, Float) -> Unit)? = null
        @Volatile var gpuInfoListener: ((String) -> Unit)? = null
        @Volatile var gpuInfoText: String? = null
        private var sampleStartNs = 0L
        private var sampleFrames = 0
        private var program = 0
        private var positionHandle = 0
        private var colorHandle = 0
        private var matrixHandle = 0
        private lateinit var vertices: FloatBuffer
        private lateinit var colors: FloatBuffer
        private val projection = FloatArray(16)
        private val view = FloatArray(16)
        private val model = FloatArray(16)
        private val viewModel = FloatArray(16)
        private val mvp = FloatArray(16)
        private var angle = 0f

        override fun onSurfaceCreated(gl: GL10?, config: EGLConfig?) {
            GLES20.glClearColor(0.035f, 0.055f, 0.09f, 1f)
            val vendor = GLES20.glGetString(GLES20.GL_VENDOR) ?: "No disponible"
            val renderer = GLES20.glGetString(GLES20.GL_RENDERER) ?: "No disponible"
            val version = GLES20.glGetString(GLES20.GL_VERSION) ?: "No disponible"
            val maxTexture = IntArray(1)
            val maxAttribs = IntArray(1)
            val maxUnits = IntArray(1)
            GLES20.glGetIntegerv(GLES20.GL_MAX_TEXTURE_SIZE, maxTexture, 0)
            GLES20.glGetIntegerv(GLES20.GL_MAX_VERTEX_ATTRIBS, maxAttribs, 0)
            GLES20.glGetIntegerv(GLES20.GL_MAX_COMBINED_TEXTURE_IMAGE_UNITS, maxUnits, 0)
            gpuInfoText = "GPU: $renderer\nFabricante: $vendor\nOpenGL ES: $version\nTextura máxima: ${maxTexture[0]} px\nAtributos de vértice: ${maxAttribs[0]}\nUnidades de textura: ${maxUnits[0]}\nETC2: disponible por OpenGL ES 3.0"
            gpuInfoListener?.invoke(gpuInfoText!!)
            GLES20.glEnable(GLES20.GL_DEPTH_TEST)
            val vertexShader = compileShader(GLES20.GL_VERTEX_SHADER,
                "attribute vec3 aPosition; attribute vec3 aColor; uniform mat4 uMVP; varying vec3 vColor; void main(){ gl_Position=uMVP*vec4(aPosition,1.0); vColor=aColor; }")
            val fragmentShader = compileShader(GLES20.GL_FRAGMENT_SHADER,
                "precision mediump float; varying vec3 vColor; void main(){ gl_FragColor=vec4(vColor,1.0); }")
            program = GLES20.glCreateProgram()
            GLES20.glAttachShader(program, vertexShader)
            GLES20.glAttachShader(program, fragmentShader)
            GLES20.glLinkProgram(program)
            val linked = IntArray(1)
            GLES20.glGetProgramiv(program, GLES20.GL_LINK_STATUS, linked, 0)
            if (linked[0] == 0) throw IllegalStateException("No se pudo enlazar el shader GLES")
            positionHandle = GLES20.glGetAttribLocation(program, "aPosition")
            colorHandle = GLES20.glGetAttribLocation(program, "aColor")
            matrixHandle = GLES20.glGetUniformLocation(program, "uMVP")
            vertices = floatBuffer(cubeVertices())
            colors = floatBuffer(cubeColors())
        }

        override fun onSurfaceChanged(gl: GL10?, width: Int, height: Int) {
            GLES20.glViewport(0, 0, width, height)
            val ratio = width.toFloat() / height.coerceAtLeast(1)
            Matrix.frustumM(projection, 0, -ratio, ratio, -1f, 1f, 2f, 10f)
            Matrix.setLookAtM(view, 0, 0f, 0f, 5f, 0f, 0f, 0f, 0f, 1f, 0f)
        }

        override fun onDrawFrame(gl: GL10?) {
            val frameStartNs = System.nanoTime()
            GLES20.glClear(GLES20.GL_COLOR_BUFFER_BIT or GLES20.GL_DEPTH_BUFFER_BIT)
            GLES20.glUseProgram(program)
            Matrix.setIdentityM(model, 0)
            Matrix.rotateM(model, 0, angle, 1f, 1f, 0.35f)
            Matrix.multiplyMM(viewModel, 0, view, 0, model, 0)
            Matrix.multiplyMM(mvp, 0, projection, 0, viewModel, 0)
            GLES20.glUniformMatrix4fv(matrixHandle, 1, false, mvp, 0)
            vertices.position(0)
            GLES20.glEnableVertexAttribArray(positionHandle)
            GLES20.glVertexAttribPointer(positionHandle, 3, GLES20.GL_FLOAT, false, 0, vertices)
            colors.position(0)
            GLES20.glEnableVertexAttribArray(colorHandle)
            GLES20.glVertexAttribPointer(colorHandle, 3, GLES20.GL_FLOAT, false, 0, colors)
            GLES20.glDrawArrays(GLES20.GL_TRIANGLES, 0, 36)
            GLES20.glDisableVertexAttribArray(positionHandle)
            GLES20.glDisableVertexAttribArray(colorHandle)
            angle = (angle + rotationStep) % 360f
            sampleFrames++
            if (sampleStartNs == 0L) sampleStartNs = frameStartNs
            val elapsedNs = frameStartNs - sampleStartNs
            if (elapsedNs >= 1_000_000_000L) {
                val fps = sampleFrames * 1_000_000_000f / elapsedNs.toFloat()
                val frameMs = elapsedNs / 1_000_000f / sampleFrames.coerceAtLeast(1)
                performanceListener?.invoke(fps, frameMs)
                sampleFrames = 0
                sampleStartNs = frameStartNs
            }
        }

        private fun compileShader(type: Int, source: String): Int {
            val shader = GLES20.glCreateShader(type)
            GLES20.glShaderSource(shader, source)
            GLES20.glCompileShader(shader)
            val status = IntArray(1)
            GLES20.glGetShaderiv(shader, GLES20.GL_COMPILE_STATUS, status, 0)
            if (status[0] == 0) throw IllegalStateException("Error compilando shader GLES")
            return shader
        }

        private fun floatBuffer(values: FloatArray): FloatBuffer =
            ByteBuffer.allocateDirect(values.size * 4).order(ByteOrder.nativeOrder()).asFloatBuffer().apply {
                put(values)
                position(0)
            }

        private fun cubeVertices(): FloatArray {
            val faces = arrayOf(
                arrayOf(floatArrayOf(-1f,-1f,1f), floatArrayOf(1f,-1f,1f), floatArrayOf(1f,1f,1f), floatArrayOf(-1f,1f,1f)),
                arrayOf(floatArrayOf(1f,-1f,-1f), floatArrayOf(-1f,-1f,-1f), floatArrayOf(-1f,1f,-1f), floatArrayOf(1f,1f,-1f)),
                arrayOf(floatArrayOf(-1f,-1f,-1f), floatArrayOf(-1f,-1f,1f), floatArrayOf(-1f,1f,1f), floatArrayOf(-1f,1f,-1f)),
                arrayOf(floatArrayOf(1f,-1f,1f), floatArrayOf(1f,-1f,-1f), floatArrayOf(1f,1f,-1f), floatArrayOf(1f,1f,1f)),
                arrayOf(floatArrayOf(-1f,1f,1f), floatArrayOf(1f,1f,1f), floatArrayOf(1f,1f,-1f), floatArrayOf(-1f,1f,-1f)),
                arrayOf(floatArrayOf(-1f,-1f,-1f), floatArrayOf(1f,-1f,-1f), floatArrayOf(1f,-1f,1f), floatArrayOf(-1f,-1f,1f))
            )
            val order = intArrayOf(0,1,2,0,2,3)
            val out = FloatArray(108)
            var at = 0
            for (face in faces) for (index in order) for (component in face[index]) out[at++] = component
            return out
        }

        private fun cubeColors(): FloatArray {
            val palette = arrayOf(
                floatArrayOf(0.2f,0.75f,1f), floatArrayOf(0.15f,0.45f,0.95f),
                floatArrayOf(0.25f,0.85f,0.55f), floatArrayOf(0.95f,0.55f,0.2f),
                floatArrayOf(0.75f,0.35f,0.9f), floatArrayOf(0.95f,0.8f,0.25f)
            )
            val out = FloatArray(108)
            var at = 0
            for (face in palette) repeat(6) { for (v in face) out[at++] = v }
            return out
        }
    }
}
