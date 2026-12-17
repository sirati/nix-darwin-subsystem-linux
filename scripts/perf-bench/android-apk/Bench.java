package org.waycompose.perf;

import android.app.Activity;
import android.opengl.GLSurfaceView;
import android.os.Bundle;
import android.util.Log;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Collections;
import javax.microedition.khronos.egl.EGLConfig;
import javax.microedition.khronos.opengles.GL10;
import org.json.JSONObject;
import static android.opengl.GLES30.*;

public final class Bench extends Activity implements GLSurfaceView.Renderer {
    private static native String runVk(String test, int width, int height);
    private String test, id;
    private int width, height;
    private boolean started;

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        test = getIntent().getStringExtra("test");
        id = getIntent().getStringExtra("run_id");
        width = getIntent().getIntExtra("width", 1280);
        height = getIntent().getIntExtra("height", 720);
        if (test == null || width < 1 || height < 1 || width > 16384 || height > 16384) {
            finish();
            return;
        }
        if (test.startsWith("vk-")) {
            new Thread(() -> {
                try {
                    System.loadLibrary("wcperf");
                    report(new JSONObject(runVk(test, width, height)));
                } catch (Throwable ex) { failure(ex); }
            }).start();
        } else {
            GLSurfaceView surface = new GLSurfaceView(this);
            surface.setEGLContextClientVersion(3);
            surface.getHolder().setFixedSize(width, height);
            surface.setRenderer(this);
            surface.setRenderMode(GLSurfaceView.RENDERMODE_WHEN_DIRTY);
            setContentView(surface);
        }
    }

    private void report(JSONObject result) {
        try {
            result.put("test", test).put("run_id", id);
            Log.i("WCPerfBench", result.toString());
        } catch (Exception ex) { Log.e("WCPerfBench", ex.toString()); }
    }

    private void failure(Throwable ex) {
        try { report(new JSONObject().put("status","error").put("error", ex.toString())); }
        catch (Exception ignored) { Log.e("WCPerfBench", ex.toString()); }
    }

    public void onSurfaceCreated(GL10 gl, EGLConfig config) {}
    public void onSurfaceChanged(GL10 gl, int w, int h) {
        if (started || w != width || h != height) return;
        started = true;
        glViewport(0,0,w,h);
        try { measure(); } catch (Throwable ex) { failure(ex); }
    }
    public void onDrawFrame(GL10 gl) {}

    private int shader(int type, String src) {
        int shader = glCreateShader(type);
        glShaderSource(shader, "#version 300 es\nprecision highp float;\n" + src);
        glCompileShader(shader);
        int[] ok = new int[1];
        glGetShaderiv(shader, GL_COMPILE_STATUS, ok, 0);
        if (ok[0] == 0) throw new IllegalStateException(glGetShaderInfoLog(shader));
        return shader;
    }

    private void measure() throws Exception {
        boolean upload = test.equals("gles-tex-upload");
        boolean draw = test.equals("gles-draw-batch");
        if (!upload && !draw && !test.equals("gles-frag-alu")) throw new IllegalArgumentException(test);
        ByteBuffer data = null;
        if (upload) {
            data = ByteBuffer.allocateDirect(1024*1024*4);
            int[] texture = new int[1];
            glGenTextures(1,texture,0);
            glBindTexture(GL_TEXTURE_2D,texture[0]);
            glTexStorage2D(GL_TEXTURE_2D,1,GL_RGBA8,1024,1024);
        } else {
            int p = glCreateProgram();
            glAttachShader(p,shader(GL_VERTEX_SHADER,
                "void main(){vec2 v=vec2(gl_VertexID==1,gl_VertexID==2);" +
                (draw ? "v=(v+vec2(gl_InstanceID%64,gl_InstanceID/64))/64.0;" : "v*=2.0;") +
                "gl_Position=vec4(2.0*v-1.0,0,1);}"));
            glAttachShader(p,shader(GL_FRAGMENT_SHADER,
                "out vec4 c; void main(){vec2 v=gl_FragCoord.xy*.001;" +
                (draw ? "" : "for(int i=0;i<96;i++)v=sin(v.yx*1.17+v+0.1);") +
                "c=vec4(v,0.5,1.0);}"));
            glLinkProgram(p);
            int[] ok = new int[1];
            glGetProgramiv(p, GL_LINK_STATUS, ok, 0);
            if (ok[0] == 0) throw new IllegalStateException(glGetProgramInfoLog(p));
            glUseProgram(p);
        }
        ArrayList<Double> samples = new ArrayList<>();
        long end = 0;
        for (int i=-5; i<0 || System.nanoTime()<end || samples.isEmpty(); i++) {
            long start = System.nanoTime();
            if (i==0) end = start + 2200000000L;
            if (upload) {
                data.put(0,(byte)i);
                glTexSubImage2D(GL_TEXTURE_2D,0,0,0,1024,1024,GL_RGBA,GL_UNSIGNED_BYTE,data);
            } else if (draw) {
                for (int j=0;j<32;j++) glDrawArraysInstanced(GL_TRIANGLES,0,3,4096);
            } else glDrawArrays(GL_TRIANGLES,0,3);
            glFinish();
            double elapsed = (System.nanoTime()-start)/1e6;
            if (glGetError()!=GL_NO_ERROR) throw new IllegalStateException("GLES error");
            if (i>=0) samples.add(elapsed);
        }
        Collections.sort(samples);
        int n = samples.size();
        double ms = (samples.get(n/2)+samples.get((n-1)/2))/2;
        double work = upload ? 4194304e-9 : draw ? 32*4096 : width*height/1e6;
        report(new JSONObject().put("renderer",glGetString(GL_RENDERER)).put("vendor",glGetString(GL_VENDOR))
            .put("status","pass").put("metric","throughput").put("render_width",width).put("render_height",height)
            .put("unit",upload?"GB/s":draw?"triangles/s":"MPix/s").put("median_ms",ms)
            .put("p95_ms",samples.get((95*n-1)/100)).put("samples",n).put("throughput",work*1000/ms));
    }
}
