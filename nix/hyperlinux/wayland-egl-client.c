/* A plain libwayland + EGL/GLES toplevel. Stock Mesa decides how its frames
 * reach the compositor; this program only draws a known 2x2 grid:
 * top-left red, top-right green, bottom-left blue (scissored clears) and a
 * bottom-right quad drawn by a fragment shader in (64,128,191).
 *
 * hl-wayland-egl-client APP_ID SECONDS
 * Prints HL_WAYLAND_EGL_FIRST_FRAME after the first swap and exits 0 after
 * presenting for SECONDS. */
#include <EGL/egl.h>
#include <EGL/eglext.h>
#include <GLES2/gl2.h>
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <wayland-client.h>
#include <wayland-egl.h>
#include "xdg-shell-client-protocol.h"

enum { WIDTH = 128, HEIGHT = 96 };
static struct wl_compositor *compositor;
static struct xdg_wm_base *wm_base;
static int configured, closed;

static void ping(void *data, struct xdg_wm_base *base, uint32_t serial) {
    (void)data; xdg_wm_base_pong(base, serial);
}
static const struct xdg_wm_base_listener wm_base_listener = { .ping = ping };
static void global(void *data, struct wl_registry *registry, uint32_t name, const char *interface, uint32_t version) {
    (void)data;
    if (!strcmp(interface, wl_compositor_interface.name))
        compositor = wl_registry_bind(registry, name, &wl_compositor_interface, version < 4 ? version : 4);
    else if (!strcmp(interface, xdg_wm_base_interface.name)) {
        wm_base = wl_registry_bind(registry, name, &xdg_wm_base_interface, 1);
        xdg_wm_base_add_listener(wm_base, &wm_base_listener, NULL);
    }
}
static void global_remove(void *data, struct wl_registry *registry, uint32_t name) {
    (void)data; (void)registry; (void)name;
}
static const struct wl_registry_listener registry_listener = { .global = global, .global_remove = global_remove };
static void surface_configure(void *data, struct xdg_surface *surface, uint32_t serial) {
    (void)data; xdg_surface_ack_configure(surface, serial); configured = 1;
}
static const struct xdg_surface_listener surface_listener = { .configure = surface_configure };
static void toplevel_configure(void *data, struct xdg_toplevel *toplevel, int32_t w, int32_t h, struct wl_array *states) {
    (void)data; (void)toplevel; (void)w; (void)h; (void)states;
}
static void toplevel_close(void *data, struct xdg_toplevel *toplevel) {
    (void)data; (void)toplevel; closed = 1;
}
/* Bound at version 1: configure_bounds and wm_capabilities are never sent. */
static const struct xdg_toplevel_listener toplevel_listener = { .configure = toplevel_configure, .close = toplevel_close };

static GLuint shader(GLenum kind, const char *source) {
    GLuint result = glCreateShader(kind); assert(result);
    glShaderSource(result, 1, &source, NULL); glCompileShader(result);
    GLint ok = 0; glGetShaderiv(result, GL_COMPILE_STATUS, &ok); assert(ok);
    return result;
}
static double now(void) {
    struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}

int main(int argc, char **argv) {
    if (argc != 3) { fprintf(stderr, "usage: %s APP_ID SECONDS\n", argv[0]); return 2; }
    double seconds = atof(argv[2]);
    struct wl_display *display = wl_display_connect(NULL); assert(display);
    struct wl_registry *registry = wl_display_get_registry(display);
    wl_registry_add_listener(registry, &registry_listener, NULL);
    wl_display_roundtrip(display);
    assert(compositor && wm_base);
    struct wl_surface *surface = wl_compositor_create_surface(compositor);
    struct xdg_surface *xdg = xdg_wm_base_get_xdg_surface(wm_base, surface);
    xdg_surface_add_listener(xdg, &surface_listener, NULL);
    struct xdg_toplevel *toplevel = xdg_surface_get_toplevel(xdg);
    xdg_toplevel_add_listener(toplevel, &toplevel_listener, NULL);
    xdg_toplevel_set_app_id(toplevel, argv[1]);
    xdg_toplevel_set_title(toplevel, argv[1]);
    wl_surface_commit(surface);
    while (!configured) assert(wl_display_dispatch(display) >= 0);

    EGLDisplay egl = eglGetPlatformDisplay(EGL_PLATFORM_WAYLAND_KHR, display, NULL);
    assert(egl != EGL_NO_DISPLAY);
    EGLint major, minor; assert(eglInitialize(egl, &major, &minor));
    assert(eglBindAPI(EGL_OPENGL_ES_API));
    EGLint attributes[] = { EGL_SURFACE_TYPE, EGL_WINDOW_BIT, EGL_RENDERABLE_TYPE, EGL_OPENGL_ES2_BIT,
        EGL_RED_SIZE, 8, EGL_GREEN_SIZE, 8, EGL_BLUE_SIZE, 8, EGL_ALPHA_SIZE, 0, EGL_NONE };
    EGLConfig config; EGLint count;
    assert(eglChooseConfig(egl, attributes, &config, 1, &count) && count == 1);
    EGLint context_attributes[] = { EGL_CONTEXT_CLIENT_VERSION, 2, EGL_NONE };
    EGLContext context = eglCreateContext(egl, config, EGL_NO_CONTEXT, context_attributes);
    assert(context != EGL_NO_CONTEXT);
    struct wl_egl_window *native = wl_egl_window_create(surface, WIDTH, HEIGHT); assert(native);
    EGLSurface window = eglCreatePlatformWindowSurface(egl, config, native, NULL);
    assert(window != EGL_NO_SURFACE);
    assert(eglMakeCurrent(egl, window, window, context));
    const char *renderer = (const char *)glGetString(GL_RENDERER); assert(renderer);
    printf("EGL %d.%d on Wayland, renderer %s\n", major, minor, renderer);
    fflush(stdout);

    GLuint program = glCreateProgram(); assert(program);
    glAttachShader(program, shader(GL_VERTEX_SHADER,
        "attribute vec2 position; void main(){gl_Position=vec4(position,0.0,1.0);}"));
    glAttachShader(program, shader(GL_FRAGMENT_SHADER,
        "precision mediump float; void main(){gl_FragColor=vec4(0.25,0.5,0.75,1.0);}"));
    glBindAttribLocation(program, 0, "position"); glLinkProgram(program);
    GLint linked; glGetProgramiv(program, GL_LINK_STATUS, &linked); assert(linked);
    /* The bottom-right quadrant in clip space. */
    const GLfloat quad[] = { 0, -1, 1, -1, 0, 0, 1, -1, 1, 0, 0, 0 };

    double start = now();
    for (unsigned frame = 0; !closed; frame++) {
        glViewport(0, 0, WIDTH, HEIGHT);
        glEnable(GL_SCISSOR_TEST);
        /* GL's origin is the bottom-left corner of the presented image. */
        const struct { int x, y; float r, g, b; } quadrants[] = {
            { 0, HEIGHT / 2, 1, 0, 0 }, { WIDTH / 2, HEIGHT / 2, 0, 1, 0 }, { 0, 0, 0, 0, 1 } };
        for (unsigned i = 0; i < 3; i++) {
            glScissor(quadrants[i].x, quadrants[i].y, WIDTH / 2, HEIGHT / 2);
            glClearColor(quadrants[i].r, quadrants[i].g, quadrants[i].b, 1);
            glClear(GL_COLOR_BUFFER_BIT);
        }
        glDisable(GL_SCISSOR_TEST);
        glUseProgram(program);
        glVertexAttribPointer(0, 2, GL_FLOAT, GL_FALSE, 0, quad); glEnableVertexAttribArray(0);
        glDrawArrays(GL_TRIANGLES, 0, 6);
        assert(glGetError() == GL_NO_ERROR);
        assert(eglSwapBuffers(egl, window));
        if (frame == 0) { puts("HL_WAYLAND_EGL_FIRST_FRAME"); fflush(stdout); }
        if (now() - start > seconds) break;
    }
    assert(eglMakeCurrent(egl, EGL_NO_SURFACE, EGL_NO_SURFACE, EGL_NO_CONTEXT));
    assert(eglDestroySurface(egl, window)); assert(eglDestroyContext(egl, context));
    wl_egl_window_destroy(native); assert(eglTerminate(egl));
    xdg_toplevel_destroy(toplevel); xdg_surface_destroy(xdg); wl_surface_destroy(surface);
    wl_display_disconnect(display);
    puts("HL_WAYLAND_EGL_DONE");
    return 0;
}
