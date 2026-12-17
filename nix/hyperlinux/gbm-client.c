/* GBM the way a browser uses it: a GBM device on the render node, a LINEAR
 * buffer exported as a dma-buf, imported into surfaceless EGL as an
 * EGLImage, cleared by the GPU through a framebuffer, then read back through
 * gbm_bo_map. Stock libgbm, libglvnd and Mesa pick their backends and
 * drivers themselves.
 *
 * hl-gbm-client
 * Prints HL_GBM_PASS and exits 0 when all 64x64 pixels hold the clear colour. */
#include <EGL/egl.h>
#include <EGL/eglext.h>
#include <GLES2/gl2.h>
#include <GLES2/gl2ext.h>
#include <assert.h>
#include <fcntl.h>
#include <gbm.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

enum { SIZE = 64 };

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    int fd = open("/dev/dri/renderD128", O_RDWR | O_CLOEXEC);
    assert(fd >= 0);
    struct gbm_device *gbm = gbm_create_device(fd);
    assert(gbm);
    printf("gbm backend %s\n", gbm_device_get_backend_name(gbm));
    /* The modifier list a compositor's dma-buf feedback offers (ours: LINEAR)
     * first, then plain flags, as dma-buf clients commonly fall back. */
    const uint64_t modifiers[] = { 0 /* DRM_FORMAT_MOD_LINEAR */ };
    struct gbm_bo *bo = gbm_bo_create_with_modifiers2(gbm, SIZE, SIZE, GBM_FORMAT_ARGB8888, modifiers, 1,
                                                      GBM_BO_USE_RENDERING);
    printf("allocation with modifiers: %s\n", bo ? "ok" : "refused");
    if (!bo) {
        bo = gbm_bo_create(gbm, SIZE, SIZE, GBM_FORMAT_ARGB8888, GBM_BO_USE_RENDERING | GBM_BO_USE_LINEAR);
        printf("allocation with flags: %s\n", bo ? "ok" : "refused");
    }
    assert(bo);
    int dmabuf = gbm_bo_get_fd(bo);
    assert(dmabuf >= 0);
    uint32_t stride = gbm_bo_get_stride(bo);
    printf("bo %ux%u stride %u modifier 0x%llx\n", gbm_bo_get_width(bo), gbm_bo_get_height(bo), stride,
           (unsigned long long)gbm_bo_get_modifier(bo));

    /* This Mesa builds the Wayland EGL platform only; surfaceless is always
     * there, and unlike Wayland it has no automatic Zink retry, so it also
     * shows that /etc/drirc selected the driver. */
    EGLDisplay egl = eglGetPlatformDisplay(EGL_PLATFORM_SURFACELESS_MESA, EGL_DEFAULT_DISPLAY, NULL);
    assert(egl != EGL_NO_DISPLAY);
    EGLint major, minor;
    assert(eglInitialize(egl, &major, &minor));
    assert(eglBindAPI(EGL_OPENGL_ES_API));
    EGLint context_attributes[] = { EGL_CONTEXT_CLIENT_VERSION, 2, EGL_NONE };
    EGLContext context = eglCreateContext(egl, EGL_NO_CONFIG_KHR, EGL_NO_CONTEXT, context_attributes);
    assert(context != EGL_NO_CONTEXT);
    assert(eglMakeCurrent(egl, EGL_NO_SURFACE, EGL_NO_SURFACE, context));
    printf("EGL %d.%d surfaceless, renderer %s\n", major, minor, (const char *)glGetString(GL_RENDERER));

    /* The buffer's explicit modifier, as dma-buf consumers pass it. */
    uint64_t modifier = gbm_bo_get_modifier(bo);
    EGLAttrib image_attributes[] = {
        EGL_WIDTH, SIZE, EGL_HEIGHT, SIZE, EGL_LINUX_DRM_FOURCC_EXT, GBM_FORMAT_ARGB8888,
        EGL_DMA_BUF_PLANE0_FD_EXT, dmabuf, EGL_DMA_BUF_PLANE0_OFFSET_EXT, 0,
        EGL_DMA_BUF_PLANE0_PITCH_EXT, stride,
        EGL_DMA_BUF_PLANE0_MODIFIER_LO_EXT, (EGLAttrib)(modifier & 0xffffffff),
        EGL_DMA_BUF_PLANE0_MODIFIER_HI_EXT, (EGLAttrib)(modifier >> 32), EGL_NONE };
    EGLImage image = eglCreateImage(egl, EGL_NO_CONTEXT, EGL_LINUX_DMA_BUF_EXT, NULL, image_attributes);
    assert(image != EGL_NO_IMAGE);
    PFNGLEGLIMAGETARGETTEXTURE2DOESPROC target =
        (PFNGLEGLIMAGETARGETTEXTURE2DOESPROC)eglGetProcAddress("glEGLImageTargetTexture2DOES");
    assert(target);
    GLuint texture, framebuffer;
    glGenTextures(1, &texture);
    glBindTexture(GL_TEXTURE_2D, texture);
    target(GL_TEXTURE_2D, image);
    glGenFramebuffers(1, &framebuffer);
    glBindFramebuffer(GL_FRAMEBUFFER, framebuffer);
    glFramebufferTexture2D(GL_FRAMEBUFFER, GL_COLOR_ATTACHMENT0, GL_TEXTURE_2D, texture, 0);
    assert(glCheckFramebufferStatus(GL_FRAMEBUFFER) == GL_FRAMEBUFFER_COMPLETE);
    glViewport(0, 0, SIZE, SIZE);
    glClearColor(0.25f, 0.5f, 0.75f, 1.0f);
    glClear(GL_COLOR_BUFFER_BIT);
    glFinish();
    assert(glGetError() == GL_NO_ERROR);

    uint32_t map_stride = 0;
    void *map_data = NULL;
    const uint8_t *pixels = gbm_bo_map(bo, 0, 0, SIZE, SIZE, GBM_BO_TRANSFER_READ, &map_stride, &map_data);
    assert(pixels);
    /* ARGB8888 is B, G, R, A in memory. */
    const int expected[4] = { 191, 128, 64, 255 };
    for (unsigned y = 0; y < SIZE; y++)
        for (unsigned x = 0; x < SIZE; x++)
            for (unsigned c = 0; c < 4; c++)
                if (abs((int)pixels[y * map_stride + x * 4 + c] - expected[c]) > 2) {
                    fprintf(stderr, "pixel %u,%u channel %u is %u\n", x, y, c, pixels[y * map_stride + x * 4 + c]);
                    return 1;
                }
    gbm_bo_unmap(bo, map_data);
    glDeleteFramebuffers(1, &framebuffer);
    glDeleteTextures(1, &texture);
    assert(eglDestroyImage(egl, image));
    assert(eglMakeCurrent(egl, EGL_NO_SURFACE, EGL_NO_SURFACE, EGL_NO_CONTEXT));
    assert(eglDestroyContext(egl, context));
    assert(eglTerminate(egl));
    close(dmabuf);
    gbm_bo_destroy(bo);
    gbm_device_destroy(gbm);
    close(fd);
    puts("HL_GBM_PASS");
    return 0;
}
