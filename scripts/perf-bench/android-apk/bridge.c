#define APK_BUILD
#include "../vk_microbench.c"
#include <jni.h>

JNIEXPORT jstring JNICALL Java_org_waycompose_perf_Bench_runVk(JNIEnv *env, jclass cls,
                                                               jstring name, jint w, jint h) {
    (void)cls;
    const char *test = (*env)->GetStringUTFChars(env, name, NULL);
    char width[16], height[16], json[2048] = {0};
    snprintf(width, sizeof width, "%d", w);
    snprintf(height, sizeof height, "%d", h);
    char *args[] = {"bench", "--test", (char *)test, "--width", width, "--height", height};
    FILE *stream = fmemopen(json, sizeof json, "w");
    if (!stream || setjmp(on_error)) {
        if (stream) fclose(stream);
        (*env)->ReleaseStringUTFChars(env, name, test);
        (*env)->ThrowNew(env, (*env)->FindClass(env, "java/lang/IllegalStateException"),
                         stream ? diagnostic : "Cannot allocate result stream");
        return NULL;
    }
    benchmark(COUNT(args), args, stream);
    fclose(stream);
    (*env)->ReleaseStringUTFChars(env, name, test);
    return (*env)->NewStringUTF(env, json);
}
