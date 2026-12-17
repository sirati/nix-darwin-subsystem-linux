/* A plain libwayland + Vulkan WSI toplevel. Whatever ICD the loader picks
 * presents its swapchain; this program only clears a known 2x2 grid:
 * top-left red, top-right green, bottom-left blue, bottom-right (64,128,191).
 *
 * hl-wayland-vulkan-client APP_ID SECONDS
 * Prints HL_WAYLAND_VULKAN_FIRST_FRAME after the first present and exits 0
 * after presenting for SECONDS. */
#define VK_USE_PLATFORM_WAYLAND_KHR
#include <vulkan/vulkan.h>
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <wayland-client.h>
#include "xdg-shell-client-protocol.h"

enum { WIDTH = 128, HEIGHT = 96, MAX_IMAGES = 8 };
#define CHECK(call) do { VkResult r_ = (call); if (r_ != VK_SUCCESS) { \
    fprintf(stderr, "%s:%d %s = %d\n", __FILE__, __LINE__, #call, r_); exit(1); } } while (0)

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

    const char *instance_extensions[] = { VK_KHR_SURFACE_EXTENSION_NAME, VK_KHR_WAYLAND_SURFACE_EXTENSION_NAME };
    VkApplicationInfo app = { .sType = VK_STRUCTURE_TYPE_APPLICATION_INFO, .apiVersion = VK_API_VERSION_1_1 };
    VkInstanceCreateInfo instance_info = { .sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO,
        .pApplicationInfo = &app, .enabledExtensionCount = 2, .ppEnabledExtensionNames = instance_extensions };
    VkInstance instance; CHECK(vkCreateInstance(&instance_info, NULL, &instance));
    VkWaylandSurfaceCreateInfoKHR surface_info = { .sType = VK_STRUCTURE_TYPE_WAYLAND_SURFACE_CREATE_INFO_KHR,
        .display = display, .surface = surface };
    VkSurfaceKHR vk_surface; CHECK(vkCreateWaylandSurfaceKHR(instance, &surface_info, NULL, &vk_surface));

    uint32_t gpu_count = 1; VkPhysicalDevice gpu;
    VkResult enumerated = vkEnumeratePhysicalDevices(instance, &gpu_count, &gpu);
    assert((enumerated == VK_SUCCESS || enumerated == VK_INCOMPLETE) && gpu_count == 1);
    VkPhysicalDeviceProperties properties; vkGetPhysicalDeviceProperties(gpu, &properties);
    printf("Vulkan device %s\n", properties.deviceName); fflush(stdout);
    uint32_t family_count = 0; vkGetPhysicalDeviceQueueFamilyProperties(gpu, &family_count, NULL);
    VkQueueFamilyProperties families[16]; assert(family_count && family_count <= 16);
    vkGetPhysicalDeviceQueueFamilyProperties(gpu, &family_count, families);
    uint32_t family = UINT32_MAX;
    for (uint32_t i = 0; i < family_count && family == UINT32_MAX; i++) {
        VkBool32 present = VK_FALSE;
        CHECK(vkGetPhysicalDeviceSurfaceSupportKHR(gpu, i, vk_surface, &present));
        if (present && (families[i].queueFlags & VK_QUEUE_GRAPHICS_BIT)) family = i;
    }
    assert(family != UINT32_MAX);
    float priority = 1;
    VkDeviceQueueCreateInfo queue_info = { .sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO,
        .queueFamilyIndex = family, .queueCount = 1, .pQueuePriorities = &priority };
    const char *device_extensions[] = { VK_KHR_SWAPCHAIN_EXTENSION_NAME };
    VkDeviceCreateInfo device_info = { .sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, .queueCreateInfoCount = 1,
        .pQueueCreateInfos = &queue_info, .enabledExtensionCount = 1, .ppEnabledExtensionNames = device_extensions };
    VkDevice device; CHECK(vkCreateDevice(gpu, &device_info, NULL, &device));
    VkQueue queue; vkGetDeviceQueue(device, family, 0, &queue);

    uint32_t format_count = 0;
    CHECK(vkGetPhysicalDeviceSurfaceFormatsKHR(gpu, vk_surface, &format_count, NULL));
    VkSurfaceFormatKHR formats[32]; assert(format_count && format_count <= 32);
    CHECK(vkGetPhysicalDeviceSurfaceFormatsKHR(gpu, vk_surface, &format_count, formats));
    VkSurfaceFormatKHR chosen = formats[0];
    for (uint32_t i = 0; i < format_count; i++)
        if (formats[i].format == VK_FORMAT_B8G8R8A8_UNORM) chosen = formats[i];
    assert(chosen.format == VK_FORMAT_B8G8R8A8_UNORM || chosen.format == VK_FORMAT_R8G8B8A8_UNORM);
    VkSurfaceCapabilitiesKHR caps; CHECK(vkGetPhysicalDeviceSurfaceCapabilitiesKHR(gpu, vk_surface, &caps));
    VkCompositeAlphaFlagBitsKHR alpha = (caps.supportedCompositeAlpha & VK_COMPOSITE_ALPHA_OPAQUE_BIT_KHR)
        ? VK_COMPOSITE_ALPHA_OPAQUE_BIT_KHR : VK_COMPOSITE_ALPHA_INHERIT_BIT_KHR;
    uint32_t want = caps.minImageCount + 1;
    if (caps.maxImageCount && want > caps.maxImageCount) want = caps.maxImageCount;
    VkSwapchainCreateInfoKHR swap_info = { .sType = VK_STRUCTURE_TYPE_SWAPCHAIN_CREATE_INFO_KHR,
        .surface = vk_surface, .minImageCount = want, .imageFormat = chosen.format,
        .imageColorSpace = chosen.colorSpace, .imageExtent = { WIDTH, HEIGHT }, .imageArrayLayers = 1,
        .imageUsage = VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT, .imageSharingMode = VK_SHARING_MODE_EXCLUSIVE,
        .preTransform = VK_SURFACE_TRANSFORM_IDENTITY_BIT_KHR, .compositeAlpha = alpha,
        .presentMode = VK_PRESENT_MODE_FIFO_KHR, .clipped = VK_TRUE };
    VkSwapchainKHR swapchain; CHECK(vkCreateSwapchainKHR(device, &swap_info, NULL, &swapchain));
    uint32_t image_count = 0; CHECK(vkGetSwapchainImagesKHR(device, swapchain, &image_count, NULL));
    assert(image_count && image_count <= MAX_IMAGES);
    VkImage images[MAX_IMAGES]; CHECK(vkGetSwapchainImagesKHR(device, swapchain, &image_count, images));

    VkAttachmentDescription attachment = { .format = chosen.format, .samples = VK_SAMPLE_COUNT_1_BIT,
        .loadOp = VK_ATTACHMENT_LOAD_OP_DONT_CARE, .storeOp = VK_ATTACHMENT_STORE_OP_STORE,
        .stencilLoadOp = VK_ATTACHMENT_LOAD_OP_DONT_CARE, .stencilStoreOp = VK_ATTACHMENT_STORE_OP_DONT_CARE,
        .initialLayout = VK_IMAGE_LAYOUT_UNDEFINED, .finalLayout = VK_IMAGE_LAYOUT_PRESENT_SRC_KHR };
    VkAttachmentReference reference = { 0, VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL };
    VkSubpassDescription subpass = { .pipelineBindPoint = VK_PIPELINE_BIND_POINT_GRAPHICS,
        .colorAttachmentCount = 1, .pColorAttachments = &reference };
    VkSubpassDependency dependency = { .srcSubpass = VK_SUBPASS_EXTERNAL, .dstSubpass = 0,
        .srcStageMask = VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT,
        .dstStageMask = VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT,
        .dstAccessMask = VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT };
    VkRenderPassCreateInfo pass_info = { .sType = VK_STRUCTURE_TYPE_RENDER_PASS_CREATE_INFO,
        .attachmentCount = 1, .pAttachments = &attachment, .subpassCount = 1, .pSubpasses = &subpass,
        .dependencyCount = 1, .pDependencies = &dependency };
    VkRenderPass pass; CHECK(vkCreateRenderPass(device, &pass_info, NULL, &pass));
    VkImageView views[MAX_IMAGES]; VkFramebuffer framebuffers[MAX_IMAGES];
    for (uint32_t i = 0; i < image_count; i++) {
        VkImageViewCreateInfo view_info = { .sType = VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO, .image = images[i],
            .viewType = VK_IMAGE_VIEW_TYPE_2D, .format = chosen.format,
            .subresourceRange = { VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1 } };
        CHECK(vkCreateImageView(device, &view_info, NULL, &views[i]));
        VkFramebufferCreateInfo fb_info = { .sType = VK_STRUCTURE_TYPE_FRAMEBUFFER_CREATE_INFO, .renderPass = pass,
            .attachmentCount = 1, .pAttachments = &views[i], .width = WIDTH, .height = HEIGHT, .layers = 1 };
        CHECK(vkCreateFramebuffer(device, &fb_info, NULL, &framebuffers[i]));
    }
    VkCommandPoolCreateInfo pool_info = { .sType = VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO,
        .flags = VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT, .queueFamilyIndex = family };
    VkCommandPool pool; CHECK(vkCreateCommandPool(device, &pool_info, NULL, &pool));
    VkCommandBufferAllocateInfo alloc_info = { .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO,
        .commandPool = pool, .level = VK_COMMAND_BUFFER_LEVEL_PRIMARY, .commandBufferCount = 1 };
    VkCommandBuffer commands; CHECK(vkAllocateCommandBuffers(device, &alloc_info, &commands));
    VkSemaphoreCreateInfo semaphore_info = { .sType = VK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO };
    VkSemaphore acquired, rendered;
    CHECK(vkCreateSemaphore(device, &semaphore_info, NULL, &acquired));
    CHECK(vkCreateSemaphore(device, &semaphore_info, NULL, &rendered));
    VkFenceCreateInfo fence_info = { .sType = VK_STRUCTURE_TYPE_FENCE_CREATE_INFO };
    VkFence done; CHECK(vkCreateFence(device, &fence_info, NULL, &done));

    /* Swapchain rows run top to bottom. */
    const struct { int32_t x, y; float rgba[4]; } quadrants[4] = {
        { 0, 0, { 1, 0, 0, 1 } }, { WIDTH / 2, 0, { 0, 1, 0, 1 } },
        { 0, HEIGHT / 2, { 0, 0, 1, 1 } }, { WIDTH / 2, HEIGHT / 2, { 64 / 255.0f, 128 / 255.0f, 191 / 255.0f, 1 } } };
    double start = now();
    for (unsigned frame = 0; !closed; frame++) {
        uint32_t index;
        CHECK(vkAcquireNextImageKHR(device, swapchain, UINT64_MAX, acquired, VK_NULL_HANDLE, &index));
        CHECK(vkResetCommandBuffer(commands, 0));
        VkCommandBufferBeginInfo begin = { .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO,
            .flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT };
        CHECK(vkBeginCommandBuffer(commands, &begin));
        VkRenderPassBeginInfo pass_begin = { .sType = VK_STRUCTURE_TYPE_RENDER_PASS_BEGIN_INFO, .renderPass = pass,
            .framebuffer = framebuffers[index], .renderArea = { { 0, 0 }, { WIDTH, HEIGHT } } };
        vkCmdBeginRenderPass(commands, &pass_begin, VK_SUBPASS_CONTENTS_INLINE);
        for (unsigned i = 0; i < 4; i++) {
            VkClearAttachment clear = { .aspectMask = VK_IMAGE_ASPECT_COLOR_BIT, .colorAttachment = 0 };
            memcpy(clear.clearValue.color.float32, quadrants[i].rgba, sizeof quadrants[i].rgba);
            VkClearRect rect = { { { quadrants[i].x, quadrants[i].y }, { WIDTH / 2, HEIGHT / 2 } }, 0, 1 };
            vkCmdClearAttachments(commands, 1, &clear, 1, &rect);
        }
        vkCmdEndRenderPass(commands);
        CHECK(vkEndCommandBuffer(commands));
        VkPipelineStageFlags stage = VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT;
        VkSubmitInfo submit = { .sType = VK_STRUCTURE_TYPE_SUBMIT_INFO, .waitSemaphoreCount = 1,
            .pWaitSemaphores = &acquired, .pWaitDstStageMask = &stage, .commandBufferCount = 1,
            .pCommandBuffers = &commands, .signalSemaphoreCount = 1, .pSignalSemaphores = &rendered };
        CHECK(vkQueueSubmit(queue, 1, &submit, done));
        VkPresentInfoKHR present = { .sType = VK_STRUCTURE_TYPE_PRESENT_INFO_KHR, .waitSemaphoreCount = 1,
            .pWaitSemaphores = &rendered, .swapchainCount = 1, .pSwapchains = &swapchain, .pImageIndices = &index };
        CHECK(vkQueuePresentKHR(queue, &present));
        CHECK(vkWaitForFences(device, 1, &done, VK_TRUE, UINT64_MAX));
        CHECK(vkResetFences(device, 1, &done));
        if (frame == 0) { puts("HL_WAYLAND_VULKAN_FIRST_FRAME"); fflush(stdout); }
        if (wl_display_dispatch_pending(display) < 0) break;
        if (now() - start > seconds) break;
    }
    CHECK(vkDeviceWaitIdle(device));
    vkDestroyFence(device, done, NULL);
    vkDestroySemaphore(device, rendered, NULL); vkDestroySemaphore(device, acquired, NULL);
    vkDestroyCommandPool(device, pool, NULL);
    for (uint32_t i = 0; i < image_count; i++) {
        vkDestroyFramebuffer(device, framebuffers[i], NULL); vkDestroyImageView(device, views[i], NULL);
    }
    vkDestroyRenderPass(device, pass, NULL);
    vkDestroySwapchainKHR(device, swapchain, NULL);
    vkDestroyDevice(device, NULL);
    vkDestroySurfaceKHR(instance, vk_surface, NULL);
    vkDestroyInstance(instance, NULL);
    xdg_toplevel_destroy(toplevel); xdg_surface_destroy(xdg); wl_surface_destroy(surface);
    wl_display_disconnect(display);
    puts("HL_WAYLAND_VULKAN_DONE");
    return 0;
}
