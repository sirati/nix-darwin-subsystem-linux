#define _POSIX_C_SOURCE 200809L
#include <stddef.h>
#include <stdint.h>

#include "shaders.inc.c"
#include "vk_min.inc.c"
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define COUNT(x) (sizeof(x) / sizeof(*(x)))
#ifdef APK_BUILD
#include <setjmp.h>
static jmp_buf on_error;
static char diagnostic[512];
#endif

static _Noreturn void fail(const char *s) {
#ifdef APK_BUILD
    snprintf(diagnostic, sizeof diagnostic, "%s", s);
    longjmp(on_error, 1);
#else
    fprintf(stderr, "%s\n", s);
    exit(1);
#endif
}

static void check_result(VkResult result, const char *call) {
    if (result) {
        char error[512];
        snprintf(error, sizeof error, "%s: VkResult %d", call, result);
        fail(error);
    }
}
#define CHECK(call) check_result((call), #call)

// clang-format off
#define FUNCTIONS(X) \
    X(EnumeratePhysicalDevices) \
    X(GetPhysicalDeviceProperties) \
    X(GetPhysicalDeviceQueueFamilyProperties) \
    X(GetPhysicalDeviceMemoryProperties) \
    X(EnumerateDeviceExtensionProperties) \
    X(CreateDevice) \
    X(GetDeviceQueue) \
    X(CreateCommandPool) \
    X(AllocateCommandBuffers) \
    X(BeginCommandBuffer) \
    X(EndCommandBuffer) \
    X(CreateFence) \
    X(ResetFences) \
    X(QueueSubmit) \
    X(WaitForFences) \
    X(CreateBuffer) \
    X(GetBufferMemoryRequirements) \
    X(AllocateMemory) \
    X(BindBufferMemory) \
    X(MapMemory) \
    X(UnmapMemory) \
    X(CmdCopyBuffer) \
    X(CreateDescriptorSetLayout) \
    X(CreateDescriptorPool) \
    X(AllocateDescriptorSets) \
    X(UpdateDescriptorSets) \
    X(CreatePipelineLayout) \
    X(CreateShaderModule) \
    X(CreateComputePipelines) \
    X(CmdBindPipeline) \
    X(CmdBindDescriptorSets) \
    X(CmdDispatch) \
    X(CreateImage) \
    X(GetImageMemoryRequirements) \
    X(BindImageMemory) \
    X(CreateImageView) \
    X(CreateRenderPass) \
    X(CreateFramebuffer) \
    X(CreateGraphicsPipelines) \
    X(CmdBeginRenderPass) \
    X(CmdDraw) \
    X(CmdEndRenderPass) \
    X(DestroyFramebuffer) \
    X(DestroyRenderPass) \
    X(DestroyImageView) \
    X(DestroyImage) \
    X(DestroyPipeline) \
    X(DestroyShaderModule) \
    X(DestroyPipelineLayout) \
    X(DestroyDescriptorPool) \
    X(DestroyDescriptorSetLayout) \
    X(DestroyBuffer) \
    X(FreeMemory) \
    X(DestroyFence) \
    X(DestroyCommandPool) \
    X(DestroyDevice) \
    X(DestroyInstance)
// clang-format on
#define DECLARE(name) static PFN_vk##name name;
FUNCTIONS(DECLARE)
static VkInstance instance;
static VkPhysicalDevice physical;
static VkPhysicalDeviceProperties props;
static VkDevice dev;
static VkQueue queue;
static VkCommandPool pool;
static VkCommandBuffer cmd;
static VkFence fence;
static VkBuffer buffers[2];
static VkDeviceMemory memory[2];
static VkPipeline pipeline;
static VkPipelineLayout layout;
static VkDescriptorPool descriptors;
static VkDescriptorSetLayout bindings;
static VkDescriptorSet set;
static VkShaderModule modules[2];
static VkImage image;
static VkImageView view;
static VkRenderPass pass;
static VkFramebuffer framebuffer;
static VkExtent2D extent = {1280, 720};
enum { ALU, BW, DRAW, UPLOAD, SYNC };
static const char *names[] = {"vk-compute-alu", "vk-compute-bw", "vk-draw-batch", "vk-upload-bw",
                              "vk-sync-rtt"};
enum { BYTES = 32 * 1024 * 1024, INVOCATIONS = 262144, DRAWS = 2000 };

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000.0 + t.tv_nsec / 1e6;
}
static void init(void) {
    const char *libs[] = {
#ifdef __APPLE__
        "libvulkan.1.dylib", "libvulkan_kosmickrisp.dylib",
#else
        "libvulkan.so.1", "libvulkan.so",
#endif
        NULL};
    const char *override = getenv("BENCH_VULKAN_LIB");
    void *lib = override ? dlopen(override, RTLD_NOW) : NULL;
    for (int i = 0; !override && !lib && libs[i]; i++)
        lib = dlopen(libs[i], RTLD_NOW);
    if (!lib)
        fail(dlerror());
    PFN_vkGetInstanceProcAddr get = (PFN_vkGetInstanceProcAddr)dlsym(lib, "vkGetInstanceProcAddr");
    if (!get)
        get = (PFN_vkGetInstanceProcAddr)dlsym(lib, "vk_icdGetInstanceProcAddr");
    if (!get)
        fail("Missing Vulkan entry point");
    PFN_vkCreateInstance create = (PFN_vkCreateInstance)get(NULL, "vkCreateInstance");
    PFN_vkEnumerateInstanceExtensionProperties enumerate =
        (PFN_vkEnumerateInstanceExtensionProperties)get(NULL,
                                                        "vkEnumerateInstanceExtensionProperties");
    if (!create || !enumerate)
        fail("Missing Vulkan instance functions");
    VkInstanceCreateInfo ci = {.sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO};
    const char *port = "VK_KHR_portability_enumeration";
    uint32_t n = 0;
    CHECK(enumerate(NULL, &n, NULL));
    VkExtensionProperties *extensions = calloc(n + 1, sizeof(*extensions));
    CHECK(enumerate(NULL, &n, extensions));
    for (uint32_t i = 0; i < n; i++)
        if (!strcmp(extensions[i].extensionName, port)) {
            ci.flags = 1;
            ci.enabledExtensionCount = 1;
            ci.ppEnabledExtensionNames = &port;
        }
    free(extensions);
    CHECK(create(&ci, NULL, &instance));
#define LOAD(name)                                                                                 \
    name = (PFN_vk##name)get(instance, "vk" #name);                                                \
    if (!name)                                                                                     \
        fail("Missing vk" #name);
    FUNCTIONS(LOAD)
    CHECK(EnumeratePhysicalDevices(instance, &n, NULL));
    if (!n)
        fail("No Vulkan device");
    VkPhysicalDevice *devices = calloc(n, sizeof(*devices));
    CHECK(EnumeratePhysicalDevices(instance, &n, devices));
    physical = devices[0];
    free(devices);
    GetPhysicalDeviceProperties(physical, &props);
    GetPhysicalDeviceQueueFamilyProperties(physical, &n, NULL);
    VkQueueFamilyProperties *families = calloc(n, sizeof(*families));
    GetPhysicalDeviceQueueFamilyProperties(physical, &n, families);
    uint32_t family = 0;
    while (family < n && (families[family].queueFlags & 3) != 3)
        family++;
    free(families);
    if (family == n)
        fail("Need graphics + compute queue");
    float priority = 1;
    VkDeviceQueueCreateInfo q = {.sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO,
                                 .queueFamilyIndex = family,
                                 .queueCount = 1,
                                 .pQueuePriorities = &priority};
    VkDeviceCreateInfo dc = {.sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO,
                             .queueCreateInfoCount = 1,
                             .pQueueCreateInfos = &q};
    const char *subset = "VK_KHR_portability_subset";
    CHECK(EnumerateDeviceExtensionProperties(physical, NULL, &n, NULL));
    extensions = calloc(n + 1, sizeof(*extensions));
    CHECK(EnumerateDeviceExtensionProperties(physical, NULL, &n, extensions));
    for (uint32_t i = 0; i < n; i++)
        if (!strcmp(extensions[i].extensionName, subset)) {
            dc.enabledExtensionCount = 1;
            dc.ppEnabledExtensionNames = &subset;
        }
    free(extensions);
    CHECK(CreateDevice(physical, &dc, NULL, &dev));
    GetDeviceQueue(dev, family, 0, &queue);
    VkCommandPoolCreateInfo pc = {.sType = VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO,
                                  .flags = VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT,
                                  .queueFamilyIndex = family};
    CHECK(CreateCommandPool(dev, &pc, NULL, &pool));
    VkCommandBufferAllocateInfo ac = {.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO,
                                      .commandPool = pool,
                                      .commandBufferCount = 1};
    CHECK(AllocateCommandBuffers(dev, &ac, &cmd));
    VkFenceCreateInfo fc = {.sType = VK_STRUCTURE_TYPE_FENCE_CREATE_INFO};
    CHECK(CreateFence(dev, &fc, NULL, &fence));
}
static void allocate(int i, VkMemoryRequirements req, uint32_t flags) {
    VkPhysicalDeviceMemoryProperties mp;
    GetPhysicalDeviceMemoryProperties(physical, &mp);
    for (uint32_t j = 0; j < mp.memoryTypeCount; j++) {
        if ((req.memoryTypeBits & (1u << j)) &&
            (mp.memoryTypes[j].propertyFlags & flags) == flags) {
            VkMemoryAllocateInfo a = {.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
                                      .allocationSize = req.size,
                                      .memoryTypeIndex = j};
            CHECK(AllocateMemory(dev, &a, NULL, &memory[i]));
            return;
        }
    }
    fail("No suitable memory type");
}
static void write_data(int value) {
    void *p;
    CHECK(MapMemory(dev, memory[0], 0, BYTES, 0, &p));
    memset(p, value, BYTES);
    UnmapMemory(dev, memory[0]);
}
static void make_buffers(void) {
    for (int i = 0; i < 2; i++) {
        VkBufferCreateInfo b = {.sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO,
                                .size = BYTES,
                                .usage = VK_BUFFER_USAGE_STORAGE_BUFFER_BIT |
                                         VK_BUFFER_USAGE_TRANSFER_SRC_BIT |
                                         VK_BUFFER_USAGE_TRANSFER_DST_BIT};
        CHECK(CreateBuffer(dev, &b, NULL, &buffers[i]));
        VkMemoryRequirements req;
        GetBufferMemoryRequirements(dev, buffers[i], &req);
        allocate(i, req,
                 i ? VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT
                   : VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT);
        CHECK(BindBufferMemory(dev, buffers[i], memory[i], 0));
    }
    write_data(0x3e);
}
static VkShaderModule shader(int i, const uint32_t *code, size_t size) {
    VkShaderModuleCreateInfo s = {
        .sType = VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO, .codeSize = size, .pCode = code};
    CHECK(CreateShaderModule(dev, &s, NULL, &modules[i]));
    return modules[i];
}
#define SHADER(i, c) shader(i, c, sizeof(c))
static void make_layout(void) {
    VkPipelineLayoutCreateInfo l = {.sType = VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO,
                                    .setLayoutCount = bindings ? 1 : 0,
                                    .pSetLayouts = &bindings};
    CHECK(CreatePipelineLayout(dev, &l, NULL, &layout));
}
static void compute(int test) {
    VkDescriptorSetLayoutBinding b[2];
    for (int i = 0; i < 2; i++)
        b[i] = (VkDescriptorSetLayoutBinding){.binding = i,
                                              .descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER,
                                              .descriptorCount = 1,
                                              .stageFlags = VK_SHADER_STAGE_COMPUTE_BIT};
    VkDescriptorSetLayoutCreateInfo s = {.sType =
                                             VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO,
                                         .bindingCount = 2,
                                         .pBindings = b};
    CHECK(CreateDescriptorSetLayout(dev, &s, NULL, &bindings));
    make_layout();
    VkDescriptorPoolSize size = {VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, 2};
    VkDescriptorPoolCreateInfo p = {.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO,
                                    .maxSets = 1,
                                    .poolSizeCount = 1,
                                    .pPoolSizes = &size};
    CHECK(CreateDescriptorPool(dev, &p, NULL, &descriptors));
    VkDescriptorSetAllocateInfo a = {.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO,
                                     .descriptorPool = descriptors,
                                     .descriptorSetCount = 1,
                                     .pSetLayouts = &bindings};
    CHECK(AllocateDescriptorSets(dev, &a, &set));
    for (int i = 0; i < 2; i++) {
        VkDescriptorBufferInfo info = {buffers[i], 0, BYTES};
        VkWriteDescriptorSet w = {.sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET,
                                  .dstSet = set,
                                  .dstBinding = i,
                                  .descriptorCount = 1,
                                  .descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER,
                                  .pBufferInfo = &info};
        UpdateDescriptorSets(dev, 1, &w, 0, NULL);
    }
    VkComputePipelineCreateInfo c = {
        .sType = VK_STRUCTURE_TYPE_COMPUTE_PIPELINE_CREATE_INFO,
        .layout = layout,
        .stage = {.sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO,
                  .stage = VK_SHADER_STAGE_COMPUTE_BIT,
                  .pName = "main",
                  .module = test == ALU ? SHADER(0, alu_comp) : SHADER(0, bw_comp)}};
    CHECK(CreateComputePipelines(dev, NULL, 1, &c, NULL, &pipeline));
}
static void graphics(void) {
    VkFormat fmt = VK_FORMAT_R8G8B8A8_UNORM;
    VkImageCreateInfo im = {.sType = VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO,
                            .imageType = VK_IMAGE_TYPE_2D,
                            .format = fmt,
                            .extent = {extent.width, extent.height, 1},
                            .mipLevels = 1,
                            .arrayLayers = 1,
                            .samples = VK_SAMPLE_COUNT_1_BIT,
                            .usage = VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT};
    CHECK(CreateImage(dev, &im, NULL, &image));
    VkMemoryRequirements req;
    GetImageMemoryRequirements(dev, image, &req);
    allocate(0, req, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT);
    CHECK(BindImageMemory(dev, image, memory[0], 0));
    VkImageViewCreateInfo v = {.sType = VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO,
                               .image = image,
                               .viewType = VK_IMAGE_VIEW_TYPE_2D,
                               .format = fmt,
                               .subresourceRange = {VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1}};
    CHECK(CreateImageView(dev, &v, NULL, &view));
    VkAttachmentDescription color = {.format = fmt,
                                     .samples = VK_SAMPLE_COUNT_1_BIT,
                                     .loadOp = VK_ATTACHMENT_LOAD_OP_DONT_CARE,
                                     .storeOp = VK_ATTACHMENT_STORE_OP_STORE,
                                     .stencilLoadOp = VK_ATTACHMENT_LOAD_OP_DONT_CARE,
                                     .stencilStoreOp = VK_ATTACHMENT_STORE_OP_DONT_CARE,
                                     .finalLayout = VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL};
    VkAttachmentReference ref = {0, VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL};
    VkSubpassDescription sub = {.colorAttachmentCount = 1, .pColorAttachments = &ref};
    VkRenderPassCreateInfo r = {.sType = VK_STRUCTURE_TYPE_RENDER_PASS_CREATE_INFO,
                                .attachmentCount = 1,
                                .pAttachments = &color,
                                .subpassCount = 1,
                                .pSubpasses = &sub};
    CHECK(CreateRenderPass(dev, &r, NULL, &pass));
    VkFramebufferCreateInfo f = {.sType = VK_STRUCTURE_TYPE_FRAMEBUFFER_CREATE_INFO,
                                 .renderPass = pass,
                                 .attachmentCount = 1,
                                 .pAttachments = &view,
                                 .width = extent.width,
                                 .height = extent.height,
                                 .layers = 1};
    CHECK(CreateFramebuffer(dev, &f, NULL, &framebuffer));
    make_layout();
    VkPipelineShaderStageCreateInfo stages[] = {
        {.sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO,
         .stage = VK_SHADER_STAGE_VERTEX_BIT,
         .module = SHADER(0, tri_vert),
         .pName = "main"},
        {.sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO,
         .stage = VK_SHADER_STAGE_FRAGMENT_BIT,
         .module = SHADER(1, tri_frag),
         .pName = "main"}};
    VkPipelineVertexInputStateCreateInfo vi = {
        .sType = VK_STRUCTURE_TYPE_PIPELINE_VERTEX_INPUT_STATE_CREATE_INFO};
    VkPipelineInputAssemblyStateCreateInfo ia = {
        .sType = VK_STRUCTURE_TYPE_PIPELINE_INPUT_ASSEMBLY_STATE_CREATE_INFO,
        .topology = VK_PRIMITIVE_TOPOLOGY_TRIANGLE_LIST};
    VkViewport vp = {0, 0, extent.width, extent.height, 0, 1};
    VkRect2D rect = {{0, 0}, extent};
    VkPipelineViewportStateCreateInfo vs = {
        .sType = VK_STRUCTURE_TYPE_PIPELINE_VIEWPORT_STATE_CREATE_INFO,
        .viewportCount = 1,
        .pViewports = &vp,
        .scissorCount = 1,
        .pScissors = &rect};
    VkPipelineRasterizationStateCreateInfo rs = {
        .sType = VK_STRUCTURE_TYPE_PIPELINE_RASTERIZATION_STATE_CREATE_INFO, .lineWidth = 1};
    VkPipelineMultisampleStateCreateInfo ms = {
        .sType = VK_STRUCTURE_TYPE_PIPELINE_MULTISAMPLE_STATE_CREATE_INFO,
        .rasterizationSamples = VK_SAMPLE_COUNT_1_BIT};
    VkPipelineColorBlendAttachmentState mask = {.colorWriteMask = 15};
    VkPipelineColorBlendStateCreateInfo bs = {
        .sType = VK_STRUCTURE_TYPE_PIPELINE_COLOR_BLEND_STATE_CREATE_INFO,
        .attachmentCount = 1,
        .pAttachments = &mask};
    VkGraphicsPipelineCreateInfo g = {.sType = VK_STRUCTURE_TYPE_GRAPHICS_PIPELINE_CREATE_INFO,
                                      .stageCount = 2,
                                      .pStages = stages,
                                      .pVertexInputState = &vi,
                                      .pInputAssemblyState = &ia,
                                      .pViewportState = &vs,
                                      .pRasterizationState = &rs,
                                      .pMultisampleState = &ms,
                                      .pColorBlendState = &bs,
                                      .layout = layout,
                                      .renderPass = pass};
    CHECK(CreateGraphicsPipelines(dev, NULL, 1, &g, NULL, &pipeline));
}
static void record(int test) {
    VkCommandBufferBeginInfo begin = {.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO};
    CHECK(BeginCommandBuffer(cmd, &begin));
    if (test == DRAW) {
        VkRenderPassBeginInfo r = {.sType = VK_STRUCTURE_TYPE_RENDER_PASS_BEGIN_INFO,
                                   .renderPass = pass,
                                   .framebuffer = framebuffer,
                                   .renderArea = {{0, 0}, extent}};
        CmdBeginRenderPass(cmd, &r, VK_SUBPASS_CONTENTS_INLINE);
        CmdBindPipeline(cmd, VK_PIPELINE_BIND_POINT_GRAPHICS, pipeline);
        for (int i = 0; i < DRAWS; i++)
            CmdDraw(cmd, 3, 1, 0, i);
        CmdEndRenderPass(cmd);
    } else if (test == UPLOAD) {
        VkBufferCopy copy = {0, 0, BYTES};
        CmdCopyBuffer(cmd, buffers[0], buffers[1], 1, &copy);
    } else if (test == ALU || test == BW) {
        CmdBindPipeline(cmd, VK_PIPELINE_BIND_POINT_COMPUTE, pipeline);
        CmdBindDescriptorSets(cmd, VK_PIPELINE_BIND_POINT_COMPUTE, layout, 0, 1, &set, 0, NULL);
        CmdDispatch(cmd, (test == ALU ? INVOCATIONS : BYTES / 16) / 128, 1, 1);
    }
    CHECK(EndCommandBuffer(cmd));
}
static void cleanup(void) {
    DestroyCommandPool(dev, pool, NULL);
    DestroyFence(dev, fence, NULL);
    if (pipeline) {
        DestroyPipeline(dev, pipeline, NULL);
        DestroyPipelineLayout(dev, layout, NULL);
    }
    if (descriptors) {
        DestroyDescriptorPool(dev, descriptors, NULL);
        DestroyDescriptorSetLayout(dev, bindings, NULL);
    }
    if (framebuffer) {
        DestroyFramebuffer(dev, framebuffer, NULL);
        DestroyRenderPass(dev, pass, NULL);
        DestroyImageView(dev, view, NULL);
        DestroyImage(dev, image, NULL);
    }
    for (int i = 0; i < 2; i++) {
        if (modules[i])
            DestroyShaderModule(dev, modules[i], NULL);
        if (buffers[i])
            DestroyBuffer(dev, buffers[i], NULL);
        if (memory[i])
            FreeMemory(dev, memory[i], NULL);
    }
    DestroyDevice(dev, NULL);
    DestroyInstance(instance, NULL);
}
static int compare(const void *a, const void *b) {
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}
static void check_shader(const uint32_t *p, size_t n) {
    if (n < 6 || p[0] != 0x07230203 || !p[3])
        fail("Bad SPIR-V header");
    for (size_t i = 5; i < n;) {
        size_t words = p[i] >> 16;
        if (!words || words > n - i)
            fail("Bad SPIR-V length");
        i += words;
    }
}
static int number(const char *s, int min, int max) {
    char *tail;
    long n = strtol(s, &tail, 10);
    if (!*s || *tail || n < min || n > max)
        fail("Invalid numeric argument");
    return (int)n;
}
static void report(FILE *out, int test, double ms, double p95, int n) {
    const char *unit[] = {"Minvocations/s", "GB/s", "draws/s", "GB/s", "us"};
    double work[] = {INVOCATIONS / 1e6, 2.0 * BYTES / 1e9, DRAWS, BYTES / 1e9, 1};
    fprintf(out, "{\"test\":\"%s\",\"status\":\"pass\",\"device_name\":\"", names[test]);
    for (const unsigned char *p = (unsigned char *)props.deviceName; *p; p++) {
        if (*p < 32)
            fprintf(out, "\\u%04x", *p);
        else {
            if (*p == '"' || *p == '\\')
                fputc('\\', out);
            fputc(*p, out);
        }
    }
    fprintf(out,
            "\",\"driver_info\":\"vendor=%04x device=%04x driver=%u "
            "api=%u\",\"metric\":\"%s\",\"unit\":\"%s\",\"median_ms\":%.9f,\"p95_ms\":%.9f,"
            "\"median_us\":%.6f,\"p95_us\":%.6f,\"throughput\":%.9f,\"samples\":%d,\"render_"
            "width\":%u,\"render_height\":%u}\n",
            props.vendorID, props.deviceID, props.driverVersion, props.apiVersion,
            test == SYNC ? "latency" : "throughput", unit[test], ms, p95, ms * 1000, p95 * 1000,
            work[test] * 1000 / ms, n, extent.width, extent.height);
}
static int benchmark(int argc, char **argv, FILE *out) {
    int test = -1, iters = 0, warm = 5;
    for (int i = 1; i < argc; i++) {
        const char *arg = argv[i];
        if (!strcmp(arg, "--list")) {
            for (size_t j = 0; j < COUNT(names); j++)
                puts(names[j]);
            return 0;
        }
        if (!strcmp(arg, "--self-check")) {
#define VALIDATE(c) check_shader(c, COUNT(c))
            VALIDATE(alu_comp);
            VALIDATE(bw_comp);
            VALIDATE(tri_vert);
            VALIDATE(tri_frag);
            strcpy(props.deviceName, "self-check \"SPIR-V\"");
            report(out, SYNC, 1, 2, 2);
            return 0;
        }
        if (++i == argc)
            fail("Missing argument");
        if (!strcmp(arg, "--test")) {
            test = -1;
            for (size_t j = 0; j < COUNT(names); j++)
                if (!strcmp(argv[i], names[j]))
                    test = (int)j;
        } else if (!strcmp(arg, "--iters"))
            iters = number(argv[i], 1, 1000000);
        else if (!strcmp(arg, "--warmup"))
            warm = number(argv[i], 0, 1000000);
        else if (!strcmp(arg, "--width"))
            extent.width = number(argv[i], 1, 16384);
        else if (!strcmp(arg, "--height"))
            extent.height = number(argv[i], 1, 16384);
        else
            fail("Unknown argument");
    }
    if (test < 0)
        fail("Choose --test NAME or --list");
    init();
    if (test == DRAW)
        graphics();
    else if (test != SYNC) {
        make_buffers();
        if (test != UPLOAD)
            compute(test);
    }
    if (test != DRAW)
        record(test);
    VkSubmitInfo submit = {
        .sType = VK_STRUCTURE_TYPE_SUBMIT_INFO, .commandBufferCount = 1, .pCommandBuffers = &cmd};
    double *times = calloc(iters ? iters : 1000000, sizeof(double));
    if (!times)
        fail("Allocation failed");
    double end = 0;
    int n = 0;
    for (int i = -warm; i < (iters ? iters : 1000000); i++) {
        if (!i)
            end = now() + 2200;
        CHECK(ResetFences(dev, 1, &fence));
        double start = now();
        if (test == DRAW)
            record(test);
        if (test == UPLOAD)
            write_data(i & 255);
        CHECK(QueueSubmit(queue, 1, &submit, fence));
        CHECK(WaitForFences(dev, 1, &fence, 1, UINT64_MAX));
        double stop = now();
        if (i >= 0) {
            times[n++] = stop - start;
            if (!iters && stop >= end)
                break;
        }
    }
    qsort(times, n, sizeof(double), compare);
    report(out, test, (times[(n - 1) / 2] + times[n / 2]) / 2, times[(95 * n - 1) / 100], n);
    free(times);
    cleanup();
    return 0;
}
#ifndef APK_BUILD
int main(int argc, char **argv) { return benchmark(argc, argv, stdout); }
#endif
