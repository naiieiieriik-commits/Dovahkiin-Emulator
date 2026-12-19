#include <jni.h>
#include <android/native_window.h>
#include <android/native_window_jni.h>
#define VK_USE_PLATFORM_ANDROID_KHR
#include <vulkan/vulkan.h>
#include <dlfcn.h>
#include <algorithm>
#include <cstdint>
#include <string>
#include <vector>
#include <mutex>
#include "d3d9_vk_bridge.h"

namespace {
struct VulkanPresenter {
    void* lib=nullptr;
    ANativeWindow* window=nullptr;
    VkInstance instance=VK_NULL_HANDLE;
    VkSurfaceKHR surface=VK_NULL_HANDLE;
    VkPhysicalDevice physical=VK_NULL_HANDLE;
    VkDevice device=VK_NULL_HANDLE;
    VkQueue queue=VK_NULL_HANDLE;
    uint32_t family=UINT32_MAX;
    VkSwapchainKHR swapchain=VK_NULL_HANDLE;
    VkFormat format=VK_FORMAT_UNDEFINED;
    VkExtent2D extent{};
    VkRenderPass renderPass=VK_NULL_HANDLE;
    VkCommandPool commandPool=VK_NULL_HANDLE;
    std::vector<VkImageView> views;
    std::vector<VkFramebuffer> framebuffers;
    std::vector<VkCommandBuffer> commands;
    VkSemaphore acquired=VK_NULL_HANDLE, rendered=VK_NULL_HANDLE;
    VkFence fence=VK_NULL_HANDLE;
    PFN_vkGetInstanceProcAddr gip=nullptr;
    PFN_vkGetDeviceProcAddr gdp=nullptr;
    PFN_vkDestroySurfaceKHR destroySurface=nullptr;
    PFN_vkDestroySwapchainKHR destroySwapchain=nullptr;
    PFN_vkAcquireNextImageKHR acquire=nullptr;
    PFN_vkQueuePresentKHR present=nullptr;
    PFN_vkWaitForFences waitFences=nullptr;
    PFN_vkResetFences resetFences=nullptr;
    PFN_vkResetCommandBuffer resetCommand=nullptr;
    PFN_vkBeginCommandBuffer beginCommand=nullptr;
    PFN_vkEndCommandBuffer endCommand=nullptr;
    PFN_vkCmdBeginRenderPass cmdBeginRenderPass=nullptr;
    PFN_vkCmdEndRenderPass cmdEndRenderPass=nullptr;
    PFN_vkQueueSubmit queueSubmit=nullptr;
    PFN_vkDeviceWaitIdle deviceWaitIdle=nullptr;
    PFN_vkDestroyDevice destroyDevice=nullptr;
    PFN_vkDestroyInstance destroyInstance=nullptr;
    PFN_vkDestroyRenderPass destroyRenderPass=nullptr;
    PFN_vkDestroyFramebuffer destroyFramebuffer=nullptr;
    PFN_vkDestroyImageView destroyImageView=nullptr;
    PFN_vkDestroyCommandPool destroyCommandPool=nullptr;
    PFN_vkDestroySemaphore destroySemaphore=nullptr;
    PFN_vkDestroyFence destroyFence=nullptr;
    std::string error;

    template<class T> T inst(const char* n) { return reinterpret_cast<T>(gip ? gip(instance,n) : nullptr); }
    template<class T> T dev(const char* n) { return reinterpret_cast<T>(gdp ? gdp(device,n) : nullptr); }

    void cleanupSwapchain() {
        if (device && deviceWaitIdle) deviceWaitIdle(device);
        for (auto f:framebuffers) if (f && destroyFramebuffer) destroyFramebuffer(device,f,nullptr);
        framebuffers.clear();
        for (auto v:views) if (v && destroyImageView) destroyImageView(device,v,nullptr);
        views.clear();
        if (renderPass && destroyRenderPass) destroyRenderPass(device,renderPass,nullptr);
        renderPass=VK_NULL_HANDLE;
        if (swapchain && destroySwapchain) destroySwapchain(device,swapchain,nullptr);
        swapchain=VK_NULL_HANDLE;
        commands.clear();
    }
    void cleanup() {
        d3d9vk::set_presenter_ready(false);
        cleanupSwapchain();
        if (device) {
            // Initialization can fail halfway through loading device functions or
            // creating synchronization objects. Guard both handles and function
            // pointers so cleanup is safe on every partial-initialization path.
            if (deviceWaitIdle) deviceWaitIdle(device);
            if (acquired && destroySemaphore) destroySemaphore(device,acquired,nullptr);
            if (rendered && destroySemaphore) destroySemaphore(device,rendered,nullptr);
            if (fence && destroyFence) destroyFence(device,fence,nullptr);
            if (commandPool && destroyCommandPool) destroyCommandPool(device,commandPool,nullptr);
            if (destroyDevice) destroyDevice(device,nullptr);
        }
        acquired=rendered=VK_NULL_HANDLE; fence=VK_NULL_HANDLE; commandPool=VK_NULL_HANDLE; device=VK_NULL_HANDLE;
        if (surface && destroySurface) destroySurface(instance,surface,nullptr);
        surface=VK_NULL_HANDLE;
        if (instance && destroyInstance) destroyInstance(instance,nullptr);
        instance=VK_NULL_HANDLE;
        if (window) ANativeWindow_release(window);
        window=nullptr;
        if (lib) dlclose(lib);
        lib=nullptr;
    }
    bool loadDeviceFunctions() {
#define LOAD_FN(variable, type, symbol) variable=dev<type>(symbol); if(!variable) return false
        LOAD_FN(destroySwapchain, PFN_vkDestroySwapchainKHR, "vkDestroySwapchainKHR");
        LOAD_FN(acquire, PFN_vkAcquireNextImageKHR, "vkAcquireNextImageKHR");
        LOAD_FN(present, PFN_vkQueuePresentKHR, "vkQueuePresentKHR");
        LOAD_FN(waitFences, PFN_vkWaitForFences, "vkWaitForFences");
        LOAD_FN(resetFences, PFN_vkResetFences, "vkResetFences");
        LOAD_FN(resetCommand, PFN_vkResetCommandBuffer, "vkResetCommandBuffer");
        LOAD_FN(beginCommand, PFN_vkBeginCommandBuffer, "vkBeginCommandBuffer");
        LOAD_FN(endCommand, PFN_vkEndCommandBuffer, "vkEndCommandBuffer");
        LOAD_FN(cmdBeginRenderPass, PFN_vkCmdBeginRenderPass, "vkCmdBeginRenderPass");
        LOAD_FN(cmdEndRenderPass, PFN_vkCmdEndRenderPass, "vkCmdEndRenderPass");
        LOAD_FN(queueSubmit, PFN_vkQueueSubmit, "vkQueueSubmit");
        LOAD_FN(deviceWaitIdle, PFN_vkDeviceWaitIdle, "vkDeviceWaitIdle");
        LOAD_FN(destroyDevice, PFN_vkDestroyDevice, "vkDestroyDevice");
        LOAD_FN(destroyRenderPass, PFN_vkDestroyRenderPass, "vkDestroyRenderPass");
        LOAD_FN(destroyFramebuffer, PFN_vkDestroyFramebuffer, "vkDestroyFramebuffer");
        LOAD_FN(destroyImageView, PFN_vkDestroyImageView, "vkDestroyImageView");
        LOAD_FN(destroyCommandPool, PFN_vkDestroyCommandPool, "vkDestroyCommandPool");
        LOAD_FN(destroySemaphore, PFN_vkDestroySemaphore, "vkDestroySemaphore");
        LOAD_FN(destroyFence, PFN_vkDestroyFence, "vkDestroyFence");
#undef LOAD_FN
        return true;
    }
    bool initialize(ANativeWindow* nativeWindow) {
        window=nativeWindow;
        lib=dlopen("libvulkan.so",RTLD_NOW|RTLD_LOCAL);
        if(!lib) { error="libvulkan.so no disponible"; return false; }
        gip=reinterpret_cast<PFN_vkGetInstanceProcAddr>(dlsym(lib,"vkGetInstanceProcAddr"));
        if(!gip) { error="vkGetInstanceProcAddr no disponible"; return false; }
        auto createInstance=inst<PFN_vkCreateInstance>("vkCreateInstance");
        if(!createInstance) { error="vkCreateInstance no disponible"; return false; }
        const char* instanceExts[]={VK_KHR_SURFACE_EXTENSION_NAME,VK_KHR_ANDROID_SURFACE_EXTENSION_NAME};
        VkApplicationInfo app{VK_STRUCTURE_TYPE_APPLICATION_INFO};
        app.pApplicationName="Dovahkiin Emulator"; app.apiVersion=VK_API_VERSION_1_0;
        VkInstanceCreateInfo ici{VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO};
        ici.pApplicationInfo=&app; ici.enabledExtensionCount=2; ici.ppEnabledExtensionNames=instanceExts;
        VkResult r=createInstance(&ici,nullptr,&instance);
        if(r!=VK_SUCCESS) { error="No se pudo crear instancia Vulkan Android: "+std::to_string(r); return false; }
        destroyInstance=inst<PFN_vkDestroyInstance>("vkDestroyInstance");
        auto createAndroid=inst<PFN_vkCreateAndroidSurfaceKHR>("vkCreateAndroidSurfaceKHR");
        destroySurface=inst<PFN_vkDestroySurfaceKHR>("vkDestroySurfaceKHR");
        auto enumerate=inst<PFN_vkEnumeratePhysicalDevices>("vkEnumeratePhysicalDevices");
        auto queueProps=inst<PFN_vkGetPhysicalDeviceQueueFamilyProperties>("vkGetPhysicalDeviceQueueFamilyProperties");
        auto support=inst<PFN_vkGetPhysicalDeviceSurfaceSupportKHR>("vkGetPhysicalDeviceSurfaceSupportKHR");
        auto surfaceCaps=inst<PFN_vkGetPhysicalDeviceSurfaceCapabilitiesKHR>("vkGetPhysicalDeviceSurfaceCapabilitiesKHR");
        auto surfaceFormats=inst<PFN_vkGetPhysicalDeviceSurfaceFormatsKHR>("vkGetPhysicalDeviceSurfaceFormatsKHR");
        auto createDevice=inst<PFN_vkCreateDevice>("vkCreateDevice");
        if(!createAndroid||!destroySurface||!enumerate||!queueProps||!support||!surfaceCaps||!surfaceFormats||!createDevice) { error="Faltan extensiones Vulkan de Android/superficie"; return false; }
        VkAndroidSurfaceCreateInfoKHR sci{VK_STRUCTURE_TYPE_ANDROID_SURFACE_CREATE_INFO_KHR}; sci.window=window;
        r=createAndroid(instance,&sci,nullptr,&surface);
        if(r!=VK_SUCCESS) { error="No se pudo crear VkSurfaceKHR: "+std::to_string(r); return false; }
        uint32_t count=0; enumerate(instance,&count,nullptr);
        std::vector<VkPhysicalDevice> physicals(count); enumerate(instance,&count,physicals.data());
        auto getDeviceExts=inst<PFN_vkEnumerateDeviceExtensionProperties>("vkEnumerateDeviceExtensionProperties");
        for(auto p:physicals) {
            uint32_t qn=0; queueProps(p,&qn,nullptr); std::vector<VkQueueFamilyProperties> qs(qn); queueProps(p,&qn,qs.data());
            for(uint32_t q=0;q<qn;q++) {
                VkBool32 canPresent=VK_FALSE; support(p,q,surface,&canPresent);
                if(qs[q].queueCount && (qs[q].queueFlags&VK_QUEUE_GRAPHICS_BIT) && canPresent) { physical=p; family=q; break; }
            }
            if(physical) break;
        }
        if(!physical) { error="No hay cola compatible con gráficos y presentación"; return false; }
        uint32_t en=0; getDeviceExts(physical,nullptr,&en,nullptr); std::vector<VkExtensionProperties> exts(en); getDeviceExts(physical,nullptr,&en,exts.data());
        bool swap=false; for(auto& e:exts) if(std::string(e.extensionName)==VK_KHR_SWAPCHAIN_EXTENSION_NAME) swap=true;
        if(!swap) { error="La GPU no ofrece VK_KHR_swapchain"; return false; }
        float priority=1.f; VkDeviceQueueCreateInfo qci{VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO};
        qci.queueFamilyIndex=family; qci.queueCount=1; qci.pQueuePriorities=&priority;
        const char* devExts[]={VK_KHR_SWAPCHAIN_EXTENSION_NAME};
        VkDeviceCreateInfo dci{VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO}; dci.queueCreateInfoCount=1; dci.pQueueCreateInfos=&qci; dci.enabledExtensionCount=1; dci.ppEnabledExtensionNames=devExts;
        r=createDevice(physical,&dci,nullptr,&device);
        if(r!=VK_SUCCESS) { error="No se pudo crear VkDevice de presentación: "+std::to_string(r); return false; }
        gdp=reinterpret_cast<PFN_vkGetDeviceProcAddr>(gip(instance,"vkGetDeviceProcAddr"));
        if(!gdp||!loadDeviceFunctions()) { error="No se pudieron cargar funciones de swapchain"; return false; }
        auto getQueue=dev<PFN_vkGetDeviceQueue>("vkGetDeviceQueue"); getQueue(device,family,0,&queue);
        auto createSwap=dev<PFN_vkCreateSwapchainKHR>("vkCreateSwapchainKHR");
        auto getImages=dev<PFN_vkGetSwapchainImagesKHR>("vkGetSwapchainImagesKHR");
        auto createView=dev<PFN_vkCreateImageView>("vkCreateImageView");
        auto createRender=dev<PFN_vkCreateRenderPass>("vkCreateRenderPass");
        auto createFb=dev<PFN_vkCreateFramebuffer>("vkCreateFramebuffer");
        auto createPool=dev<PFN_vkCreateCommandPool>("vkCreateCommandPool");
        auto allocCmd=dev<PFN_vkAllocateCommandBuffers>("vkAllocateCommandBuffers");
        auto createSem=dev<PFN_vkCreateSemaphore>("vkCreateSemaphore");
        auto createFence=dev<PFN_vkCreateFence>("vkCreateFence");
        VkSurfaceCapabilitiesKHR caps{}; r=surfaceCaps(physical,surface,&caps);
        if(r!=VK_SUCCESS) { error="No se pudieron consultar capacidades de superficie"; return false; }
        uint32_t fn=0; surfaceFormats(physical,surface,&fn,nullptr); std::vector<VkSurfaceFormatKHR> fmts(fn); surfaceFormats(physical,surface,&fn,fmts.data());
        if(fmts.empty()) { error="La superficie no ofrece formatos"; return false; }
        VkSurfaceFormatKHR chosen=fmts[0];
        for(auto f:fmts) if(f.format==VK_FORMAT_B8G8R8A8_UNORM && f.colorSpace==VK_COLOR_SPACE_SRGB_NONLINEAR_KHR) { chosen=f; break; }
        format=chosen.format;
        extent=caps.currentExtent;
        if(extent.width==UINT32_MAX) { extent.width=std::clamp<uint32_t>(ANativeWindow_getWidth(window),caps.minImageExtent.width,caps.maxImageExtent.width); extent.height=std::clamp<uint32_t>(ANativeWindow_getHeight(window),caps.minImageExtent.height,caps.maxImageExtent.height); }
        uint32_t imageCount=caps.minImageCount+1; if(caps.maxImageCount && imageCount>caps.maxImageCount) imageCount=caps.maxImageCount;
        VkSwapchainCreateInfoKHR sw{VK_STRUCTURE_TYPE_SWAPCHAIN_CREATE_INFO_KHR};
        sw.surface=surface; sw.minImageCount=imageCount; sw.imageFormat=format; sw.imageColorSpace=chosen.colorSpace; sw.imageExtent=extent; sw.imageArrayLayers=1; sw.imageUsage=VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT; sw.imageSharingMode=VK_SHARING_MODE_EXCLUSIVE; sw.preTransform=caps.currentTransform; sw.compositeAlpha=(caps.supportedCompositeAlpha&VK_COMPOSITE_ALPHA_INHERIT_BIT_KHR)?VK_COMPOSITE_ALPHA_INHERIT_BIT_KHR:VK_COMPOSITE_ALPHA_OPAQUE_BIT_KHR; sw.presentMode=VK_PRESENT_MODE_FIFO_KHR; sw.clipped=VK_TRUE;
        r=createSwap(device,&sw,nullptr,&swapchain);
        if(r!=VK_SUCCESS) { error="No se pudo crear swapchain: "+std::to_string(r); return false; }
        uint32_t imageN=0; getImages(device,swapchain,&imageN,nullptr); std::vector<VkImage> images(imageN); getImages(device,swapchain,&imageN,images.data());
        for(auto image:images) { VkImageViewCreateInfo vi{VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO}; vi.image=image; vi.viewType=VK_IMAGE_VIEW_TYPE_2D; vi.format=format; vi.subresourceRange={VK_IMAGE_ASPECT_COLOR_BIT,0,1,0,1}; VkImageView v; r=createView(device,&vi,nullptr,&v); if(r!=VK_SUCCESS) { error="No se pudo crear image view"; return false; } views.push_back(v); }
        VkAttachmentDescription att{}; att.format=format; att.samples=VK_SAMPLE_COUNT_1_BIT; att.loadOp=VK_ATTACHMENT_LOAD_OP_CLEAR; att.storeOp=VK_ATTACHMENT_STORE_OP_STORE; att.stencilLoadOp=VK_ATTACHMENT_LOAD_OP_DONT_CARE; att.stencilStoreOp=VK_ATTACHMENT_STORE_OP_DONT_CARE; att.initialLayout=VK_IMAGE_LAYOUT_UNDEFINED; att.finalLayout=VK_IMAGE_LAYOUT_PRESENT_SRC_KHR;
        VkAttachmentReference ref{0,VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL};
        VkSubpassDescription sub{}; sub.pipelineBindPoint=VK_PIPELINE_BIND_POINT_GRAPHICS; sub.colorAttachmentCount=1; sub.pColorAttachments=&ref;
        VkRenderPassCreateInfo rp{VK_STRUCTURE_TYPE_RENDER_PASS_CREATE_INFO}; rp.attachmentCount=1; rp.pAttachments=&att; rp.subpassCount=1; rp.pSubpasses=&sub;
        r=createRender(device,&rp,nullptr,&renderPass); if(r!=VK_SUCCESS) { error="No se pudo crear render pass"; return false; }
        for(auto view:views) { VkFramebufferCreateInfo fi{VK_STRUCTURE_TYPE_FRAMEBUFFER_CREATE_INFO}; fi.renderPass=renderPass; fi.attachmentCount=1; fi.pAttachments=&view; fi.width=extent.width; fi.height=extent.height; fi.layers=1; VkFramebuffer fb; r=createFb(device,&fi,nullptr,&fb); if(r!=VK_SUCCESS) { error="No se pudo crear framebuffer"; return false; } framebuffers.push_back(fb); }
        VkCommandPoolCreateInfo pi{VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO}; pi.queueFamilyIndex=family; pi.flags=VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT;
        r=createPool(device,&pi,nullptr,&commandPool); if(r!=VK_SUCCESS) { error="No se pudo crear command pool"; return false; }
        commands.resize(imageN); VkCommandBufferAllocateInfo ai{VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO}; ai.commandPool=commandPool; ai.level=VK_COMMAND_BUFFER_LEVEL_PRIMARY; ai.commandBufferCount=imageN;
        r=allocCmd(device,&ai,commands.data()); if(r!=VK_SUCCESS) { error="No se pudieron reservar command buffers"; return false; }
        VkSemaphoreCreateInfo si{VK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO}; if(createSem(device,&si,nullptr,&acquired)!=VK_SUCCESS||createSem(device,&si,nullptr,&rendered)!=VK_SUCCESS) { error="No se pudieron crear semáforos"; return false; }
        VkFenceCreateInfo fenceInfo{VK_STRUCTURE_TYPE_FENCE_CREATE_INFO}; fenceInfo.flags=VK_FENCE_CREATE_SIGNALED_BIT;
        if(createFence(device,&fenceInfo,nullptr,&fence)!=VK_SUCCESS) { error="No se pudo crear fence"; return false; }
        return true;
    }
    std::string draw() {
        if(!device||!swapchain) return "Vulkan: presentación no inicializada";
        VkResult r=waitFences(device,1,&fence,VK_TRUE,UINT64_MAX); if(r!=VK_SUCCESS) return "Vulkan: espera de GPU falló";
        uint32_t index=0; r=acquire(device,swapchain,UINT64_MAX,acquired,VK_NULL_HANDLE,&index);
        if(r==VK_ERROR_OUT_OF_DATE_KHR||r==VK_SUBOPTIMAL_KHR) return "Vulkan: superficie necesita recreación";
        if(r!=VK_SUCCESS) return "Vulkan: acquire falló "+std::to_string(r);
        if(resetCommand(commands[index],0)!=VK_SUCCESS) return "Vulkan: reset command falló";
        VkCommandBufferBeginInfo bi{VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO}; bi.flags=VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT;
        if(beginCommand(commands[index],&bi)!=VK_SUCCESS) return "Vulkan: begin command falló";
        const uint32_t argb=d3d9vk::current_clear();
        VkClearValue clear{};
        clear.color={{float((argb>>16)&0xFFu)/255.f,float((argb>>8)&0xFFu)/255.f,float(argb&0xFFu)/255.f,float((argb>>24)&0xFFu)/255.f}};
        VkRenderPassBeginInfo ri{VK_STRUCTURE_TYPE_RENDER_PASS_BEGIN_INFO}; ri.renderPass=renderPass; ri.framebuffer=framebuffers[index]; ri.renderArea={{0,0},extent}; ri.clearValueCount=1; ri.pClearValues=&clear;
        cmdBeginRenderPass(commands[index],&ri,VK_SUBPASS_CONTENTS_INLINE); cmdEndRenderPass(commands[index]);
        if(endCommand(commands[index])!=VK_SUCCESS) return "Vulkan: end command falló";
        VkPipelineStageFlags stage=VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT;
        VkSubmitInfo submit{VK_STRUCTURE_TYPE_SUBMIT_INFO}; submit.waitSemaphoreCount=1; submit.pWaitSemaphores=&acquired; submit.pWaitDstStageMask=&stage; submit.commandBufferCount=1; submit.pCommandBuffers=&commands[index]; submit.signalSemaphoreCount=1; submit.pSignalSemaphores=&rendered;
        // Resetear el fence únicamente cuando el command buffer está listo para enviarse.
        // Si falla la grabación, el fence permanece señalado y la siguiente recuperación no se bloquea.
        r=resetFences(device,1,&fence); if(r!=VK_SUCCESS) return "Vulkan: reset fence falló "+std::to_string(r);
        r=queueSubmit(queue,1,&submit,fence); if(r!=VK_SUCCESS) return "Vulkan: submit falló "+std::to_string(r);
        VkPresentInfoKHR p{VK_STRUCTURE_TYPE_PRESENT_INFO_KHR}; p.waitSemaphoreCount=1; p.pWaitSemaphores=&rendered; p.swapchainCount=1; p.pSwapchains=&swapchain; p.pImageIndices=&index;
        r=present(queue,&p); if(r==VK_ERROR_OUT_OF_DATE_KHR||r==VK_SUBOPTIMAL_KHR) return "Vulkan: superficie requiere recreación";
        if(r!=VK_SUCCESS) return "Vulkan: present falló "+std::to_string(r);
        return "OK";
    }
};
VulkanPresenter presenter;
std::mutex presenter_mutex;
}
extern "C" JNIEXPORT jstring JNICALL
Java_com_dovahkiin_emulator_VulkanSurfaceView_nativeInitVulkan(JNIEnv* env,jobject,jobject surface) {
    std::lock_guard<std::mutex> lock(presenter_mutex);
    presenter.cleanup();
    ANativeWindow* window=ANativeWindow_fromSurface(env,surface);
    if(!window) return env->NewStringUTF("Vulkan Android: no se pudo obtener ANativeWindow");
    if(!presenter.initialize(window)) {
        std::string message="Vulkan Android: ERROR · "+presenter.error;
        presenter.cleanup(); return env->NewStringUTF(message.c_str());
    }
    d3d9vk::set_presenter_ready(true);
    VkPhysicalDeviceProperties props{}; auto getProps=presenter.inst<PFN_vkGetPhysicalDeviceProperties>("vkGetPhysicalDeviceProperties"); if(getProps) getProps(presenter.physical,&props);
    std::string message="VULKAN_PRESENT_READY · Presentación Vulkan REAL activa\nGPU: "+std::string(props.deviceName)+"\nSwapchain: "+std::to_string(presenter.extent.width)+" × "+std::to_string(presenter.extent.height)+"\nRender pass y presentación FIFO operativos.";
    return env->NewStringUTF(message.c_str());
}
extern "C" JNIEXPORT jstring JNICALL
Java_com_dovahkiin_emulator_VulkanSurfaceView_nativeRenderVulkanFrame(JNIEnv* env,jobject) {
    std::lock_guard<std::mutex> lock(presenter_mutex);
    std::string result=presenter.draw(); return env->NewStringUTF(result.c_str());
}
extern "C" JNIEXPORT void JNICALL
Java_com_dovahkiin_emulator_VulkanSurfaceView_nativeDestroyVulkan(JNIEnv*,jobject) { std::lock_guard<std::mutex> lock(presenter_mutex); presenter.cleanup(); }
