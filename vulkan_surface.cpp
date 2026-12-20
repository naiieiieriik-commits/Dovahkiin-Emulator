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
#include <cstring>
#include "d3d9_triangle_shaders.h"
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
    VkPipelineLayout triangleLayout=VK_NULL_HANDLE;
    VkPipeline trianglePipeline=VK_NULL_HANDLE;
    VkBuffer vertexBuffer=VK_NULL_HANDLE;
    VkDeviceMemory vertexMemory=VK_NULL_HANDLE;
    void* mappedVertices=nullptr;
    VkCommandPool commandPool=VK_NULL_HANDLE;
    std::vector<VkImageView> views,depthViews;
    std::vector<VkImage> depthImages;
    std::vector<VkDeviceMemory> depthMemories;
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
    PFN_vkDestroyImage destroyImage=nullptr;
    PFN_vkDestroyCommandPool destroyCommandPool=nullptr;
    PFN_vkDestroySemaphore destroySemaphore=nullptr;
    PFN_vkDestroyFence destroyFence=nullptr;
    PFN_vkDestroyPipeline destroyPipeline=nullptr;
    PFN_vkDestroyPipelineLayout destroyPipelineLayout=nullptr;
    PFN_vkDestroyBuffer destroyBuffer=nullptr;
    PFN_vkFreeMemory freeMemory=nullptr;
    PFN_vkUnmapMemory unmapMemory=nullptr;
    PFN_vkCmdBindPipeline cmdBindPipeline=nullptr;
    PFN_vkCmdBindVertexBuffers cmdBindVertexBuffers=nullptr;
    PFN_vkCmdDraw cmdDraw=nullptr;
    PFN_vkCmdSetViewport cmdSetViewport=nullptr;
    PFN_vkCmdSetScissor cmdSetScissor=nullptr;
    std::string error;

    template<class T> T inst(const char* n) { return reinterpret_cast<T>(gip ? gip(instance,n) : nullptr); }
    template<class T> T dev(const char* n) { return reinterpret_cast<T>(gdp ? gdp(device,n) : nullptr); }

    void cleanupSwapchain() {
        if (device && deviceWaitIdle) deviceWaitIdle(device);
        for (auto f:framebuffers) if (f && destroyFramebuffer) destroyFramebuffer(device,f,nullptr);
        framebuffers.clear();
        for (auto v:depthViews) if (v && destroyImageView) destroyImageView(device,v,nullptr);
        depthViews.clear();
        for (auto image:depthImages) if(image&&destroyImage) destroyImage(device,image,nullptr);
        depthImages.clear();
        for (auto memory:depthMemories) if(memory&&freeMemory) freeMemory(device,memory,nullptr);
        depthMemories.clear();
        for (auto v:views) if (v && destroyImageView) destroyImageView(device,v,nullptr);
        views.clear();
        if (trianglePipeline && destroyPipeline) destroyPipeline(device,trianglePipeline,nullptr);
        trianglePipeline=VK_NULL_HANDLE;
        if (triangleLayout && destroyPipelineLayout) destroyPipelineLayout(device,triangleLayout,nullptr);
        triangleLayout=VK_NULL_HANDLE;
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
            if (mappedVertices && unmapMemory && vertexMemory) unmapMemory(device,vertexMemory);
            mappedVertices=nullptr;
            if (vertexBuffer && destroyBuffer) destroyBuffer(device,vertexBuffer,nullptr);
            vertexBuffer=VK_NULL_HANDLE;
            if (vertexMemory && freeMemory) freeMemory(device,vertexMemory,nullptr);
            vertexMemory=VK_NULL_HANDLE;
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
        LOAD_FN(destroyImage, PFN_vkDestroyImage, "vkDestroyImage");
        LOAD_FN(destroyCommandPool, PFN_vkDestroyCommandPool, "vkDestroyCommandPool");
        LOAD_FN(destroySemaphore, PFN_vkDestroySemaphore, "vkDestroySemaphore");
        LOAD_FN(destroyFence, PFN_vkDestroyFence, "vkDestroyFence");
        LOAD_FN(destroyPipeline, PFN_vkDestroyPipeline, "vkDestroyPipeline");
        LOAD_FN(destroyPipelineLayout, PFN_vkDestroyPipelineLayout, "vkDestroyPipelineLayout");
        LOAD_FN(destroyBuffer, PFN_vkDestroyBuffer, "vkDestroyBuffer");
        LOAD_FN(freeMemory, PFN_vkFreeMemory, "vkFreeMemory");
        LOAD_FN(unmapMemory, PFN_vkUnmapMemory, "vkUnmapMemory");
        LOAD_FN(cmdBindPipeline, PFN_vkCmdBindPipeline, "vkCmdBindPipeline");
        LOAD_FN(cmdBindVertexBuffers, PFN_vkCmdBindVertexBuffers, "vkCmdBindVertexBuffers");
        LOAD_FN(cmdDraw, PFN_vkCmdDraw, "vkCmdDraw");
        LOAD_FN(cmdSetViewport, PFN_vkCmdSetViewport, "vkCmdSetViewport");
        LOAD_FN(cmdSetScissor, PFN_vkCmdSetScissor, "vkCmdSetScissor");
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
        auto createImage=dev<PFN_vkCreateImage>("vkCreateImage");
        auto getImageReq=dev<PFN_vkGetImageMemoryRequirements>("vkGetImageMemoryRequirements");
        auto bindImage=dev<PFN_vkBindImageMemory>("vkBindImageMemory");
        auto allocateMemory=dev<PFN_vkAllocateMemory>("vkAllocateMemory");
        auto getMemoryProps=inst<PFN_vkGetPhysicalDeviceMemoryProperties>("vkGetPhysicalDeviceMemoryProperties");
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
        if(!createView||!createImage||!getImageReq||!bindImage||!allocateMemory||!getMemoryProps){error="Faltan funciones Vulkan para adjuntos de profundidad";return false;}
        for(auto image:images) { VkImageViewCreateInfo vi{VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO}; vi.image=image; vi.viewType=VK_IMAGE_VIEW_TYPE_2D; vi.format=format; vi.subresourceRange={VK_IMAGE_ASPECT_COLOR_BIT,0,1,0,1}; VkImageView v; r=createView(device,&vi,nullptr,&v); if(r!=VK_SUCCESS) { error="No se pudo crear image view"; return false; } views.push_back(v); }
        auto getFormatProps=inst<PFN_vkGetPhysicalDeviceFormatProperties>("vkGetPhysicalDeviceFormatProperties");
        if(!getFormatProps){error="No se pueden consultar formatos de profundidad Vulkan";return false;}
        VkFormat depthFormat=VK_FORMAT_UNDEFINED;
        const VkFormat depthCandidates[]={VK_FORMAT_D32_SFLOAT,VK_FORMAT_D24_UNORM_S8_UINT,VK_FORMAT_D16_UNORM};
        for(VkFormat candidate:depthCandidates){VkFormatProperties props{};getFormatProps(physical,candidate,&props);if(props.optimalTilingFeatures&VK_FORMAT_FEATURE_DEPTH_STENCIL_ATTACHMENT_BIT){depthFormat=candidate;break;}}
        if(depthFormat==VK_FORMAT_UNDEFINED){error="La GPU no ofrece un formato de profundidad compatible";return false;}
        VkPhysicalDeviceMemoryProperties memoryProperties{};getMemoryProps(physical,&memoryProperties);
        for(uint32_t n=0;n<imageN;++n){
            VkImageCreateInfo di{VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO};di.imageType=VK_IMAGE_TYPE_2D;di.format=depthFormat;di.extent={extent.width,extent.height,1u};di.mipLevels=1;di.arrayLayers=1;di.samples=VK_SAMPLE_COUNT_1_BIT;di.tiling=VK_IMAGE_TILING_OPTIMAL;di.usage=VK_IMAGE_USAGE_DEPTH_STENCIL_ATTACHMENT_BIT;di.sharingMode=VK_SHARING_MODE_EXCLUSIVE;di.initialLayout=VK_IMAGE_LAYOUT_UNDEFINED;
            VkImage depthImage=VK_NULL_HANDLE;r=createImage(device,&di,nullptr,&depthImage);if(r!=VK_SUCCESS){error="No se pudo crear imagen de profundidad: "+std::to_string(r);return false;}depthImages.push_back(depthImage);
            VkMemoryRequirements req{};getImageReq(device,depthImage,&req);uint32_t memoryType=UINT32_MAX;
            for(uint32_t k=0;k<memoryProperties.memoryTypeCount;++k)if((req.memoryTypeBits&(1u<<k))&&(memoryProperties.memoryTypes[k].propertyFlags&VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT)){memoryType=k;break;}
            if(memoryType==UINT32_MAX){for(uint32_t k=0;k<memoryProperties.memoryTypeCount;++k)if(req.memoryTypeBits&(1u<<k)){memoryType=k;break;}}
            if(memoryType==UINT32_MAX){error="GPU sin memoria compatible para profundidad";return false;}
            VkMemoryAllocateInfo mai{VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO};mai.allocationSize=req.size;mai.memoryTypeIndex=memoryType;VkDeviceMemory mem=VK_NULL_HANDLE;r=allocateMemory(device,&mai,nullptr,&mem);if(r!=VK_SUCCESS){error="No se pudo reservar memoria de profundidad";return false;}depthMemories.push_back(mem);
            r=bindImage(device,depthImage,mem,0);if(r!=VK_SUCCESS){error="No se pudo enlazar memoria de profundidad";return false;}
            VkImageViewCreateInfo dvi{VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO};dvi.image=depthImage;dvi.viewType=VK_IMAGE_VIEW_TYPE_2D;dvi.format=depthFormat;dvi.subresourceRange={VK_IMAGE_ASPECT_DEPTH_BIT,0,1,0,1};VkImageView dv=VK_NULL_HANDLE;r=createView(device,&dvi,nullptr,&dv);if(r!=VK_SUCCESS){error="No se pudo crear vista de profundidad";return false;}depthViews.push_back(dv);
        }
        VkAttachmentDescription attachments[2]{};
        attachments[0].format=format;attachments[0].samples=VK_SAMPLE_COUNT_1_BIT;attachments[0].loadOp=VK_ATTACHMENT_LOAD_OP_CLEAR;attachments[0].storeOp=VK_ATTACHMENT_STORE_OP_STORE;attachments[0].stencilLoadOp=VK_ATTACHMENT_LOAD_OP_DONT_CARE;attachments[0].stencilStoreOp=VK_ATTACHMENT_STORE_OP_DONT_CARE;attachments[0].initialLayout=VK_IMAGE_LAYOUT_UNDEFINED;attachments[0].finalLayout=VK_IMAGE_LAYOUT_PRESENT_SRC_KHR;
        attachments[1].format=depthFormat;attachments[1].samples=VK_SAMPLE_COUNT_1_BIT;attachments[1].loadOp=VK_ATTACHMENT_LOAD_OP_CLEAR;attachments[1].storeOp=VK_ATTACHMENT_STORE_OP_DONT_CARE;attachments[1].stencilLoadOp=VK_ATTACHMENT_LOAD_OP_DONT_CARE;attachments[1].stencilStoreOp=VK_ATTACHMENT_STORE_OP_DONT_CARE;attachments[1].initialLayout=VK_IMAGE_LAYOUT_UNDEFINED;attachments[1].finalLayout=VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL;
        VkAttachmentReference ref{0,VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL},depthRef{1,VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL};
        VkSubpassDescription sub{};sub.pipelineBindPoint=VK_PIPELINE_BIND_POINT_GRAPHICS;sub.colorAttachmentCount=1;sub.pColorAttachments=&ref;sub.pDepthStencilAttachment=&depthRef;
        VkSubpassDependency deps[2]{};deps[0].srcSubpass=VK_SUBPASS_EXTERNAL;deps[0].dstSubpass=0;deps[0].srcStageMask=VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT|VK_PIPELINE_STAGE_EARLY_FRAGMENT_TESTS_BIT;deps[0].dstStageMask=deps[0].srcStageMask;deps[0].dstAccessMask=VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT|VK_ACCESS_DEPTH_STENCIL_ATTACHMENT_WRITE_BIT;
        deps[1].srcSubpass=0;deps[1].dstSubpass=VK_SUBPASS_EXTERNAL;deps[1].srcStageMask=VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT|VK_PIPELINE_STAGE_LATE_FRAGMENT_TESTS_BIT;deps[1].dstStageMask=VK_PIPELINE_STAGE_BOTTOM_OF_PIPE_BIT;deps[1].srcAccessMask=VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT|VK_ACCESS_DEPTH_STENCIL_ATTACHMENT_WRITE_BIT;
        VkRenderPassCreateInfo rp{VK_STRUCTURE_TYPE_RENDER_PASS_CREATE_INFO};rp.attachmentCount=2;rp.pAttachments=attachments;rp.subpassCount=1;rp.pSubpasses=&sub;rp.dependencyCount=2;rp.pDependencies=deps;
        r=createRender(device,&rp,nullptr,&renderPass);if(r!=VK_SUCCESS){error="No se pudo crear render pass con profundidad";return false;}
        if(!createTriangleResources())return false;
        for(size_t n=0;n<views.size();++n){VkImageView fbAttachments[2]={views[n],depthViews[n]};VkFramebufferCreateInfo fi{VK_STRUCTURE_TYPE_FRAMEBUFFER_CREATE_INFO};fi.renderPass=renderPass;fi.attachmentCount=2;fi.pAttachments=fbAttachments;fi.width=extent.width;fi.height=extent.height;fi.layers=1;VkFramebuffer fb; r=createFb(device,&fi,nullptr,&fb);if(r!=VK_SUCCESS){error="No se pudo crear framebuffer con profundidad";return false;}framebuffers.push_back(fb);}
        VkCommandPoolCreateInfo pi{VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO}; pi.queueFamilyIndex=family; pi.flags=VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT;
        r=createPool(device,&pi,nullptr,&commandPool); if(r!=VK_SUCCESS) { error="No se pudo crear command pool"; return false; }
        commands.resize(imageN); VkCommandBufferAllocateInfo ai{VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO}; ai.commandPool=commandPool; ai.level=VK_COMMAND_BUFFER_LEVEL_PRIMARY; ai.commandBufferCount=imageN;
        r=allocCmd(device,&ai,commands.data()); if(r!=VK_SUCCESS) { error="No se pudieron reservar command buffers"; return false; }
        VkSemaphoreCreateInfo si{VK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO}; if(createSem(device,&si,nullptr,&acquired)!=VK_SUCCESS||createSem(device,&si,nullptr,&rendered)!=VK_SUCCESS) { error="No se pudieron crear semáforos"; return false; }
        VkFenceCreateInfo fenceInfo{VK_STRUCTURE_TYPE_FENCE_CREATE_INFO}; fenceInfo.flags=VK_FENCE_CREATE_SIGNALED_BIT;
        if(createFence(device,&fenceInfo,nullptr,&fence)!=VK_SUCCESS) { error="No se pudo crear fence"; return false; }
        return true;
    }
    bool createTriangleResources() {
        auto createShader=dev<PFN_vkCreateShaderModule>("vkCreateShaderModule");
        auto destroyShader=dev<PFN_vkDestroyShaderModule>("vkDestroyShaderModule");
        auto createLayout=dev<PFN_vkCreatePipelineLayout>("vkCreatePipelineLayout");
        auto createPipelines=dev<PFN_vkCreateGraphicsPipelines>("vkCreateGraphicsPipelines");
        auto createBuffer=dev<PFN_vkCreateBuffer>("vkCreateBuffer");
        auto getBufferReq=dev<PFN_vkGetBufferMemoryRequirements>("vkGetBufferMemoryRequirements");
        auto allocateMemory=dev<PFN_vkAllocateMemory>("vkAllocateMemory");
        auto bindBuffer=dev<PFN_vkBindBufferMemory>("vkBindBufferMemory");
        auto mapMemory=dev<PFN_vkMapMemory>("vkMapMemory");
        auto getMemoryProps=inst<PFN_vkGetPhysicalDeviceMemoryProperties>("vkGetPhysicalDeviceMemoryProperties");
        if(!createShader||!destroyShader||!createLayout||!createPipelines||!createBuffer||
           !getBufferReq||!allocateMemory||!bindBuffer||!mapMemory||!getMemoryProps) {
            error="Faltan funciones Vulkan para pipeline/vertex buffer"; return false;
        }
        VkShaderModule vert=VK_NULL_HANDLE, frag=VK_NULL_HANDLE;
        VkShaderModuleCreateInfo sm{VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO};
        sm.codeSize=sizeof(d3d9vk::shaders::kTriangleVertexSpv);
        sm.pCode=d3d9vk::shaders::kTriangleVertexSpv;
        VkResult r=createShader(device,&sm,nullptr,&vert);
        if(r!=VK_SUCCESS) { error="No se pudo crear shader vertex: "+std::to_string(r); return false; }
        sm.codeSize=sizeof(d3d9vk::shaders::kTriangleFragmentSpv);
        sm.pCode=d3d9vk::shaders::kTriangleFragmentSpv;
        r=createShader(device,&sm,nullptr,&frag);
        if(r!=VK_SUCCESS) { destroyShader(device,vert,nullptr); error="No se pudo crear shader fragment: "+std::to_string(r); return false; }
        VkPipelineLayoutCreateInfo li{VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO};
        r=createLayout(device,&li,nullptr,&triangleLayout);
        if(r!=VK_SUCCESS) { destroyShader(device,vert,nullptr); destroyShader(device,frag,nullptr); error="No se pudo crear pipeline layout"; return false; }
        VkPipelineShaderStageCreateInfo stages[2]{};
        stages[0].sType=VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO;
        stages[0].stage=VK_SHADER_STAGE_VERTEX_BIT; stages[0].module=vert; stages[0].pName="main";
        stages[1].sType=VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO;
        stages[1].stage=VK_SHADER_STAGE_FRAGMENT_BIT; stages[1].module=frag; stages[1].pName="main";
        VkVertexInputBindingDescription binding{0u,sizeof(d3d9vk::Vertex),VK_VERTEX_INPUT_RATE_VERTEX};
        VkVertexInputAttributeDescription attrs[2]={{0u,0u,VK_FORMAT_R32G32B32_SFLOAT,0u},
                                                    {1u,0u,VK_FORMAT_R8G8B8A8_UNORM,12u}};
        VkPipelineVertexInputStateCreateInfo vi{VK_STRUCTURE_TYPE_PIPELINE_VERTEX_INPUT_STATE_CREATE_INFO};
        vi.vertexBindingDescriptionCount=1; vi.pVertexBindingDescriptions=&binding;
        vi.vertexAttributeDescriptionCount=2; vi.pVertexAttributeDescriptions=attrs;
        VkPipelineInputAssemblyStateCreateInfo ia{VK_STRUCTURE_TYPE_PIPELINE_INPUT_ASSEMBLY_STATE_CREATE_INFO};
        ia.topology=VK_PRIMITIVE_TOPOLOGY_TRIANGLE_LIST;
        VkPipelineViewportStateCreateInfo vp{VK_STRUCTURE_TYPE_PIPELINE_VIEWPORT_STATE_CREATE_INFO};
        vp.viewportCount=1; vp.scissorCount=1;
        VkPipelineRasterizationStateCreateInfo rs{VK_STRUCTURE_TYPE_PIPELINE_RASTERIZATION_STATE_CREATE_INFO};
        rs.polygonMode=VK_POLYGON_MODE_FILL; rs.cullMode=VK_CULL_MODE_NONE;
        rs.frontFace=VK_FRONT_FACE_COUNTER_CLOCKWISE; rs.lineWidth=1.0f;
        VkPipelineMultisampleStateCreateInfo ms{VK_STRUCTURE_TYPE_PIPELINE_MULTISAMPLE_STATE_CREATE_INFO};
        ms.rasterizationSamples=VK_SAMPLE_COUNT_1_BIT;
        VkPipelineDepthStencilStateCreateInfo ds{VK_STRUCTURE_TYPE_PIPELINE_DEPTH_STENCIL_STATE_CREATE_INFO};
        ds.depthTestEnable=VK_TRUE;ds.depthWriteEnable=VK_TRUE;ds.depthCompareOp=VK_COMPARE_OP_LESS_OR_EQUAL;ds.depthBoundsTestEnable=VK_FALSE;ds.stencilTestEnable=VK_FALSE;
        VkPipelineColorBlendAttachmentState blend{};
        blend.colorWriteMask=VK_COLOR_COMPONENT_R_BIT|VK_COLOR_COMPONENT_G_BIT|VK_COLOR_COMPONENT_B_BIT|VK_COLOR_COMPONENT_A_BIT;
        VkPipelineColorBlendStateCreateInfo cb{VK_STRUCTURE_TYPE_PIPELINE_COLOR_BLEND_STATE_CREATE_INFO};
        cb.attachmentCount=1; cb.pAttachments=&blend;
        VkDynamicState dynamics[2]={VK_DYNAMIC_STATE_VIEWPORT,VK_DYNAMIC_STATE_SCISSOR};
        VkPipelineDynamicStateCreateInfo dyn{VK_STRUCTURE_TYPE_PIPELINE_DYNAMIC_STATE_CREATE_INFO};
        dyn.dynamicStateCount=2; dyn.pDynamicStates=dynamics;
        VkGraphicsPipelineCreateInfo pi{VK_STRUCTURE_TYPE_GRAPHICS_PIPELINE_CREATE_INFO};
        pi.stageCount=2; pi.pStages=stages; pi.pVertexInputState=&vi; pi.pInputAssemblyState=&ia;
        pi.pViewportState=&vp; pi.pRasterizationState=&rs; pi.pMultisampleState=&ms;pi.pDepthStencilState=&ds;
        pi.pColorBlendState=&cb; pi.pDynamicState=&dyn; pi.layout=triangleLayout; pi.renderPass=renderPass; pi.subpass=0;
        pi.basePipelineIndex=-1;
        r=createPipelines(device,VK_NULL_HANDLE,1,&pi,nullptr,&trianglePipeline);
        destroyShader(device,vert,nullptr); destroyShader(device,frag,nullptr);
        if(r!=VK_SUCCESS) { error="No se pudo crear pipeline de triángulos: "+std::to_string(r); return false; }
        VkBufferCreateInfo bi{VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO};
        bi.size=VkDeviceSize(d3d9vk::kMaxVertices*sizeof(d3d9vk::Vertex));
        bi.usage=VK_BUFFER_USAGE_VERTEX_BUFFER_BIT; bi.sharingMode=VK_SHARING_MODE_EXCLUSIVE;
        r=createBuffer(device,&bi,nullptr,&vertexBuffer);
        if(r!=VK_SUCCESS) { error="No se pudo crear vertex buffer: "+std::to_string(r); return false; }
        VkMemoryRequirements req{}; getBufferReq(device,vertexBuffer,&req);
        VkPhysicalDeviceMemoryProperties mp{}; getMemoryProps(physical,&mp);
        uint32_t memoryType=UINT32_MAX;
        for(uint32_t i=0;i<mp.memoryTypeCount;i++) {
            const VkMemoryPropertyFlags flags=mp.memoryTypes[i].propertyFlags;
            if((req.memoryTypeBits&(1u<<i)) &&
               (flags&(VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT|VK_MEMORY_PROPERTY_HOST_COHERENT_BIT))==
               (VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT|VK_MEMORY_PROPERTY_HOST_COHERENT_BIT)) { memoryType=i; break; }
        }
        if(memoryType==UINT32_MAX) { error="GPU sin memoria HOST_VISIBLE|HOST_COHERENT para vértices"; return false; }
        VkMemoryAllocateInfo mai{VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO};
        mai.allocationSize=req.size; mai.memoryTypeIndex=memoryType;
        r=allocateMemory(device,&mai,nullptr,&vertexMemory);
        if(r!=VK_SUCCESS) { error="No se pudo reservar memoria de vértices"; return false; }
        r=bindBuffer(device,vertexBuffer,vertexMemory,0);
        if(r!=VK_SUCCESS) { error="No se pudo enlazar memoria del vertex buffer"; return false; }
        r=mapMemory(device,vertexMemory,0,bi.size,0,&mappedVertices);
        if(r!=VK_SUCCESS||!mappedVertices) { error="No se pudo mapear vertex buffer"; return false; }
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
        const std::vector<d3d9vk::Vertex> vertices=d3d9vk::take_vertices();
        if(vertices.size()>d3d9vk::kMaxVertices) return "Vulkan: demasiados vértices";
        if(!vertices.empty() && mappedVertices)
            std::memcpy(mappedVertices,vertices.data(),vertices.size()*sizeof(d3d9vk::Vertex));
        VkClearValue clears[2]{};
        clears[0].color={{float((argb>>16)&0xFFu)/255.f,float((argb>>8)&0xFFu)/255.f,float(argb&0xFFu)/255.f,float((argb>>24)&0xFFu)/255.f}};
        clears[1].depthStencil={1.0f,0u};
        VkRenderPassBeginInfo ri{VK_STRUCTURE_TYPE_RENDER_PASS_BEGIN_INFO};ri.renderPass=renderPass;ri.framebuffer=framebuffers[index];ri.renderArea={{0,0},extent};ri.clearValueCount=2;ri.pClearValues=clears;
        cmdBeginRenderPass(commands[index],&ri,VK_SUBPASS_CONTENTS_INLINE);
        if(!vertices.empty() && trianglePipeline && vertexBuffer) {
            const d3d9vk::ViewportState guestViewport=d3d9vk::get_viewport(extent.width,extent.height);
            const float vx=float(guestViewport.x), vy=float(guestViewport.y);
            const float vw=float(guestViewport.width), vh=float(guestViewport.height);
            VkViewport viewport{vx,vy,vw,vh,guestViewport.min_z,guestViewport.max_z};
            const uint32_t sx=std::min(guestViewport.x,extent.width);
            const uint32_t sy=std::min(guestViewport.y,extent.height);
            const uint32_t sw=std::min(guestViewport.width,extent.width-sx);
            const uint32_t sh=std::min(guestViewport.height,extent.height-sy);
            if (!sw || !sh) {
                cmdEndRenderPass(commands[index]);
                return "Vulkan: viewport fuera del área visible";
            }
            VkRect2D scissor{{int32_t(sx),int32_t(sy)},{sw,sh}};
            const VkDeviceSize offset=0;
            cmdSetViewport(commands[index],0,1,&viewport);
            cmdSetScissor(commands[index],0,1,&scissor);
            cmdBindPipeline(commands[index],VK_PIPELINE_BIND_POINT_GRAPHICS,trianglePipeline);
            cmdBindVertexBuffers(commands[index],0,1,&vertexBuffer,&offset);
            cmdDraw(commands[index],uint32_t(vertices.size()),1,0,0);
        }
        cmdEndRenderPass(commands[index]);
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
        return vertices.empty() ? "OK · Vulkan clear" : "OK · Vulkan triángulos: "+std::to_string(vertices.size()/3u);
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
    std::string message="VULKAN_PRESENT_READY · Presentación Vulkan REAL activa\nGPU: "+std::string(props.deviceName)+"\nSwapchain: "+std::to_string(presenter.extent.width)+" × "+std::to_string(presenter.extent.height)+"\nRender pass, pipeline XYZ|DIFFUSE y presentación FIFO operativos.";
    return env->NewStringUTF(message.c_str());
}
extern "C" JNIEXPORT jstring JNICALL
Java_com_dovahkiin_emulator_VulkanSurfaceView_nativeRenderVulkanFrame(JNIEnv* env,jobject) {
    std::lock_guard<std::mutex> lock(presenter_mutex);
    std::string result=presenter.draw(); return env->NewStringUTF(result.c_str());
}
extern "C" JNIEXPORT void JNICALL
Java_com_dovahkiin_emulator_VulkanSurfaceView_nativeDestroyVulkan(JNIEnv*,jobject) { std::lock_guard<std::mutex> lock(presenter_mutex); presenter.cleanup(); }
