#include "HACK_MW/CostumeMod.h"
#include "config/Config.h"
#include "HACK_MW/GameSdk.h"
#include "Tools/Tools.h"
#include "Tools/Il2Cpp.h"
#include "HACK_MW/IL2CppMini.h"
#include <android/log.h>
#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>
#include <unordered_map>
#include <vector>
#include <string>

// ── Offsets từ dump ──────────────────────────────────────────
// AvatarItem fields
#define OFF_AvatarItem_ID          0x10
#define OFF_AvatarItem_ModelID     0x14
#define OFF_AvatarItem_IsMainModel 0x18
#define OFF_AvatarItem_Quality     0x34
#define OFF_AvatarItem_Part        0x3c
#define OFF_AvatarItem_OfSuit      0x40
#define OFF_AvatarItem_Name        0x28

// PlayerAvatarComp fields
#define OFF_AvatarComp_mAvatarController  0x28
#define OFF_AvatarComp_avatarPartArray    0x50

// Player._AvatarComp
#define OFF_Player_AvatarComp  0x3f8

// Il2CppArray layout (ARM64: object header=0x18, length=int32_t@0x18, data@0x20)
#define OFF_ARRAY_LENGTH  0x18
#define OFF_ARRAY_DATA    0x20
// ─────────────────────────────────────────────────────────────

#define LOGI(...) __android_log_print(ANDROID_LOG_INFO,  "IL2CPP_SDK", __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, "IL2CPP_SDK", __VA_ARGS__)

// Safety cap: bất kỳ len nào lớn hơn giá trị này là pointer bị stale/corrupt
static constexpr int32_t kMaxPartCount = 256;

// ── Function pointers ────────────────────────────────────────
static void* (*s_GetAvatarCfg)(int id, void* method) = nullptr;

static void  (*orig_ChangeAvatar)(void* self, void* parts, void* method)  = nullptr;
static void  (*orig_RefreshAvatar)(void* self, void* ids, int layer,
                                    void* cb, bool forBattle, bool disableDyb,
                                    void* method)                          = nullptr;

// ── State ────────────────────────────────────────────────────
namespace CostumeMod {

static std::atomic<uintptr_t> g_lastAvatarComp{0};
// Cache method ptr từ hook để Apply() có thể gọi đúng ABI
static std::atomic<uintptr_t> g_cachedChangeMethod{0};

static std::vector<AvatarGroup> g_avatarGroups;
static std::mutex               g_scanMtx;
static std::atomic<bool>        g_scanDone{false};
static std::atomic<bool>        g_scanning{false};

// ── Helpers ──────────────────────────────────────────────────

static inline int readInt(void* obj, size_t off) {
    return *reinterpret_cast<int*>(reinterpret_cast<uintptr_t>(obj) + off);
}

static inline const char* readName(void* obj, size_t off) {
    // Tính offset từ non-null obj — kết quả không bao giờ null, bỏ dead check !p
    void** p = reinterpret_cast<void**>(reinterpret_cast<uintptr_t>(obj) + off);
    if (!*p) return nullptr;
    return reinterpret_cast<TuanIl2CppString*>(*p)->CString();
}

// IL2CPP lưu il2cpp_array_size_t là int32_t — dùng đúng kiểu để tránh đọc nhầm
// sang element đầu trên ARM64 (size_t=8 byte nhưng field chỉ 4 byte)
static inline int32_t readArrayLen(void* arr) {
    return *reinterpret_cast<int32_t*>(
        reinterpret_cast<uintptr_t>(arr) + OFF_ARRAY_LENGTH);
}

// Đọc avatarPartArray hiện tại thành vector
static std::vector<int> ReadCurrentParts(void* comp) {
    if (!comp) return {};
    void** pArr = reinterpret_cast<void**>(
        reinterpret_cast<uintptr_t>(comp) + OFF_AvatarComp_avatarPartArray);
    if (!pArr || !*pArr) return {};
    void* arr = *pArr;
    int32_t len = readArrayLen(arr);
    if (len <= 0 || len > kMaxPartCount) {
        LOGE("[CostumeMod] suspicious array len %d - possible stale pointer", len);
        return {};
    }
    int* data = reinterpret_cast<int*>(
        reinterpret_cast<uintptr_t>(arr) + OFF_ARRAY_DATA);
    return std::vector<int>(data, data + len);
}

// Remap theo cfg.CostumeMap: vector<pair<srcId, dstId>>
static std::vector<int> RemapParts(const std::vector<int>& parts) {
    if (!cfg.CostumeMod || parts.empty()) return parts;

    // Xây lookup map O(|map|) một lần thay vì O(|parts|×|map|) nested loop
    std::unordered_map<int, int> lut;
    lut.reserve(cfg.CostumeMap.size());
    for (auto& p : cfg.CostumeMap) lut[p.first] = p.second;

    std::vector<int> out = parts;
    for (auto& id : out) {
        auto it = lut.find(id);
        if (it != lut.end()) id = it->second;
    }
    return out;
}

// Tạo bản sao array trên heap để truyền cho ChangeAvatar mà không động vào
// managed array gốc. Mượn IL2CppObject header từ srcArray (klass*, monitor*)
// để tránh null vtable dereference trong callee.
// Caller chịu trách nhiệm delete[] cast về uint8_t*.
static void* MakeTempArray(const std::vector<int>& v, void* srcArray) {
    size_t total = OFF_ARRAY_DATA + v.size() * sizeof(int32_t);
    auto buf = std::make_unique<uint8_t[]>(total);

    // Copy object header (klass ptr + monitor word + bounds ptr) từ mảng sống
    // để callee thấy type pointer hợp lệ thay vì zero
    if (srcArray)
        memcpy(buf.get(), srcArray, OFF_ARRAY_LENGTH);

    *reinterpret_cast<int32_t*>(buf.get() + OFF_ARRAY_LENGTH) = (int32_t)v.size();
    int32_t* data = reinterpret_cast<int32_t*>(buf.get() + OFF_ARRAY_DATA);
    for (size_t i = 0; i < v.size(); i++) data[i] = v[i];
    return buf.release();
}

// ── Hooks ────────────────────────────────────────────────────

static void hook_ChangeAvatar(void* self, void* parts, void* method) {
    if (self)
        g_lastAvatarComp.store(reinterpret_cast<uintptr_t>(self));
    // Cache method ptr để Apply() có thể forward đúng
    if (method)
        g_cachedChangeMethod.store(reinterpret_cast<uintptr_t>(method));

    if (!cfg.CostumeMod || !parts || !orig_ChangeAvatar) {
        if (orig_ChangeAvatar) orig_ChangeAvatar(self, parts, method);
        return;
    }

    // Kiểm tra len kể cả khi mod đang bật — game có thể gọi ChangeAvatar(null/empty)
    int32_t len = readArrayLen(parts);
    if (len <= 0 || len > kMaxPartCount) {
        orig_ChangeAvatar(self, parts, method);
        return;
    }

    int32_t* data = reinterpret_cast<int32_t*>(
        reinterpret_cast<uintptr_t>(parts) + OFF_ARRAY_DATA);
    std::vector<int> original(data, data + len);
    auto remapped = RemapParts(original);

    if (remapped == original) {
        orig_ChangeAvatar(self, parts, method);
        return;
    }

    // Truyền bản sao — KHÔNG patch in-place vì GC có thể move managed array
    // trong khi orig_ChangeAvatar đang chạy, khiến restore loop ghi vào freed memory.
    // RAII đảm bảo buffer được giải phóng kể cả khi orig throw IL2CPP exception.
    std::unique_ptr<uint8_t[]> arr(
        static_cast<uint8_t*>(MakeTempArray(remapped, parts)));
    orig_ChangeAvatar(self, arr.get(), method);
}

static void hook_RefreshAvatar(void* self, void* ids, int layer,
                                void* cb, bool forBattle, bool disableDyb,
                                void* method) {
    if (orig_RefreshAvatar)
        orig_RefreshAvatar(self, ids, layer, cb, forBattle, disableDyb, method);
}

// ── Public API ───────────────────────────────────────────────

void Apply() {
    if (!cfg.CostumeMod) return;
    uintptr_t compU = g_lastAvatarComp.load();
    if (!compU || !orig_ChangeAvatar) return;

    void* comp = reinterpret_cast<void*>(compU);
    auto parts = ReadCurrentParts(comp);
    if (parts.empty()) return;

    auto remapped = RemapParts(parts);
    if (remapped == parts) return;

    // Lấy source array để mượn object header cho MakeTempArray
    void* srcArr = nullptr;
    void** pArr = reinterpret_cast<void**>(
        reinterpret_cast<uintptr_t>(comp) + OFF_AvatarComp_avatarPartArray);
    if (pArr) srcArr = *pArr;

    // Dùng cached method ptr thay vì nullptr để tránh vi phạm IL2CPP ABI
    void* method = reinterpret_cast<void*>(g_cachedChangeMethod.load());
    std::unique_ptr<uint8_t[]> arr(
        static_cast<uint8_t*>(MakeTempArray(remapped, srcArr)));
    orig_ChangeAvatar(comp, arr.get(), method);
}

void init() {
    // ConfigHelper::GetAvatarCfg(Int32) — argc=1
    s_GetAvatarCfg = reinterpret_cast<void*(*)(int, void*)>(
        Il2CppGetMethodOffset("Assembly-CSharp.dll", "", "ConfigHelper",
                              "GetAvatarCfg", 1));
    if (!s_GetAvatarCfg)
        LOGE("[CostumeMod] GetAvatarCfg not found - scan disabled");

    // PlayerAvatarComp::ChangeAvatar(Int32[]) — argc=1
    auto raw_Change = reinterpret_cast<void(*)(void*, void*, void*)>(
        Il2CppGetMethodOffset("Assembly-CSharp.dll", "", "PlayerAvatarComp",
                              "ChangeAvatar", 1));
    if (!raw_Change) {
        // fallback: thử subclass FP
        raw_Change = reinterpret_cast<void(*)(void*, void*, void*)>(
            Il2CppGetMethodOffset("Assembly-CSharp.dll", "", "PlayerAvatarFP",
                                  "ChangeAvatar", 1));
    }

    if (raw_Change) {
        Tools::Hook(reinterpret_cast<void*>(raw_Change),
                    reinterpret_cast<void*>(hook_ChangeAvatar),
                    reinterpret_cast<void**>(&orig_ChangeAvatar));
        LOGI("[CostumeMod] hooked ChangeAvatar @ %p", (void*)raw_Change);
    } else {
        LOGE("[CostumeMod] ChangeAvatar not found");
    }

    // MaleAvatarController::RefreshAvatar — argc=4
    // sig: (self, Int32[] ids, ELayer layer, CallBack cb, bool forBattle, bool disableDyb)
    auto raw_Refresh = reinterpret_cast<void(*)(void*, void*, int, void*,
                                                 bool, bool, void*)>(
        Il2CppGetMethodOffset("Assembly-CSharp.dll", "", "MaleAvatarController",
                              "RefreshAvatar", 4));
    if (raw_Refresh) {
        Tools::Hook(reinterpret_cast<void*>(raw_Refresh),
                    reinterpret_cast<void*>(hook_RefreshAvatar),
                    reinterpret_cast<void**>(&orig_RefreshAvatar));
        LOGI("[CostumeMod] hooked RefreshAvatar @ %p", (void*)raw_Refresh);
    } else {
        LOGE("[CostumeMod] RefreshAvatar not found");
    }
}

// ── ScanAllAvatars ───────────────────────────────────────────

std::mutex& GetScanMutex() { return g_scanMtx; }

// Thread-safe snapshot — caller không cần giữ mutex
std::vector<AvatarGroup> GetAvatarGroupsSnapshot() {
    std::unique_lock<std::mutex> lk(g_scanMtx);
    return g_avatarGroups;
}

// Legacy reference accessor — caller PHẢI giữ GetScanMutex() khi dùng
const std::vector<AvatarGroup>& GetAvatarGroups() { return g_avatarGroups; }

bool IsScanDone() { return g_scanDone.load(); }

void ScanAllAvatars() {
    if (g_scanning.exchange(true)) return;
    if (!s_GetAvatarCfg) { g_scanning.store(false); return; }

    // Attach thread vào IL2CPP runtime — bắt buộc khi gọi managed method từ
    // native thread không được runtime quản lý; thiếu bước này gây crash assertion
    auto* domain = il2cpp_domain_get();
    auto* ilThread = domain ? il2cpp_thread_attach(domain) : nullptr;

    struct Raw { int id, modelId, partType, ofSuit, quality; bool isMM; std::string name; };
    std::vector<Raw> all;
    // Reserve đủ lớn để tránh realloc liên tục qua ~100K iterations
    all.reserve(4096);

    auto tryId = [&](int id) {
        void* item = s_GetAvatarCfg(id, nullptr);
        if (!item) return;
        int part = readInt(item, OFF_AvatarItem_Part);
        if (part < 0 || part > 15 || part == APT_fake) return;
        int mid  = readInt(item, OFF_AvatarItem_ModelID);
        int suit = readInt(item, OFF_AvatarItem_OfSuit);
        int qual = readInt(item, OFF_AvatarItem_Quality);
        bool isMM = readInt(item, OFF_AvatarItem_IsMainModel) != 0;
        const char* s = readName(item, OFF_AvatarItem_Name);
        std::string nm = (s && s[0]) ? s : std::to_string(id);
        all.push_back({id, mid, part, suit, qual, isMM, nm});
    };

    // Range avatar loose parts: 20xxxxxxx
    for (int id = 20010001; id <= 20099999; id++) tryId(id);
    // Range suit: 21xxxxxxx
    for (int id = 21010001; id <= 21019999; id++) tryId(id);

    if (ilThread) il2cpp_thread_detach(ilThread);

    // Group theo (partType << 32 | modelId)
    std::unordered_map<int64_t, int> idx;
    std::vector<AvatarGroup> groups;
    idx.reserve(all.size());

    for (auto& a : all) {
        int km = (a.modelId > 0) ? a.modelId : a.id;
        int64_t key = ((int64_t)a.partType << 32) | (uint32_t)km;
        auto it = idx.find(key);
        if (it == idx.end()) {
            idx[key] = (int)groups.size();
            AvatarGroup g;
            g.modelId = km; g.partType = a.partType; g.baseName = a.name;
            g.skins.push_back({a.id, a.modelId, a.partType,
                                a.ofSuit, a.quality, a.isMM, a.name});
            groups.push_back(std::move(g));
        } else {
            groups[it->second].skins.push_back(
                {a.id, a.modelId, a.partType,
                 a.ofSuit, a.quality, a.isMM, a.name});
        }
    }

    {
        std::unique_lock<std::mutex> lk(g_scanMtx);
        g_avatarGroups = std::move(groups);
    }
    g_scanDone.store(true);
    g_scanning.store(false);
}

} // namespace CostumeMod
