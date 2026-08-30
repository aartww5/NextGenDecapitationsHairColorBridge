#include "PCH.h"

namespace
{
    constexpr REL::Version kSupportedSkyrimVersion{ 1, 5, 97, 0 };

    // This is the installed NGD 1.4.3.0 binary in the user's MO2 instance.
    // SHA-256: 1DC1A3CA811135AC83CCE38A49EA100AECBACD1F2BB9D82881EE30335FA8DEF4
    constexpr std::uint32_t kExpectedNgdTimeDateStamp = 0x6916E2FA;
    constexpr std::uint32_t kExpectedNgdImageSize = 0x00229000;
    constexpr std::uintptr_t kOnDecapitateStep02Rva = 0x0004AFA0;

    constexpr std::array<std::uint8_t, 32> kExpectedStep02Prologue{
        0x48, 0x89, 0x5C, 0x24, 0x20,
        0x55, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57,
        0x48, 0x8D, 0x6C, 0x24, 0xE1,
        0x48, 0x81, 0xEC, 0xE0, 0x00, 0x00, 0x00,
        0x0F, 0x29, 0xB4, 0x24
    };

    constexpr std::uint16_t kDosSignature = 0x5A4D;
    constexpr std::uint32_t kNtSignature = 0x00004550;
    constexpr std::uint16_t kOptionalHeader64Magic = 0x020B;
    constexpr std::uint16_t kAmd64Machine = 0x8664;

    // NGD's private function is:
    // void Events::MainEvent::OnDecapitate_Step02(
    //     RE::Actor*, RE::Actor*, std::uint32_t, bool,
    //     const NGDecapitationsAPI::DecapitateParams&)
    // The fifth argument is ABI-passed as a pointer; its contents are opaque here.
    using OnDecapitateStep02 = void (*)(
        RE::Actor*,
        RE::Actor*,
        std::uint32_t,
        bool,
        const void*);

    OnDecapitateStep02 g_originalStep02 = nullptr;
    std::uintptr_t g_step02Address = 0;
    bool g_hookCreated = false;
    std::atomic_bool g_installed{ false };
    std::atomic_bool g_firstTransferLogged{ false };

    [[nodiscard]] bool InitializeLogging()
    {
        const auto directory = SKSE::log::log_directory();
        if (!directory) {
            return false;
        }

        try {
            const auto path = *directory / "NextGenDecapitationsHairColorBridge.log";
            auto sink = std::make_shared<spdlog::sinks::basic_file_sink_mt>(path.string(), true);
            auto log = std::make_shared<spdlog::logger>("global log", std::move(sink));
            log->set_level(spdlog::level::info);
            log->flush_on(spdlog::level::info);
            spdlog::set_default_logger(std::move(log));
            spdlog::set_pattern("[%Y-%m-%d %H:%M:%S.%e] [%l] %v");
        } catch (const spdlog::spdlog_ex&) {
            return false;
        }

        return true;
    }

    [[nodiscard]] bool MatchBytes(
        const std::uintptr_t a_address,
        const std::uint8_t* a_expected,
        const std::size_t a_size) noexcept
    {
        return std::memcmp(
                   reinterpret_cast<const void*>(a_address),
                   a_expected,
                   a_size) == 0;
    }

    [[nodiscard]] std::uint32_t ReadUInt32(const std::uintptr_t a_address) noexcept
    {
        std::uint32_t value{};
        std::memcpy(std::addressof(value), reinterpret_cast<const void*>(a_address), sizeof(value));
        return value;
    }

    [[nodiscard]] bool VerifyNgdModule(
        REX::W32::HMODULE a_module,
        std::uintptr_t& a_step02Address)
    {
        const auto moduleBase = reinterpret_cast<std::uintptr_t>(a_module);
        const auto* dosHeader = reinterpret_cast<const REX::W32::IMAGE_DOS_HEADER*>(moduleBase);
        if (dosHeader->magic != kDosSignature ||
            dosHeader->lfanew < static_cast<std::int32_t>(sizeof(REX::W32::IMAGE_DOS_HEADER)) ||
            dosHeader->lfanew > 0x1000) {
            SKSE::log::critical("NextGenDecapitations.dll has an invalid DOS header; no hook installed.");
            return false;
        }

        const auto ntAddress = moduleBase + static_cast<std::uintptr_t>(dosHeader->lfanew);
        const auto* ntHeader = reinterpret_cast<const REX::W32::IMAGE_NT_HEADERS64*>(ntAddress);
        const auto timeDateStamp = ReadUInt32(ntAddress + 8);
        if (ntHeader->signature != kNtSignature ||
            ntHeader->fileHeader.machine != kAmd64Machine ||
            ntHeader->optionalHeader.magic != kOptionalHeader64Magic ||
            ntHeader->optionalHeader.imageSize != kExpectedNgdImageSize ||
            timeDateStamp != kExpectedNgdTimeDateStamp) {
            SKSE::log::critical(
                "NextGenDecapitations.dll PE identity mismatch: expected timestamp 0x{:08X}, imageSize 0x{:X}; "
                "found timestamp 0x{:08X}, imageSize 0x{:X}. No hook installed.",
                kExpectedNgdTimeDateStamp,
                kExpectedNgdImageSize,
                timeDateStamp,
                ntHeader->optionalHeader.imageSize);
            return false;
        }

        const auto step02Address = moduleBase + kOnDecapitateStep02Rva;
        if (!MatchBytes(
                step02Address,
                kExpectedStep02Prologue.data(),
                kExpectedStep02Prologue.size())) {
            SKSE::log::critical(
                "NGD OnDecapitate_Step02 code signature mismatch at RVA 0x{:X}; no hook installed.",
                kOnDecapitateStep02Rva);
            return false;
        }

        a_step02Address = step02Address;
        SKSE::log::info(
            "Verified NGD 1.4.3.0: timestamp=0x{:08X}, imageSize=0x{:X}, Step02 RVA=0x{:X}.",
            timeDateStamp,
            ntHeader->optionalHeader.imageSize,
            kOnDecapitateStep02Rva);
        return true;
    }

    class GetHairColorCallback final : public RE::BSScript::IStackCallbackFunctor
    {
    public:
        explicit GetHairColorCallback(RE::ActorHandle a_head) :
            head(std::move(a_head))
        {}

        void operator()(RE::BSScript::Variable a_result) override
        {
            if (!a_result.IsInt()) {
                SKSE::log::warn("CustomHairColor.GetHairColor returned a non-integer value for an NGD head.");
                return;
            }

            const auto headHandle = head;
            const auto color = a_result.GetSInt();
            const auto taskInterface = SKSE::GetTaskInterface();
            if (!taskInterface) {
                SKSE::log::warn("SKSE task interface unavailable; head hair color was not applied.");
                return;
            }

            taskInterface->AddTask([headHandle, color]() mutable {
                const auto headActor = headHandle.get();
                if (!headActor) {
                    return;
                }

                auto* vm = RE::BSScript::Internal::VirtualMachine::GetSingleton();
                if (!vm) {
                    return;
                }

                RE::BSTSmartPointer<RE::BSScript::IStackCallbackFunctor> callback = nullptr;
                auto* args = RE::MakeFunctionArguments(headActor.get(), std::move(color));
                if (!vm->DispatchStaticCall(
                        RE::BSFixedString("CustomHairColor"),
                        RE::BSFixedString("SetHairColor"),
                        args,
                        callback)) {
                    SKSE::log::warn("CustomHairColor.SetHairColor dispatch failed for NGD head {:08X}.", headActor->GetFormID());
                    return;
                }

                SKSE::log::info(
                    "Applied Custom Hair Color 0x{:08X} to NGD head {:08X}.",
                    static_cast<std::uint32_t>(color),
                    headActor->GetFormID());
            });
        }

        void SetObject(const RE::BSTSmartPointer<RE::BSScript::Object>&) override {}

    private:
        RE::ActorHandle head;
    };

    void DispatchGetHairColor(RE::ActorHandle a_source, RE::ActorHandle a_head)
    {
        const auto sourceActor = a_source.get();
        if (!sourceActor) {
            return;
        }

        auto* vm = RE::BSScript::Internal::VirtualMachine::GetSingleton();
        if (!vm) {
            return;
        }

        RE::BSTSmartPointer<RE::BSScript::IStackCallbackFunctor> callback =
            RE::BSTSmartPointer<RE::BSScript::IStackCallbackFunctor>(new GetHairColorCallback(std::move(a_head)));
        auto* args = RE::MakeFunctionArguments(sourceActor.get());
        if (!vm->DispatchStaticCall(
                RE::BSFixedString("CustomHairColor"),
                RE::BSFixedString("GetHairColor"),
                args,
                callback)) {
            SKSE::log::warn("CustomHairColor.GetHairColor dispatch failed for actor {:08X}.", sourceActor->GetFormID());
        }
    }

    class HasCustomHairColorCallback final : public RE::BSScript::IStackCallbackFunctor
    {
    public:
        HasCustomHairColorCallback(RE::ActorHandle a_source, RE::ActorHandle a_head) :
            source(std::move(a_source)),
            head(std::move(a_head))
        {}

        void operator()(RE::BSScript::Variable a_result) override
        {
            if (!a_result.IsBool() || !a_result.GetBool()) {
                return;
            }

            const auto sourceHandle = source;
            const auto headHandle = head;
            const auto taskInterface = SKSE::GetTaskInterface();
            if (!taskInterface) {
                return;
            }

            taskInterface->AddTask([sourceHandle, headHandle]() {
                DispatchGetHairColor(sourceHandle, headHandle);
            });
        }

        void SetObject(const RE::BSTSmartPointer<RE::BSScript::Object>&) override {}

    private:
        RE::ActorHandle source;
        RE::ActorHandle head;
    };

    void DispatchHasCustomHairColor(RE::ActorHandle a_source, RE::ActorHandle a_head)
    {
        const auto sourceActor = a_source.get();
        if (!sourceActor) {
            return;
        }

        auto* vm = RE::BSScript::Internal::VirtualMachine::GetSingleton();
        if (!vm) {
            return;
        }

        RE::BSTSmartPointer<RE::BSScript::IStackCallbackFunctor> callback =
            RE::BSTSmartPointer<RE::BSScript::IStackCallbackFunctor>(
                new HasCustomHairColorCallback(std::move(a_source), std::move(a_head)));
        auto* args = RE::MakeFunctionArguments(sourceActor.get());
        if (!vm->DispatchStaticCall(
                RE::BSFixedString("CustomHairColor"),
                RE::BSFixedString("HasCustomHairColor"),
                args,
                callback)) {
            SKSE::log::warn("CustomHairColor.HasCustomHairColor dispatch failed for actor {:08X}.", sourceActor->GetFormID());
        }
    }

    void QueueHairColorTransfer(RE::Actor* a_source, RE::Actor* a_head)
    {
        if (!a_source || !a_head || a_source == a_head) {
            return;
        }

        const auto sourceHandle = a_source->GetHandle();
        const auto headHandle = a_head->GetHandle();
        const auto taskInterface = SKSE::GetTaskInterface();
        if (!taskInterface) {
            return;
        }

        taskInterface->AddTask([sourceHandle, headHandle]() {
            const auto sourceActor = sourceHandle.get();
            const auto headActor = headHandle.get();
            if (!sourceActor || !headActor) {
                return;
            }

            if (!g_firstTransferLogged.exchange(true, std::memory_order_relaxed)) {
                SKSE::log::info(
                    "Observed NGD decapitation pair actor {:08X} -> head {:08X}; querying Custom Hair Color.",
                    sourceActor->GetFormID(),
                    headActor->GetFormID());
            }

            DispatchHasCustomHairColor(sourceHandle, headHandle);
        });
    }

    void OnDecapitateStep02Hook(
        RE::Actor* a_source,
        RE::Actor* a_head,
        std::uint32_t a_arg3,
        bool a_arg4,
        const void* a_params)
    {
        g_originalStep02(a_source, a_head, a_arg3, a_arg4, a_params);
        QueueHairColorTransfer(a_source, a_head);
    }

    void RemoveCreatedHook() noexcept
    {
        if (g_hookCreated) {
            MH_DisableHook(reinterpret_cast<LPVOID>(g_step02Address));
            MH_RemoveHook(reinterpret_cast<LPVOID>(g_step02Address));
            g_hookCreated = false;
        }
    }

    [[nodiscard]] bool InstallHook()
    {
        if (g_installed.load(std::memory_order_acquire)) {
            return true;
        }

        if (!REX::W32::GetModuleHandleW(L"CustomHairColor.dll")) {
            SKSE::log::warn("CustomHairColor.dll is not loaded; bridge remains inactive.");
            return false;
        }

        const auto ngdModule = REX::W32::GetModuleHandleW(L"NextGenDecapitations.dll");
        if (!ngdModule) {
            SKSE::log::warn("NextGenDecapitations.dll is not loaded; bridge remains inactive.");
            return false;
        }

        if (!VerifyNgdModule(ngdModule, g_step02Address)) {
            return false;
        }

        const auto initializeStatus = MH_Initialize();
        if (initializeStatus != MH_OK && initializeStatus != MH_ERROR_ALREADY_INITIALIZED) {
            SKSE::log::critical(
                "MH_Initialize failed: {} ({}).",
                MH_StatusToString(initializeStatus),
                static_cast<int>(initializeStatus));
            return false;
        }

        const auto createStatus = MH_CreateHook(
            reinterpret_cast<LPVOID>(g_step02Address),
            reinterpret_cast<LPVOID>(&OnDecapitateStep02Hook),
            reinterpret_cast<LPVOID*>(&g_originalStep02));
        if (createStatus != MH_OK) {
            SKSE::log::critical(
                "MH_CreateHook failed for NGD Step02: {} ({}).",
                MH_StatusToString(createStatus),
                static_cast<int>(createStatus));
            return false;
        }
        g_hookCreated = true;

        const auto enableStatus = MH_EnableHook(reinterpret_cast<LPVOID>(g_step02Address));
        if (enableStatus != MH_OK) {
            SKSE::log::critical(
                "MH_EnableHook failed for NGD Step02: {} ({}).",
                MH_StatusToString(enableStatus),
                static_cast<int>(enableStatus));
            RemoveCreatedHook();
            return false;
        }

        g_installed.store(true, std::memory_order_release);
        SKSE::log::info(
            "Next-Gen Decapitations - Custom Hair Color Bridge installed; Step02 transfers are enabled.");
        return true;
    }

    void OnSKSEMessage(SKSE::MessagingInterface::Message* a_message)
    {
        if (a_message && a_message->type == SKSE::MessagingInterface::kPostLoad) {
            if (!InstallHook()) {
                SKSE::log::warn("Next-Gen Decapitations - Custom Hair Color Bridge is inactive.");
            }
        }
    }
}

SKSE_PLUGIN_LOAD(const SKSE::LoadInterface* a_skse)
{
    if (!InitializeLogging()) {
        return false;
    }

    SKSE::Init(a_skse, false);

    const auto runtime = REL::Module::get().version();
    SKSE::log::info("NextGenDecapitationsHairColorBridge 1.0.0 loading on Skyrim {}.", runtime);
    if (runtime != kSupportedSkyrimVersion) {
        SKSE::log::critical(
            "Unsupported Skyrim runtime: expected {}, found {}. Plugin load refused.",
            kSupportedSkyrimVersion,
            runtime);
        return false;
    }

    const auto messaging = SKSE::GetMessagingInterface();
    if (!messaging || !messaging->RegisterListener(OnSKSEMessage)) {
        SKSE::log::critical("Failed to register the SKSE messaging listener.");
        return false;
    }

    SKSE::log::info("SKSE listener registered; waiting for kPostLoad.");
    return true;
}
