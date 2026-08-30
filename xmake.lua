set_xmakever("3.0.0")

set_project("NextGenDecapitationsHairColorBridge")
set_version("1.0.0")
set_languages("c++23")
set_arch("x64")

add_rules("mode.debug", "mode.releasedbg")

includes("extern/CommonLibVR")

target("minhook", function()
    set_kind("static")
    set_languages("c11")
    add_defines("_M_X64")
    add_defines("MH_STATIC", { public = true })
    add_files(
        "extern/minhook/src/buffer.c",
        "extern/minhook/src/hook.c",
        "extern/minhook/src/trampoline.c",
        "extern/minhook/src/hde/hde64.c"
    )
    add_includedirs("extern/minhook/include", { public = true })
    add_includedirs("extern/minhook/src")
end)

target("NextGenDecapitationsHairColorBridge", function()
    set_warnings("allextra", "error")

    add_rules("commonlibsse-ng.plugin", {
        name = "Next-Gen Decapitations - Custom Hair Color Bridge",
        author = "Retro",
        description = "Copies Custom Hair Color values to Next-Gen Decapitations heads",
        options = {
            address_library = true,
            struct_dependent = true
        }
    })

    add_files("src/**.cpp")
    add_deps("minhook")
    add_headerfiles("src/**.h")
    add_includedirs("src")
    set_pcxxheader("src/PCH.h")

    add_cxxflags(
        "cl::/permissive-",
        "cl::/Zc:preprocessor",
        "cl::/utf-8"
    )
end)
