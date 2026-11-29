set(VCPKG_TARGET_ARCHITECTURE arm64)
set(VCPKG_CRT_LINKAGE static)
set(VCPKG_LIBRARY_LINKAGE dynamic)

# Build ports with the same MSVC as lea.dll. On Visual Studio 2026 images the
# default toolset is v145 (14.5x); v14.44 is installed side by side.
set(VCPKG_PLATFORM_TOOLSET v143)
set(VCPKG_PLATFORM_TOOLSET_VERSION 14.44)

# Crypto++ is used only inside lea.dll and its vcpkg port supports static builds.
if(PORT STREQUAL "cryptopp")
    set(VCPKG_LIBRARY_LINKAGE static)
endif()
