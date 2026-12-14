cmake_minimum_required(VERSION 3.16)
project(SecureVaultGUI CXX C)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

set(IMGUI_DIR ${CMAKE_SOURCE_DIR}/third_party/imgui)

# Argon2 reference implementation (CC0 / Apache-2.0), single-threaded build.
set(ARGON2_DIR ${CMAKE_SOURCE_DIR}/third_party/argon2)
add_library(argon2ref STATIC
    ${ARGON2_DIR}/src/argon2.c
    ${ARGON2_DIR}/src/core.c
    ${ARGON2_DIR}/src/ref.c
    ${ARGON2_DIR}/src/encoding.c
    ${ARGON2_DIR}/src/blake2/blake2b.c)
target_include_directories(argon2ref PUBLIC ${ARGON2_DIR}/include PRIVATE ${ARGON2_DIR}/src)
target_compile_definitions(argon2ref PRIVATE ARGON2_NO_THREADS)
set_target_properties(argon2ref PROPERTIES C_STANDARD 99)
target_compile_options(argon2ref PRIVATE -w)

set(SOURCES
    src/main.cpp
    src/vault.cpp
    src/kdf_argon2.cpp
    src/platform_args.cpp
    src/shellintegration.cpp
    src/filedialog.cpp
    src/generator.cpp
    src/updatecheck.cpp
    ${IMGUI_DIR}/imgui.cpp
    ${IMGUI_DIR}/imgui_draw.cpp
    ${IMGUI_DIR}/imgui_tables.cpp
    ${IMGUI_DIR}/imgui_widgets.cpp
    ${IMGUI_DIR}/imgui_demo.cpp
    ${IMGUI_DIR}/backends/imgui_impl_glfw.cpp
    ${IMGUI_DIR}/backends/imgui_impl_opengl3.cpp
)

if (WIN32)
    list(APPEND SOURCES src/vault_crypto_win.cpp)
    # Program icon. Skipped quietly if this toolchain has no resource compiler (windres).
    include(CheckLanguage)
    check_language(RC)
    if (CMAKE_RC_COMPILER)
        enable_language(RC)
        list(APPEND SOURCES resources/securevault.rc)
    endif()
else()
    list(APPEND SOURCES src/vault_crypto_openssl.cpp)
endif()

add_executable(securevault ${SOURCES})

# The update notifier (one HTTPS request to GitHub for the newest release, see src/updatecheck.hpp)
# is compiled in only when this is defined. A fork or private copy simply leaves it out.
target_compile_definitions(securevault PRIVATE SV_UPDATE_REPO="NotDeathcookie/securevault")

target_include_directories(securevault PRIVATE
    resources
    ${IMGUI_DIR}
    ${IMGUI_DIR}/backends
)

find_package(Threads REQUIRED)
target_link_libraries(securevault PRIVATE Threads::Threads argon2ref)

if (WIN32)
    # GLFW + OpenGL are supplied manually for the mingw cross build via
    # SECUREVAULT_GLFW_DIR; native Windows users with vcpkg should instead
    # `find_package(glfw3 CONFIG REQUIRED)` and link glfw.
    if (DEFINED SECUREVAULT_GLFW_DIR)
        target_include_directories(securevault PRIVATE ${SECUREVAULT_GLFW_DIR}/include)
        target_link_libraries(securevault PRIVATE
            ${SECUREVAULT_GLFW_DIR}/lib/libglfw3.a
            opengl32 gdi32 bcrypt ole32 uuid advapi32 winhttp
        )
    else()
        find_package(glfw3 CONFIG REQUIRED)
        target_link_libraries(securevault PRIVATE glfw opengl32 gdi32 bcrypt ole32 uuid advapi32 winhttp)
    endif()
    # Statically link the mingw runtime (libgcc/libstdc++/winpthread) so the
    # .exe runs on a stock Windows machine with no extra DLLs to install.
    target_link_options(securevault PRIVATE -static-libgcc -static-libstdc++ -static -mwindows)
else()
    find_package(PkgConfig REQUIRED)
    pkg_check_modules(GLFW REQUIRED glfw3)
    find_package(OpenSSL REQUIRED)
    find_package(OpenGL REQUIRED)

    target_include_directories(securevault PRIVATE ${GLFW_INCLUDE_DIRS})
    target_link_libraries(securevault PRIVATE
        ${GLFW_LIBRARIES}
        OpenSSL::Crypto
        OpenGL::GL
        dl
    )
endif()

target_compile_options(securevault PRIVATE -Wall -Wextra -Wno-unused-parameter)

# ---- Command-line version --------------------------------------------------
if (WIN32)
    set(CLI_CRYPTO_SRC src/vault_crypto_win.cpp)
else()
    set(CLI_CRYPTO_SRC src/vault_crypto_openssl.cpp)
endif()
add_executable(securevault-cli src/cli.cpp src/vault.cpp src/kdf_argon2.cpp src/generator.cpp ${CLI_CRYPTO_SRC})
target_include_directories(securevault-cli PRIVATE src)
target_link_libraries(securevault-cli PRIVATE Threads::Threads argon2ref)
if (WIN32)
    target_link_libraries(securevault-cli PRIVATE bcrypt shell32)
    target_link_options(securevault-cli PRIVATE -static-libgcc -static-libstdc++ -static)
else()
    find_package(OpenSSL REQUIRED)
    target_link_libraries(securevault-cli PRIVATE OpenSSL::Crypto)
endif()

# ---- Tests (crypto + file format) -----------------------------------------
# cmake -DSECUREVAULT_BUILD_TESTS=ON ..   then run ./vault_tests
option(SECUREVAULT_BUILD_TESTS "Build the crypto/file-format tests" OFF)
if (SECUREVAULT_BUILD_TESTS)
    if (WIN32)
        set(VAULT_CRYPTO_SRC src/vault_crypto_win.cpp)
    else()
        set(VAULT_CRYPTO_SRC src/vault_crypto_openssl.cpp)
    endif()
    add_executable(vault_tests tests/test_vault.cpp src/vault.cpp src/kdf_argon2.cpp src/generator.cpp ${VAULT_CRYPTO_SRC})
    target_include_directories(vault_tests PRIVATE src)
    target_link_libraries(vault_tests PRIVATE Threads::Threads argon2ref)
    if (WIN32)
        target_link_libraries(vault_tests PRIVATE bcrypt)
        target_link_options(vault_tests PRIVATE -static-libgcc -static-libstdc++ -static)
    else()
        find_package(OpenSSL REQUIRED)
        target_link_libraries(vault_tests PRIVATE OpenSSL::Crypto)
    endif()

    # Same engine, other test programs. The feature tests also cover the update-check logic
    # (no network is used), so they build updatecheck.cpp too.
    add_executable(feature_tests tests/test_features.cpp src/updatecheck.cpp src/vault.cpp src/kdf_argon2.cpp src/generator.cpp ${VAULT_CRYPTO_SRC})
    add_executable(mangle_tests tests/test_mangle.cpp src/vault.cpp src/kdf_argon2.cpp src/generator.cpp ${VAULT_CRYPTO_SRC})
    # Attack tests: planted links, guessable temp names, crafted archives, empty secrets, key file permissions.
    add_executable(security_tests tests/test_security.cpp src/vault.cpp src/kdf_argon2.cpp src/generator.cpp ${VAULT_CRYPTO_SRC})
    foreach(t feature_tests mangle_tests security_tests)
        target_include_directories(${t} PRIVATE src)
        target_link_libraries(${t} PRIVATE Threads::Threads argon2ref)
        if (WIN32)
            target_link_libraries(${t} PRIVATE bcrypt winhttp shell32)
            target_link_options(${t} PRIVATE -static-libgcc -static-libstdc++ -static)
        else()
            target_link_libraries(${t} PRIVATE OpenSSL::Crypto dl)
        endif()
    endforeach()
endif()
