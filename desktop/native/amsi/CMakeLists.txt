# Proveedor AMSI de Mikael Antivirus (C++).
#
# Se compila dos veces, una por arquitectura (build.ps1 lo hace por ti):
#   cmake -S . -B out/build-x64 -G "Visual Studio 17 2022" -A x64
#   cmake -S . -B out/build-x86 -G "Visual Studio 17 2022" -A Win32
#
# Decisiones:
#  - CRT estático (/MT): la DLL se carga dentro de programas ajenos; así no depende de
#    que el equipo tenga instalado el "Visual C++ Redistributable".
#  - Endurecimiento: Control Flow Guard, ASLR, DEP y CET (x64). /W4 /WX: avisos = errores.
cmake_minimum_required(VERSION 3.20)
project(MikaelAmsi LANGUAGES CXX RC)

set(MIKAEL_VERSION "0.0.0" CACHE STRING "Versión de Mikael Antivirus (desktop/version.py)")
string(REPLACE "." "," MIKAEL_VERSION_COMMAS "${MIKAEL_VERSION}")

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")

configure_file(src/version.rc.in "${CMAKE_CURRENT_BINARY_DIR}/version.rc" @ONLY)

set(MIKAEL_DEFINITIONS UNICODE _UNICODE NOMINMAX _WIN32_WINNT=0x0A00 WINVER=0x0A00)
set(MIKAEL_COMPILE_OPTIONS /W4 /WX /permissive- /sdl /guard:cf /utf-8 /Zc:__cplusplus)
set(MIKAEL_LINK_OPTIONS /guard:cf /DYNAMICBASE /NXCOMPAT)
if(CMAKE_SIZEOF_VOID_P EQUAL 8)
  list(APPEND MIKAEL_LINK_OPTIONS /CETCOMPAT)
endif()

add_library(MikaelAmsi SHARED
  src/dllmain.cpp
  src/provider.cpp
  src/pipe_client.cpp
  src/mikael_amsi.def
  "${CMAKE_CURRENT_BINARY_DIR}/version.rc"
)
target_compile_definitions(MikaelAmsi PRIVATE ${MIKAEL_DEFINITIONS})
target_compile_options(MikaelAmsi PRIVATE ${MIKAEL_COMPILE_OPTIONS})
target_link_options(MikaelAmsi PRIVATE ${MIKAEL_LINK_OPTIONS})
target_link_libraries(MikaelAmsi PRIVATE advapi32)

# Banco de pruebas: carga la DLL como lo haría amsi.dll (no se distribuye).
add_executable(amsi_harness tests/harness.cpp)
target_include_directories(amsi_harness PRIVATE src)
target_compile_definitions(amsi_harness PRIVATE ${MIKAEL_DEFINITIONS})
target_compile_options(amsi_harness PRIVATE ${MIKAEL_COMPILE_OPTIONS})
target_link_options(amsi_harness PRIVATE ${MIKAEL_LINK_OPTIONS})
