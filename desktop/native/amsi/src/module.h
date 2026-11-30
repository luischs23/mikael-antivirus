// Funciones compartidas entre dllmain.cpp (fábrica COM) y provider.cpp (el proveedor).
#pragma once

#include <windows.h>

namespace mikael {

// Contador de objetos vivos: Windows solo descarga la DLL cuando llega a cero.
void ObjectCreated() noexcept;
void ObjectDestroyed() noexcept;

// Crea el proveedor AMSI y devuelve la interfaz pedida.
HRESULT CreateProvider(REFIID riid, void** object) noexcept;

}  // namespace mikael
