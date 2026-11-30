// Identificador COM (CLSID) del proveedor AMSI de Mikael Antivirus.
//
// Es el mismo valor que AMSI_CLSID en protection/amsi_registration.py, que es quien lo
// registra en Windows. NUNCA debe cambiar: Windows lo usa para encontrar la DLL.
#pragma once

#include <guiddef.h>

namespace mikael {

// {5D3A9C47-8E21-4F6B-9B0D-2C7E41A86F13}
inline constexpr GUID CLSID_MikaelAmsiProvider = {
    0x5d3a9c47, 0x8e21, 0x4f6b, {0x9b, 0x0d, 0x2c, 0x7e, 0x41, 0xa8, 0x6f, 0x13}};

}  // namespace mikael
