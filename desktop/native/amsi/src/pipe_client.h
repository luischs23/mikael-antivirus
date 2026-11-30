// Cliente de la tubería con nombre que conecta la DLL con la app de Mikael.
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

#include "protocol.h"

namespace mikael {

struct ScanRequest {
  std::wstring app_name;      // p. ej. "PowerShell_C:\...\powershell.exe_10.0..."
  std::wstring content_name;  // ruta del script, si la hay
  const uint8_t* content = nullptr;
  size_t content_size = 0;
  bool truncated = false;
};

// Envía el contenido a la app y devuelve su decisión. Ante CUALQUIER problema (app
// cerrada, tiempo agotado, respuesta inválida...) devuelve Action::Allow: la DLL vive
// dentro de programas del usuario y nunca debe bloquearlos por un fallo propio.
protocol::Action QueryServer(const ScanRequest& request) noexcept;

}  // namespace mikael
