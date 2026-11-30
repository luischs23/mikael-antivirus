// Protocolo entre la DLL (cliente) y la app de Mikael (servidor en Python).
//
// Debe coincidir EXACTAMENTE con protection/amsi_protocol.py. Todo va en little-endian
// por una tubería con nombre en modo bytes:
//
//   Petición:  RequestHeader (20 bytes)
//              nombre de la app        (UTF-16LE, app_name_bytes)
//              nombre del contenido    (UTF-16LE, content_name_bytes)
//              contenido               (bytes tal cual, content_bytes)
//   Respuesta: Response (8 bytes)
#pragma once

#include <cstdint>

namespace mikael::protocol {

inline constexpr uint32_t kRequestMagic = 0x31414B4D;   // "MKA1"
inline constexpr uint32_t kResponseMagic = 0x31524B4D;  // "MKR1"
inline constexpr uint16_t kVersion = 1;
inline constexpr uint16_t kFlagTruncated = 0x0001;  // el contenido superaba el límite

inline constexpr uint32_t kMaxNameBytes = 2048;
inline constexpr uint32_t kMaxContentBytes = 8u * 1024u * 1024u;  // 8 MiB

// Nombre de la tubería: kPipeBase + SID del usuario (cada usuario habla con SU app).
inline constexpr wchar_t kPipePrefix[] = L"\\\\.\\pipe\\MikaelAntivirus.";
inline constexpr wchar_t kPipeBase[] = L"\\\\.\\pipe\\MikaelAntivirus.Amsi.";

enum class Action : uint32_t {
  Allow = 0,     // limpio (o sin respuesta): se ejecuta
  Reported = 1,  // sospechoso: se ejecuta, pero la app lo registró y avisó
  Block = 2,     // malicioso: AMSI_RESULT_DETECTED, el programa no lo ejecuta
};

#pragma pack(push, 1)
struct RequestHeader {
  uint32_t magic;
  uint16_t version;
  uint16_t flags;
  uint32_t app_name_bytes;
  uint32_t content_name_bytes;
  uint32_t content_bytes;
};

struct Response {
  uint32_t magic;
  uint32_t action;
};
#pragma pack(pop)

static_assert(sizeof(RequestHeader) == 20, "La cabecera debe medir 20 bytes");
static_assert(sizeof(Response) == 8, "La respuesta debe medir 8 bytes");

}  // namespace mikael::protocol
