// Cliente de la tubería con nombre: envía el contenido a la app de Mikael y espera su
// decisión.
//
// Regla de oro: ante CUALQUIER problema se permite el script ("fail-open"). Esta DLL
// vive dentro de PowerShell, Word, etc.; si fallara o se colgara, romperíamos programas
// del usuario. Por eso:
//   * Si la app no está abierta, CreateFileW falla al instante y se permite.
//   * Toda la conversación tiene un límite de tiempo (kIoTimeoutMs).
//   * Tras un fallo, durante kBackoffMs no se vuelve a intentar: si la app se colgara,
//     cada comando de PowerShell esperaría el límite completo.
//
// Seguridad:
//   * SECURITY_IDENTIFICATION: el servidor solo puede saber QUIÉN conecta, no actuar en
//     su nombre. Sin esto, un servidor falso podría suplantar a un PowerShell elevado.
//   * El servidor debe ejecutarse con el MISMO usuario que este proceso; si no, no se le
//     envía nada (el contenido de los scripts puede incluir contraseñas).

#include "pipe_client.h"

#include <windows.h>
#include <sddl.h>

#include <algorithm>
#include <atomic>
#include <cwchar>
#include <vector>

namespace mikael {
namespace {

using protocol::Action;

constexpr ULONGLONG kBusyWaitMs = 500;       // todas las instancias ocupadas: esperar un poco
constexpr ULONGLONG kIoTimeoutMs = 2000;     // envío + análisis + respuesta
constexpr ULONGLONG kBackoffMs = 10000;      // tras un fallo, no insistir durante 10 s
constexpr DWORD kOpenFlags =
    FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION;

std::atomic<ULONGLONG> g_skip_until{0};

class UniqueHandle {
 public:
  UniqueHandle() = default;
  explicit UniqueHandle(HANDLE handle) noexcept
      : handle_(handle == INVALID_HANDLE_VALUE ? nullptr : handle) {}
  ~UniqueHandle() {
    if (handle_ != nullptr) CloseHandle(handle_);
  }
  UniqueHandle(const UniqueHandle&) = delete;
  UniqueHandle& operator=(const UniqueHandle&) = delete;

  HANDLE get() const noexcept { return handle_; }
  explicit operator bool() const noexcept { return handle_ != nullptr; }

 private:
  HANDLE handle_ = nullptr;
};

bool ReadTokenUser(HANDLE token, std::vector<BYTE>& buffer) {
  DWORD needed = 0;
  GetTokenInformation(token, TokenUser, nullptr, 0, &needed);
  if (needed == 0) return false;
  buffer.resize(needed);
  return GetTokenInformation(token, TokenUser, buffer.data(), needed, &needed) != FALSE;
}

PSID SidOf(std::vector<BYTE>& token_user) {
  return reinterpret_cast<TOKEN_USER*>(token_user.data())->User.Sid;
}

struct Identity {
  std::vector<BYTE> token_user;  // TOKEN_USER del proceso
  std::wstring pipe_name;
  bool ok = false;
};

// Usuario del PROCESO (no del hilo: un hilo puede estar suplantando a otro usuario).
Identity LoadIdentity() {
  Identity identity;
  HANDLE raw = nullptr;
  if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw)) return identity;
  UniqueHandle token(raw);
  if (!ReadTokenUser(token.get(), identity.token_user)) return identity;

  LPWSTR sid_text = nullptr;
  if (!ConvertSidToStringSidW(SidOf(identity.token_user), &sid_text)) return identity;
  identity.pipe_name = std::wstring(protocol::kPipeBase) + sid_text;
  LocalFree(sid_text);

  // Solo para pruebas: otra tubería, pero siempre dentro de "MikaelAntivirus.". El
  // servidor sigue teniendo que pertenecer al mismo usuario (ver ServerIsSameUser).
  wchar_t custom[256] = {};
  const DWORD length = GetEnvironmentVariableW(L"MIKAEL_AMSI_PIPE", custom, ARRAYSIZE(custom));
  const size_t prefix = std::wcslen(protocol::kPipePrefix);
  if (length > prefix && length < ARRAYSIZE(custom) &&
      std::wcsncmp(custom, protocol::kPipePrefix, prefix) == 0) {
    identity.pipe_name.assign(custom, length);
  }
  identity.ok = true;
  return identity;
}

Identity& ProcessIdentity() {
  static Identity identity = LoadIdentity();  // C++11: inicialización segura entre hilos
  return identity;
}

bool ServerIsSameUser(HANDLE pipe, Identity& identity) {
  ULONG server_pid = 0;
  if (!GetNamedPipeServerProcessId(pipe, &server_pid)) return false;
  UniqueHandle process(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, server_pid));
  if (!process) return false;
  HANDLE raw = nullptr;
  if (!OpenProcessToken(process.get(), TOKEN_QUERY, &raw)) return false;
  UniqueHandle token(raw);
  std::vector<BYTE> server_user;
  if (!ReadTokenUser(token.get(), server_user)) return false;
  return EqualSid(SidOf(server_user), SidOf(identity.token_user)) != FALSE;
}

// Lee o escribe exactamente `size` bytes antes de `deadline` (GetTickCount64).
bool Transfer(HANDLE pipe, HANDLE event, bool write, void* buffer, DWORD size,
              ULONGLONG deadline) {
  auto* bytes = static_cast<BYTE*>(buffer);
  DWORD total = 0;
  while (total < size) {
    OVERLAPPED overlapped = {};
    overlapped.hEvent = event;
    ResetEvent(event);
    const DWORD chunk = size - total;
    const BOOL started = write ? WriteFile(pipe, bytes + total, chunk, nullptr, &overlapped)
                               : ReadFile(pipe, bytes + total, chunk, nullptr, &overlapped);
    if (!started && GetLastError() != ERROR_IO_PENDING) return false;

    const ULONGLONG now = GetTickCount64();
    const DWORD wait = now >= deadline ? 0 : static_cast<DWORD>(deadline - now);
    DWORD done = 0;
    if (WaitForSingleObject(event, wait) != WAIT_OBJECT_0) {
      CancelIoEx(pipe, &overlapped);
      // Esperar a que la cancelación termine: `overlapped` no puede desaparecer antes.
      GetOverlappedResult(pipe, &overlapped, &done, TRUE);
      return false;
    }
    if (!GetOverlappedResult(pipe, &overlapped, &done, FALSE) || done == 0) return false;
    total += done;
  }
  return true;
}

DWORD NameBytes(const std::wstring& name) {
  const size_t bytes = name.size() * sizeof(wchar_t);
  return static_cast<DWORD>(std::min<size_t>(bytes, protocol::kMaxNameBytes));
}

// Si todas las instancias están ocupadas, se espera a que se libere una. Otro proceso
// puede ganarnos la instancia libre, así que se reintenta hasta kBusyWaitMs.
HANDLE OpenPipe(const std::wstring& name) {
  const ULONGLONG deadline = GetTickCount64() + kBusyWaitMs;
  for (;;) {
    HANDLE pipe = CreateFileW(name.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                              OPEN_EXISTING, kOpenFlags, nullptr);
    if (pipe != INVALID_HANDLE_VALUE || GetLastError() != ERROR_PIPE_BUSY) return pipe;
    const ULONGLONG now = GetTickCount64();
    if (now >= deadline) return INVALID_HANDLE_VALUE;
    WaitNamedPipeW(name.c_str(), static_cast<DWORD>(deadline - now));
  }
}

Action Converse(HANDLE pipe, const ScanRequest& request) {
  UniqueHandle event(CreateEventW(nullptr, TRUE, FALSE, nullptr));
  if (!event) return Action::Allow;

  const DWORD content_bytes = static_cast<DWORD>(
      std::min<size_t>(request.content_size, protocol::kMaxContentBytes));
  protocol::RequestHeader header = {};
  header.magic = protocol::kRequestMagic;
  header.version = protocol::kVersion;
  header.flags = (request.truncated || content_bytes < request.content_size)
                     ? protocol::kFlagTruncated
                     : 0;
  header.app_name_bytes = NameBytes(request.app_name);
  header.content_name_bytes = NameBytes(request.content_name);
  header.content_bytes = content_bytes;

  const ULONGLONG deadline = GetTickCount64() + kIoTimeoutMs;
  protocol::Response response = {};
  const bool ok =
      Transfer(pipe, event.get(), true, &header, sizeof(header), deadline) &&
      Transfer(pipe, event.get(), true, const_cast<wchar_t*>(request.app_name.data()),
               header.app_name_bytes, deadline) &&
      Transfer(pipe, event.get(), true, const_cast<wchar_t*>(request.content_name.data()),
               header.content_name_bytes, deadline) &&
      Transfer(pipe, event.get(), true, const_cast<uint8_t*>(request.content), content_bytes,
               deadline) &&
      Transfer(pipe, event.get(), false, &response, sizeof(response), deadline);
  if (!ok) {
    g_skip_until.store(GetTickCount64() + kBackoffMs, std::memory_order_relaxed);
    return Action::Allow;
  }
  if (response.magic != protocol::kResponseMagic) return Action::Allow;
  switch (static_cast<Action>(response.action)) {
    case Action::Block:
      return Action::Block;
    case Action::Reported:
      return Action::Reported;
    default:
      return Action::Allow;
  }
}

}  // namespace

Action QueryServer(const ScanRequest& request) noexcept {
  try {
    if (GetTickCount64() < g_skip_until.load(std::memory_order_relaxed)) return Action::Allow;
    Identity& identity = ProcessIdentity();
    if (!identity.ok) return Action::Allow;

    UniqueHandle pipe(OpenPipe(identity.pipe_name));
    if (!pipe) return Action::Allow;  // la app no está abierta: no se bloquea nada
    if (!ServerIsSameUser(pipe.get(), identity)) return Action::Allow;
    return Converse(pipe.get(), request);
  } catch (...) {  // p. ej. std::bad_alloc: nunca debe escapar de la DLL
    return Action::Allow;
  }
}

}  // namespace mikael
