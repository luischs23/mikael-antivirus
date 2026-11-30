// Proveedor AMSI de Mikael Antivirus.
//
// Windows (amsi.dll) crea este objeto COM dentro de cada proceso que analiza contenido:
// PowerShell, Windows Script Host (VBScript/JScript), macros de Office, .NET...
// En cada Scan() se lee el contenido del IAmsiStream y se le pregunta a la app de Mikael
// (pipe_client.cpp). La DLL no tiene motor propio: las firmas y reglas son las mismas
// que usa el resto del antivirus.

#include <windows.h>
#include <amsi.h>

#include <algorithm>
#include <atomic>
#include <new>
#include <string>
#include <vector>

#include "module.h"
#include "pipe_client.h"
#include "protocol.h"

namespace mikael {
namespace {

constexpr wchar_t kDisplayName[] = L"Mikael Antivirus";
constexpr ULONG kMaxAttributeBytes = 64 * 1024;

// Atributo de texto (nombre de la app, ruta del script...). Vacío si no existe.
std::wstring StringAttribute(IAmsiStream* stream, AMSI_ATTRIBUTE attribute) {
  ULONG needed = 0;
  const HRESULT probe = stream->GetAttribute(attribute, 0, nullptr, &needed);
  if (probe != E_NOT_SUFFICIENT_BUFFER || needed < sizeof(wchar_t) ||
      needed > kMaxAttributeBytes) {
    return {};
  }
  std::vector<wchar_t> buffer(needed / sizeof(wchar_t) + 1, L'\0');
  ULONG written = 0;
  if (FAILED(stream->GetAttribute(attribute, needed, reinterpret_cast<unsigned char*>(buffer.data()),
                                  &written))) {
    return {};
  }
  std::wstring value(buffer.data());  // hasta el primer NUL
  const size_t max_chars = protocol::kMaxNameBytes / sizeof(wchar_t);
  if (value.size() > max_chars) value.resize(max_chars);
  return value;
}

// Contenido a analizar. Si el programa lo tiene en memoria (lo normal) se usa esa
// dirección directamente; si no, se copia con Read().
bool ReadContent(IAmsiStream* stream, std::vector<BYTE>& copy, const BYTE*& data, size_t& size,
                 bool& truncated) {
  ULONGLONG total = 0;
  ULONG written = 0;
  if (FAILED(stream->GetAttribute(AMSI_ATTRIBUTE_CONTENT_SIZE, sizeof(total),
                                  reinterpret_cast<unsigned char*>(&total), &written))) {
    return false;
  }
  truncated = total > protocol::kMaxContentBytes;
  size = static_cast<size_t>(std::min<ULONGLONG>(total, protocol::kMaxContentBytes));

  PVOID address = nullptr;
  if (SUCCEEDED(stream->GetAttribute(AMSI_ATTRIBUTE_CONTENT_ADDRESS, sizeof(address),
                                     reinterpret_cast<unsigned char*>(&address), &written)) &&
      address != nullptr) {
    data = static_cast<const BYTE*>(address);
    return true;
  }

  copy.resize(size);
  ULONG read = 0;
  if (size > 0 && FAILED(stream->Read(0, static_cast<ULONG>(size), copy.data(), &read))) {
    return false;
  }
  copy.resize(std::min<size_t>(read, size));
  data = copy.data();
  size = copy.size();
  return true;
}

class Provider final : public IAntimalwareProvider {
 public:
  Provider() noexcept { ObjectCreated(); }
  Provider(const Provider&) = delete;
  Provider& operator=(const Provider&) = delete;

  // ------------------------------------------------------------------ IUnknown
  HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** object) override {
    if (object == nullptr) return E_POINTER;
    if (IsEqualIID(riid, __uuidof(IUnknown)) || IsEqualIID(riid, __uuidof(IAntimalwareProvider))) {
      *object = static_cast<IAntimalwareProvider*>(this);
      AddRef();
      return S_OK;
    }
    *object = nullptr;
    return E_NOINTERFACE;
  }

  ULONG STDMETHODCALLTYPE AddRef() override { return ++references_; }

  ULONG STDMETHODCALLTYPE Release() override {
    const ULONG remaining = --references_;
    if (remaining == 0) delete this;
    return remaining;
  }

  // ------------------------------------------------------- IAntimalwareProvider
  HRESULT STDMETHODCALLTYPE Scan(IAmsiStream* stream, AMSI_RESULT* result) override {
    if (stream == nullptr || result == nullptr) return E_INVALIDARG;
    *result = AMSI_RESULT_NOT_DETECTED;
    try {
      std::vector<BYTE> copy;
      const BYTE* data = nullptr;
      size_t size = 0;
      bool truncated = false;
      if (!ReadContent(stream, copy, data, size, truncated) || size == 0) return S_OK;

      ScanRequest request;
      request.app_name = StringAttribute(stream, AMSI_ATTRIBUTE_APP_NAME);
      request.content_name = StringAttribute(stream, AMSI_ATTRIBUTE_CONTENT_NAME);
      request.content = data;
      request.content_size = size;
      request.truncated = truncated;
      if (QueryServer(request) == protocol::Action::Block) *result = AMSI_RESULT_DETECTED;
    } catch (...) {
      // Fail-open: un error nuestro nunca debe impedir que el usuario trabaje.
    }
    return S_OK;
  }

  void STDMETHODCALLTYPE CloseSession(ULONGLONG /*session*/) override {}

  HRESULT STDMETHODCALLTYPE DisplayName(LPWSTR* display_name) override {
    if (display_name == nullptr) return E_INVALIDARG;
    // Texto estático, como en el ejemplo oficial de Microsoft: AMSI no lo libera.
    *display_name = const_cast<LPWSTR>(kDisplayName);
    return S_OK;
  }

 private:
  ~Provider() { ObjectDestroyed(); }

  std::atomic<ULONG> references_{1};
};

}  // namespace

HRESULT CreateProvider(REFIID riid, void** object) noexcept {
  if (object == nullptr) return E_POINTER;
  *object = nullptr;
  auto* provider = new (std::nothrow) Provider();
  if (provider == nullptr) return E_OUTOFMEMORY;
  const HRESULT hr = provider->QueryInterface(riid, object);
  provider->Release();  // si QueryInterface falló, esto lo destruye
  return hr;
}

}  // namespace mikael
