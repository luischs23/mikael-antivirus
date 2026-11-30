// Banco de pruebas del proveedor AMSI.
//
// Carga MikaelAmsi.dll exactamente como lo haría amsi.dll (DllGetClassObject ->
// IClassFactory -> IAntimalwareProvider) y le pide analizar lo que llega por la entrada
// estándar, envuelto en un IAmsiStream de mentira. Así se prueba la DLL sin registrarla
// en Windows y sin que intervenga Defender. Lo usa tests/test_amsi_native.py.
//
// Uso:
//   amsi_harness.exe <ruta absoluta a MikaelAmsi.dll> [opciones] < contenido
//     --utf16        convierte la entrada (UTF-8) a UTF-16, como hace PowerShell
//     --no-address   no expone CONTENT_ADDRESS (obliga a la DLL a usar Read)
//     --app NOMBRE   nombre de la aplicación (AMSI_ATTRIBUTE_APP_NAME)
//     --name NOMBRE  nombre del contenido (AMSI_ATTRIBUTE_CONTENT_NAME)
//
// Salida, una clave por línea: bad_clsid, busy_while_alive, display, scan_hr, result,
// elapsed_ms y unload. Código de salida 2 si la DLL no se pudo cargar.

#include <windows.h>
#include <amsi.h>
#include <fcntl.h>
#include <io.h>

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <string>
#include <utility>
#include <vector>

#include "guids.h"

namespace {

using GetClassObjectFn = HRESULT(STDAPICALLTYPE*)(REFCLSID, REFIID, LPVOID*);
using CanUnloadNowFn = HRESULT(STDAPICALLTYPE*)();

class FakeStream final : public IAmsiStream {
 public:
  FakeStream(std::wstring app, std::wstring name, std::vector<BYTE> content, bool expose_address)
      : app_(std::move(app)),
        name_(std::move(name)),
        content_(std::move(content)),
        expose_address_(expose_address) {}

  HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** object) override {
    if (object == nullptr) return E_POINTER;
    if (IsEqualIID(riid, __uuidof(IUnknown)) || IsEqualIID(riid, __uuidof(IAmsiStream))) {
      *object = static_cast<IAmsiStream*>(this);
      return S_OK;
    }
    *object = nullptr;
    return E_NOINTERFACE;
  }
  ULONG STDMETHODCALLTYPE AddRef() override { return 1; }   // vive en la pila de wmain
  ULONG STDMETHODCALLTYPE Release() override { return 1; }

  HRESULT STDMETHODCALLTYPE GetAttribute(AMSI_ATTRIBUTE attribute, ULONG size,
                                         unsigned char* data, ULONG* written) override {
    switch (attribute) {
      case AMSI_ATTRIBUTE_APP_NAME:
        return Copy(app_.c_str(), (app_.size() + 1) * sizeof(wchar_t), size, data, written);
      case AMSI_ATTRIBUTE_CONTENT_NAME:
        return Copy(name_.c_str(), (name_.size() + 1) * sizeof(wchar_t), size, data, written);
      case AMSI_ATTRIBUTE_CONTENT_SIZE: {
        const ULONGLONG value = content_.size();
        return Copy(&value, sizeof(value), size, data, written);
      }
      case AMSI_ATTRIBUTE_CONTENT_ADDRESS: {
        if (!expose_address_) return E_NOTIMPL;
        const BYTE* address = content_.data();
        return Copy(&address, sizeof(address), size, data, written);
      }
      case AMSI_ATTRIBUTE_SESSION: {
        const HAMSISESSION session = nullptr;
        return Copy(&session, sizeof(session), size, data, written);
      }
      default:
        return E_NOTIMPL;
    }
  }

  HRESULT STDMETHODCALLTYPE Read(ULONGLONG position, ULONG size, unsigned char* buffer,
                                 ULONG* read) override {
    if (buffer == nullptr || read == nullptr) return E_INVALIDARG;
    *read = 0;
    if (position >= content_.size()) return S_OK;
    const size_t offset = static_cast<size_t>(position);
    const size_t count = std::min<size_t>(size, content_.size() - offset);
    std::memcpy(buffer, content_.data() + offset, count);
    *read = static_cast<ULONG>(count);
    return S_OK;
  }

 private:
  static HRESULT Copy(const void* value, size_t length, ULONG size, unsigned char* data,
                      ULONG* written) {
    if (written == nullptr) return E_INVALIDARG;
    *written = static_cast<ULONG>(length);
    if (size < length) return E_NOT_SUFFICIENT_BUFFER;
    if (data == nullptr) return E_INVALIDARG;
    std::memcpy(data, value, length);
    return S_OK;
  }

  std::wstring app_;
  std::wstring name_;
  std::vector<BYTE> content_;
  bool expose_address_;
};

std::vector<BYTE> ReadStdin() {
  _setmode(_fileno(stdin), _O_BINARY);
  std::vector<BYTE> data;
  BYTE chunk[65536];
  size_t count = 0;
  while ((count = std::fread(chunk, 1, sizeof(chunk), stdin)) > 0) {
    data.insert(data.end(), chunk, chunk + count);
  }
  return data;
}

std::vector<BYTE> Utf8ToUtf16(const std::vector<BYTE>& utf8) {
  if (utf8.empty()) return {};
  const auto* text = reinterpret_cast<const char*>(utf8.data());
  const int length = static_cast<int>(utf8.size());
  const int chars = MultiByteToWideChar(CP_UTF8, 0, text, length, nullptr, 0);
  std::wstring wide(static_cast<size_t>(chars), L'\0');
  MultiByteToWideChar(CP_UTF8, 0, text, length, wide.data(), chars);
  std::vector<BYTE> bytes(wide.size() * sizeof(wchar_t));
  std::memcpy(bytes.data(), wide.data(), bytes.size());
  return bytes;
}

std::string Utf16ToUtf8(const wchar_t* text) {
  if (text == nullptr) return {};
  const int bytes = WideCharToMultiByte(CP_UTF8, 0, text, -1, nullptr, 0, nullptr, nullptr);
  if (bytes <= 1) return {};
  std::string result(static_cast<size_t>(bytes), '\0');
  WideCharToMultiByte(CP_UTF8, 0, text, -1, result.data(), bytes, nullptr, nullptr);
  result.resize(static_cast<size_t>(bytes) - 1);  // sin el NUL final
  return result;
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
  if (argc < 2) {
    std::fprintf(stderr, "uso: amsi_harness.exe <MikaelAmsi.dll> [--utf16] [--no-address] "
                         "[--app NOMBRE] [--name NOMBRE] < contenido\n");
    return 2;
  }
  std::wstring app = L"MikaelHarness";
  std::wstring name;
  bool utf16 = false;
  bool expose_address = true;
  for (int i = 2; i < argc; ++i) {
    const std::wstring option = argv[i];
    if (option == L"--utf16") {
      utf16 = true;
    } else if (option == L"--no-address") {
      expose_address = false;
    } else if (option == L"--app" && i + 1 < argc) {
      app = argv[++i];
    } else if (option == L"--name" && i + 1 < argc) {
      name = argv[++i];
    } else {
      std::fprintf(stderr, "opción desconocida\n");
      return 2;
    }
  }

  std::vector<BYTE> content = ReadStdin();
  if (utf16) content = Utf8ToUtf16(content);

  HMODULE module = LoadLibraryExW(
      argv[1], nullptr, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
  if (module == nullptr) {
    std::fprintf(stderr, "No se pudo cargar la DLL (error %lu)\n", GetLastError());
    return 2;
  }
  const auto get_class_object =
      reinterpret_cast<GetClassObjectFn>(GetProcAddress(module, "DllGetClassObject"));
  const auto can_unload =
      reinterpret_cast<CanUnloadNowFn>(GetProcAddress(module, "DllCanUnloadNow"));
  if (get_class_object == nullptr || can_unload == nullptr) {
    std::fprintf(stderr, "La DLL no exporta DllGetClassObject/DllCanUnloadNow\n");
    return 2;
  }

  // Un CLSID ajeno debe rechazarse con CLASS_E_CLASSNOTAVAILABLE.
  void* bogus = nullptr;
  const HRESULT bad = get_class_object(__uuidof(IUnknown), __uuidof(IClassFactory), &bogus);
  std::printf("bad_clsid=0x%08lX\n", static_cast<unsigned long>(bad));

  IClassFactory* factory = nullptr;
  HRESULT hr = get_class_object(mikael::CLSID_MikaelAmsiProvider, __uuidof(IClassFactory),
                                reinterpret_cast<void**>(&factory));
  if (FAILED(hr)) {
    std::fprintf(stderr, "DllGetClassObject falló: 0x%08lX\n", static_cast<unsigned long>(hr));
    return 2;
  }
  IAntimalwareProvider* provider = nullptr;
  hr = factory->CreateInstance(nullptr, __uuidof(IAntimalwareProvider),
                               reinterpret_cast<void**>(&provider));
  factory->Release();
  if (FAILED(hr)) {
    std::fprintf(stderr, "CreateInstance falló: 0x%08lX\n", static_cast<unsigned long>(hr));
    return 2;
  }
  std::printf("busy_while_alive=%s\n", can_unload() == S_FALSE ? "yes" : "no");

  LPWSTR display = nullptr;
  provider->DisplayName(&display);
  std::printf("display=%s\n", Utf16ToUtf8(display).c_str());

  FakeStream stream(app, name, std::move(content), expose_address);
  AMSI_RESULT result = AMSI_RESULT_CLEAN;
  LARGE_INTEGER frequency = {};
  LARGE_INTEGER start = {};
  LARGE_INTEGER end = {};
  QueryPerformanceFrequency(&frequency);
  QueryPerformanceCounter(&start);
  hr = provider->Scan(&stream, &result);
  QueryPerformanceCounter(&end);
  const double elapsed_ms =
      1000.0 * static_cast<double>(end.QuadPart - start.QuadPart) /
      static_cast<double>(frequency.QuadPart);
  std::printf("scan_hr=0x%08lX\nresult=%d\nelapsed_ms=%.1f\n", static_cast<unsigned long>(hr),
              static_cast<int>(result), elapsed_ms);

  provider->Release();
  std::printf("unload=%s\n", can_unload() == S_OK ? "ok" : "busy");
  FreeLibrary(module);
  return 0;
}
