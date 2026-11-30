// Punto de entrada de la DLL y fábrica COM.
//
// Windows no "llama" a nuestro código directamente: amsi.dll busca nuestro CLSID en el
// registro (lo registra protection/amsi_registration.py), carga esta DLL y llama a
// DllGetClassObject para obtener una fábrica, y con ella crea el proveedor.
//
// No hay DllRegisterServer: el registro lo hace la app ("amsi install"), que además
// copia la DLL a una carpeta protegida de Archivos de programa.

#include <windows.h>
#include <unknwn.h>

#include <atomic>

#include "guids.h"
#include "module.h"

namespace mikael {
namespace {

std::atomic<long> g_objects{0};
std::atomic<long> g_locks{0};

// Fábrica estática: vive tanto como la DLL. Sus referencias solo cuentan para impedir
// que Windows descargue la DLL mientras alguien la usa.
class ClassFactory final : public IClassFactory {
 public:
  HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** object) override {
    if (object == nullptr) return E_POINTER;
    if (IsEqualIID(riid, __uuidof(IUnknown)) || IsEqualIID(riid, __uuidof(IClassFactory))) {
      *object = static_cast<IClassFactory*>(this);
      AddRef();
      return S_OK;
    }
    *object = nullptr;
    return E_NOINTERFACE;
  }

  ULONG STDMETHODCALLTYPE AddRef() override {
    ObjectCreated();
    return 2;
  }

  ULONG STDMETHODCALLTYPE Release() override {
    ObjectDestroyed();
    return 1;
  }

  HRESULT STDMETHODCALLTYPE CreateInstance(IUnknown* outer, REFIID riid, void** object) override {
    if (object == nullptr) return E_POINTER;
    *object = nullptr;
    if (outer != nullptr) return CLASS_E_NOAGGREGATION;
    return CreateProvider(riid, object);
  }

  HRESULT STDMETHODCALLTYPE LockServer(BOOL lock) override {
    if (lock) {
      ++g_locks;
    } else {
      --g_locks;
    }
    return S_OK;
  }
};

ClassFactory g_factory;

}  // namespace

void ObjectCreated() noexcept { ++g_objects; }
void ObjectDestroyed() noexcept { --g_objects; }

bool CanUnload() noexcept { return g_objects.load() == 0 && g_locks.load() == 0; }

HRESULT GetFactory(REFCLSID clsid, REFIID riid, void** object) noexcept {
  if (object == nullptr) return E_POINTER;
  *object = nullptr;
  if (!IsEqualCLSID(clsid, CLSID_MikaelAmsiProvider)) return CLASS_E_CLASSNOTAVAILABLE;
  return g_factory.QueryInterface(riid, object);
}

}  // namespace mikael

BOOL APIENTRY DllMain(HMODULE module, DWORD reason, LPVOID /*reserved*/) {
  if (reason == DLL_PROCESS_ATTACH) DisableThreadLibraryCalls(module);
  return TRUE;
}

STDAPI DllGetClassObject(REFCLSID clsid, REFIID riid, LPVOID* object) {
  return mikael::GetFactory(clsid, riid, object);
}

STDAPI DllCanUnloadNow() { return mikael::CanUnload() ? S_OK : S_FALSE; }
