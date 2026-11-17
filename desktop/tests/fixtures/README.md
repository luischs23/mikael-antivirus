# Fixtures de prueba

- `signatures_sample.txt`: firmas de ejemplo para probar la importación. Son hashes de
  textos inofensivos, NO de malware.

## ¿Y el archivo EICAR?

EICAR es el archivo de prueba estándar de la industria antivirus: es texto ASCII
inofensivo que todos los antivirus detectan a propósito.

**No se guarda como archivo en el repositorio.** Si lo hiciéramos, Windows Defender lo
pondría en cuarentena al clonar el repo y las pruebas fallarían. En su lugar,
`tests/conftest.py` lo genera en memoria (partido en dos cadenas) y, solo para las pruebas
marcadas `eicar_disk`, lo escribe en una carpeta temporal. Si Defender lo intercepta,
esas pruebas se marcan como *skipped* (omitidas) en vez de fallar.

SHA-256 de EICAR: `275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f`
