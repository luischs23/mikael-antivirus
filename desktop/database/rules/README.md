# Reglas YARA

Cada archivo `.yar` o `.yara` de esta carpeta se carga al iniciar el motor. Un archivo con
errores de sintaxis se ignora (y se registra en el log) sin afectar a los demás.

## Metadatos que entiende Mikael Antivirus

```yara
rule Nombre_De_La_Regla
{
    meta:
        threat_name = "Familia.Variante"   // nombre visible para el usuario
        severity = "malicious"              // "malicious" o "suspicious" (por defecto)
        description = "Qué detecta"
    strings:
        $a = "texto"
    condition:
        $a
}
```

## Reglas incluidas

| Archivo | Detecta | Severidad |
|---------|---------|-----------|
| `eicar.yar` | Archivo de prueba EICAR y sus variantes | malicious |
| `scripts.yar` | PowerShell oculto con comando codificado, *download cradles* (IEX + WebClient), droppers VBS/JS | suspicious |

Esta carpeta se excluye automáticamente de los escaneos: los propios `.yar` contienen los
textos que buscan y se detectarían a sí mismos.
