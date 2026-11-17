/*
  Scripts con comportamientos típicos de malware ("droppers" y "download cradles").
  Severidad "suspicious": algunos instaladores legítimos usan técnicas parecidas,
  así que el usuario decide.
*/

rule PowerShell_Hidden_EncodedCommand
{
    meta:
        threat_name = "Suspicious.PowerShell.HiddenEncoded"
        severity = "suspicious"
        description = "PowerShell en ventana oculta ejecutando un comando codificado en Base64"

    strings:
        $ps = "powershell" nocase
        $enc_long = "-encodedcommand" nocase
        $enc_short = /\s-e(nc?)?\s+[A-Za-z0-9+\/=]{40,}/ nocase
        $hidden = /-w(indowstyle)?\s+hidden/ nocase

    condition:
        filesize < 5MB and $ps and ($enc_long or $enc_short) and $hidden
}

rule PowerShell_Download_Cradle
{
    meta:
        threat_name = "Suspicious.PowerShell.DownloadExecute"
        severity = "suspicious"
        description = "Descarga codigo de Internet y lo ejecuta en memoria (IEX + WebClient)"

    strings:
        $download1 = "DownloadString" nocase
        $download2 = "Net.WebClient" nocase
        $exec1 = "IEX" nocase fullword
        $exec2 = "Invoke-Expression" nocase

    condition:
        filesize < 5MB and any of ($download*) and any of ($exec*)
}

rule WSH_Script_Dropper
{
    meta:
        threat_name = "Suspicious.Script.Dropper"
        severity = "suspicious"
        description = "Script VBS/JS que descarga un archivo, lo guarda en disco y puede ejecutarlo"

    strings:
        $shell = "WScript.Shell" nocase
        $http = /MSXML2\.(Server)?XMLHTTP/ nocase
        $stream = "ADODB.Stream" nocase
        $save = "SaveToFile" nocase

    condition:
        filesize < 2MB and all of them
}
