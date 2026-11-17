/*
  Archivo de prueba estándar EICAR (inofensivo).
  A diferencia de la firma por hash, esta regla también detecta variantes con
  espacios o saltos de línea al final (el estándar permite hasta 128 bytes).
  La cadena está partida en dos para que este .yar no sea, él mismo, un EICAR.
*/
rule EICAR_Test_File
{
    meta:
        threat_name = "EICAR-Test-File"
        severity = "malicious"
        description = "Archivo de prueba estandar EICAR (inofensivo)"

    strings:
        $start = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$"
        $end = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"

    condition:
        $start at 0 and $end and filesize <= 128
}
