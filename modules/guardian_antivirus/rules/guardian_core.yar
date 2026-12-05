/*
 Guardian AI - Core YARA Rules
 ==============================
 Regras próprias do Guardian para validação do pipeline e heurísticas iniciais.

 Convenção:
 - severity: low | medium | high | critical
 - confidence: inteiro de 0 a 100
 - risk: inteiro/decimal representado como string quando necessário
*/

rule Guardian_Test_Marker
{
    meta:
        description = "Marcador inofensivo usado para validar o pipeline YARA do Guardian"
        severity = "high"
        confidence = 99
        risk = 9
        source = "guardian"
        family = "Guardian.Test"
        category = "test"

    strings:
        $marker = "GUARDIAN_TEST_SIGNATURE_7F21" ascii wide

    condition:
        $marker
}

rule Guardian_Suspicious_PowerShell_Downloader
{
    meta:
        description = "Combinação de PowerShell, codificação e recursos de download ou execução"
        severity = "high"
        confidence = 84
        risk = 7
        source = "guardian"
        category = "downloader"

    strings:
        $p1 = "powershell" ascii wide nocase
        $p2 = "-EncodedCommand" ascii wide nocase
        $p3 = "DownloadString" ascii wide nocase
        $p4 = "Invoke-WebRequest" ascii wide nocase
        $p5 = "Invoke-Expression" ascii wide nocase

    condition:
        $p1 and 2 of ($p2, $p3, $p4, $p5)
}

rule Guardian_Suspicious_Process_Injection_Strings
{
    meta:
        description = "Múltiplas APIs frequentemente relacionadas a injeção em processo"
        severity = "medium"
        confidence = 72
        risk = 6
        source = "guardian"
        category = "process_injection"

    strings:
        $a1 = "VirtualAlloc" ascii wide
        $a2 = "WriteProcessMemory" ascii wide
        $a3 = "CreateRemoteThread" ascii wide
        $a4 = "VirtualProtect" ascii wide

    condition:
        3 of ($a1, $a2, $a3, $a4)
}

rule Guardian_Suspicious_Office_Automation_Strings
{
    meta:
        description = "Combinação de indicadores de macro ou automação e execução"
        severity = "medium"
        confidence = 68
        risk = 5
        source = "guardian"
        category = "office_macro"

    strings:
        $m1 = "AutoOpen" ascii wide nocase
        $m2 = "Document_Open" ascii wide nocase
        $m3 = "Workbook_Open" ascii wide nocase
        $m4 = "CreateObject" ascii wide nocase
        $m5 = "WScript.Shell" ascii wide nocase
        $m6 = "Shell" ascii wide nocase

    condition:
        1 of ($m1, $m2, $m3) and 2 of ($m4, $m5, $m6)
}
