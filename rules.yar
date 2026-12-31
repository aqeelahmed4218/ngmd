/*
  Signature rules for the scanner.

  meta.action decides how a match is used:
    "block" -> definitive: the file is blocked and quarantined immediately
    "warn"  -> hunting rule: adds heuristic points (can make a file suspicious,
               never blocks on its own). Use for things that are common in
               malware but also appear in some legitimate software.

  Keep conditions simple (strings, "N of them", "and"/"or", "at 0") so the
  built-in fallback matcher in yara_engine.py understands most of them.
  All test samples for these rules are harmless text (see tests/).
*/

rule EICAR_Test_File
{
    meta:
        description = "EICAR antivirus test string (harmless industry test file)"
        action = "block"
        family = "Test"
    strings:
        $eicar = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE"
    condition:
        $eicar
}

rule Ransom_Note_Strings
{
    meta:
        description = "Ransom-note wording: files encrypted + pay in crypto to decrypt"
        action = "block"
        family = "Ransomware"
    strings:
        $a = "your files have been encrypted" nocase
        $b = "bitcoin" nocase
        $c = "decrypt" nocase
        $d = "your important files" nocase
        $e = "tor browser" nocase
    condition:
        3 of them
}

rule PowerShell_Download_Cradle
{
    meta:
        description = "Script that downloads code and runs it straight from memory"
        action = "block"
        family = "Downloader"
    strings:
        $a = "DownloadString" nocase
        $b = "Invoke-Expression" nocase
        $c = "-EncodedCommand" nocase
        $d = "DownloadData" nocase
        $e = "IEX(" nocase
        $f = "IEX (" nocase
    condition:
        2 of them
}

rule PowerShell_Obfuscated_Payload
{
    meta:
        description = "PowerShell that decodes a Base64 blob and executes it"
        action = "warn"
        family = "Obfuscation"
    strings:
        $a = "FromBase64String" nocase
        $b = "Invoke-Expression" nocase
        $c = "IEX" nocase
        $d = "-enc " nocase
        $e = "Reflection.Assembly" nocase
    condition:
        $a and ($b or $c or $e) or ($d and $c)
}

rule AMSI_Bypass
{
    meta:
        description = "Attempts to switch off Windows' Antimalware Scan Interface (AMSI)"
        action = "block"
        family = "Defense evasion"
    strings:
        $a = "AmsiUtils" nocase
        $b = "amsiInitFailed" nocase
        $c = "AmsiScanBuffer" nocase
        $d = "amsi.dll" nocase
    condition:
        ($a and $b) or ($c and $d and $a)
}

rule Credential_Dumper_Mimikatz
{
    meta:
        description = "Strings of the Mimikatz password-dumping tool"
        action = "block"
        family = "Credential theft"
    strings:
        $a = "sekurlsa::logonpasswords" nocase ascii wide
        $b = "mimikatz" nocase ascii wide
        $c = "gentilkiwi" nocase ascii wide
        $d = "lsadump::sam" nocase ascii wide
    condition:
        2 of them
}

rule Reverse_Shell_Oneliner
{
    meta:
        description = "Command that hands a remote attacker an interactive shell"
        action = "block"
        family = "Backdoor"
    strings:
        $a = "bash -i >& /dev/tcp/" nocase
        $b = "nc -e /bin/sh" nocase
        $c = "nc -e cmd.exe" nocase
        $d = "System.Net.Sockets.TCPClient" nocase
        $e = "GetStream()" nocase
        $f = "/bin/sh -i" nocase
        $g = "pty.spawn(" nocase
        $h = "socket.socket(" nocase
    condition:
        $a or $b or $c or ($d and $e) or ($g and $h) or ($f and $h)
}

rule PHP_Webshell
{
    meta:
        description = "PHP code that runs whatever an attacker sends in a web request"
        action = "block"
        family = "Webshell"
    strings:
        $php = "<?php" nocase
        $e1 = "eval($_POST" nocase
        $e2 = "eval($_REQUEST" nocase
        $e3 = "eval(base64_decode(" nocase
        $e4 = "system($_GET" nocase
        $e5 = "assert($_POST" nocase
        $e6 = "shell_exec($_" nocase
    condition:
        $php and ($e1 or $e2 or $e3 or $e4 or $e5 or $e6)
}

rule Browser_Credential_Theft_Paths
{
    meta:
        description = "Refers to several browsers' saved-password and wallet files (info-stealer trait)"
        action = "warn"
        family = "Info stealer"
    strings:
        $a = "\\Google\\Chrome\\User Data" nocase ascii wide
        $b = "Login Data" ascii wide
        $c = "\\Mozilla\\Firefox\\Profiles" nocase ascii wide
        $d = "logins.json" ascii wide
        $e = "wallet.dat" nocase ascii wide
        $f = "\\Microsoft\\Edge\\User Data" nocase ascii wide
        $g = "Local State" ascii wide
        $h = "\\Telegram Desktop\\tdata" nocase ascii wide
    condition:
        4 of them
}

rule Crypto_Miner
{
    meta:
        description = "Cryptocurrency mining pool settings (cryptojacking)"
        action = "warn"
        family = "Miner"
    strings:
        $a = "stratum+tcp://" nocase ascii wide
        $b = "stratum+ssl://" nocase ascii wide
        $c = "xmrig" nocase ascii wide
        $d = "--donate-level" nocase ascii wide
        $e = "cryptonight" nocase ascii wide
    condition:
        2 of them
}

rule Office_Macro_AutoExec
{
    meta:
        description = "Office macro that runs automatically when the document opens and can start programs"
        action = "warn"
        family = "Macro"
    strings:
        $auto1 = "AutoOpen" nocase
        $auto2 = "Document_Open" nocase
        $auto3 = "Workbook_Open" nocase
        $auto4 = "Auto_Open" nocase
        $run1 = "Shell" nocase
        $run2 = "WScript.Shell" nocase
        $run3 = "CreateObject" nocase
        $vba = "Attribute VB_Name" nocase
    condition:
        $vba and ($auto1 or $auto2 or $auto3 or $auto4) and ($run1 or $run2 or $run3)
}

rule Packer_UPX
{
    meta:
        description = "Program compressed with the UPX packer (common in malware, also used legitimately)"
        action = "warn"
        family = "Packer"
    strings:
        $mz = "MZ"
        $u0 = "UPX0"
        $u1 = "UPX1"
        $u2 = "UPX!"
    condition:
        $mz at 0 and $u0 and ($u1 or $u2)
}

rule Shortcut_Launching_Script
{
    meta:
        description = "Windows shortcut (.lnk) that launches PowerShell/cmd/mshta (common phishing trick)"
        action = "warn"
        family = "Phishing"
    strings:
        $lnk = { 4C 00 00 00 01 14 02 00 }
        $p1 = "powershell" nocase ascii wide
        $p2 = "mshta" nocase ascii wide
        $p3 = "cmd.exe" nocase ascii wide
        $p4 = "wscript" nocase ascii wide
    condition:
        $lnk at 0 and ($p1 or $p2 or $p3 or $p4)
}
