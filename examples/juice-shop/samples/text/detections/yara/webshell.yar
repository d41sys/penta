rule citrus_lab_webshell
{
    meta:
        description = "Marker of the inert lab web shell"
    strings:
        $marker = "CITRUS-LAB-WEBSHELL" ascii
        $sink = "shell_exec(" nocase
    condition:
        all of them
}
