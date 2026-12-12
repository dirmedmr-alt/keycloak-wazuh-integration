/*
  Local YARA rules, compiled together with YARA Forge core by setup-yara.sh.
  Add your own rules here.
*/

// Lab test rule: matches the EICAR antivirus test file (harmless, industry standard).
rule Local_EICAR_Test_File
{
  meta:
    description = "EICAR antivirus test file (harmless): proves the YARA pipeline works"
  strings:
    $eicar = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE"
  condition:
    $eicar at 28 and filesize < 128
}

// Shell script fetching a payload and piping it straight into a shell, from a temp folder
rule Local_Linux_Download_Pipe_Shell
{
  meta:
    description = "Script that downloads and runs a payload (curl/wget | sh)"
  strings:
    $a = /(curl|wget)[^\n|]{1,200}\|\s*(ba)?sh/
  condition:
    filesize < 100KB and $a
}
