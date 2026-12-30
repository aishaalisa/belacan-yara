rule Belacan_PHP_Webshell_Generic
{
  meta:
    author = "Belacan Blue Team"
    description = "Generic PHP webshell: eval/base64 or system/eval on user input"
  strings:
    $php = "<?php" nocase
    $e1 = "eval(base64_decode(" nocase
    $e2 = /system\s*\(\s*\$_(GET|POST|REQUEST)/ nocase
    $e3 = /eval\s*\(\s*\$_(GET|POST|REQUEST)/ nocase
  condition:
    $php and any of ($e*)
}
