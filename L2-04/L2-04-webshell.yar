/*
  L2-04 : Linux forensics and incident response
  Generic YARA rules for server-side web shells (PHP first). DEFENSIVE detection content.

  Idea: a web shell joins REQUEST INPUT to an EXECUTION or EVAL primitive, often hidden by encoding.
  These are heuristics, not signatures of one family. Expect false positives on admin tools
  (phpMyAdmin, Adminer, CMS updaters, backup plugins). Every hit is confirmed with file times,
  owner and access-log requests (chapter section 3.7).

  Usage (analysis station, read-only mounted image):
    yara -r -s L2-04-webshell.yar /mnt/l204/root/var/www/html
    yara -r -s -f L2-04-webshell.yar /mnt/l204/root/var/www/html        # -f fast matching mode
  -r recurse, -s print matching strings (shows WHY it matched), -f stop at first match per rule.

  Tested: syntax written for YARA 4.x. NOT executed in the writing environment; run "yara -w L2-04-webshell.yar /dev/null"
  once to check that the file compiles on your version.
  ATT&CK v20.1: T1505.003 (Server Software Component: Web Shell).
*/

rule L204_PHP_Input_To_Exec
{
    meta:
        description = "PHP file passing request input to a command-execution or eval function"
        author = "L2-04 handbook"
        date = "2027-02-01"
        attack = "T1505.003"
        fp = "admin consoles, deployment helpers"
    strings:
        $php    = "<?" ascii
        $in1    = "$_GET" ascii
        $in2    = "$_POST" ascii
        $in3    = "$_REQUEST" ascii
        $in4    = "$_COOKIE" ascii
        $in5    = "$_SERVER['HTTP_" ascii nocase
        $ex1    = /\bsystem\s*\(/ ascii
        $ex2    = /\bshell_exec\s*\(/ ascii
        $ex3    = /\bpassthru\s*\(/ ascii
        $ex4    = /\bproc_open\s*\(/ ascii
        $ex5    = /\bpopen\s*\(/ ascii
        $ex6    = /\bpcntl_exec\s*\(/ ascii
        $ex7    = /\bexec\s*\(/ ascii
        $ev1    = /\beval\s*\(/ ascii
        $ev2    = /\bassert\s*\(/ ascii
        $ev3    = /\bcreate_function\s*\(/ ascii
    condition:
        $php in (0..1024) and filesize < 200KB
        and any of ($in*)
        and any of ($ex*, $ev*)
}

rule L204_PHP_Encoded_Eval
{
    meta:
        description = "PHP file that decodes data and evaluates it (layered encoding)"
        author = "L2-04 handbook"
        date = "2027-02-01"
        attack = "T1505.003, T1027"
    strings:
        $php  = "<?" ascii
        $e1   = /eval\s*\(\s*(base64_decode|gzinflate|gzuncompress|str_rot13|gzdecode)\s*\(/ ascii nocase
        $e2   = /(base64_decode|gzinflate|gzuncompress|str_rot13)\s*\(\s*(base64_decode|gzinflate|gzuncompress|str_rot13)\s*\(/ ascii nocase
        $e3   = /assert\s*\(\s*(base64_decode|gzinflate|str_rot13)\s*\(/ ascii nocase
        $e4   = /preg_replace\s*\(\s*['"].{1,40}\/e['"]/ ascii
        $blob = /[A-Za-z0-9+\/]{600,}={0,2}/ ascii
    condition:
        $php in (0..1024) and filesize < 2MB
        and (any of ($e*) or ($blob and #blob < 5 and filesize < 100KB))
}

rule L204_Script_In_Image_Or_Upload
{
    meta:
        description = "PHP open tag inside a file whose header says it is an image (polyglot upload)"
        author = "L2-04 handbook"
        date = "2027-02-01"
        attack = "T1505.003, T1036.008"
    strings:
        $php = "<?php" ascii nocase
    condition:
        ( uint32be(0) == 0x89504E47            // PNG
          or uint16be(0) == 0xFFD8             // JPEG
          or uint32be(0) == 0x47494638 )       // GIF8
        and $php
}

rule L204_Small_Dynamic_Call
{
    meta:
        description = "Very small PHP file calling a variable function built from request input"
        author = "L2-04 handbook"
        date = "2027-02-01"
        attack = "T1505.003"
    strings:
        $php = "<?" ascii
        $v1  = /\$_(GET|POST|REQUEST|COOKIE)\s*\[[^\]]{1,40}\]\s*\(/ ascii
        $v2  = /\$\w{1,20}\s*=\s*\$_(GET|POST|REQUEST|COOKIE)[^;]{0,80};\s*\$\w{1,20}\s*\(/ ascii
    condition:
        $php in (0..256) and filesize < 4KB and any of ($v*)
}
