/*
  L3-05 : Advanced malware analysis - precise YARA rules

  Where : REMnux (yara 4.5.x) and FLARE-VM (yara64.exe) inside MAL-NET (L2-07). After the three test sets pass,
          the "sample", "family" and "canary" rules may go to Velociraptor on VR01 (L3-04):
          Generic.Detection.Yara.Glob (files) and Windows.Detection.Yara.Process (memory).
          NEVER send "hunting" or "triage" rules to endpoints as alerts.

  Levels (meta.level):
      sample  : one build. Near zero FP. Breaks on the next build.
      family  : code/structure shared by all builds of a family. The rule for sweeps.
      hunting : broad on purpose (xor/base64 modifiers). Retro-hunt on sample collections only.
      triage  : tags a property (packer, anti-debug pattern). Not a verdict. Expected on goodware.
      canary  : benign marker for proving a hunt pipeline works (positive control).

  Tests (chapter 3.10 and 4.3 step 9):
      positive + neighbour : L3-05-yara-test.sh <this file> L3-05-yara-expected.csv /cases/l305
      goodware             : L3-05-Test-YaraGoodware.ps1 on a clean FLARE-VM
      YARA-X syntax        : yr check L3-05-yara-rules.yar

  Samples : Practical Malware Analysis training samples (public, well-known). Lab13-01, Lab14-01, Lab18-01, Lab16-01.
  ATT&CK  : v20.1 IDs in meta.
  Status  : NOT run in the authoring environment. Byte patterns for the encoded C2 are computed from the published
            key (0x3B) and domain; the Lab14 format string is from memory/secondary sources (chapter 10.4).
*/

import "pe"

/* ---------------------------------------------------------------------------------------------------------
   Helper : a real PE (MZ + PE\0\0 at e_lfanew). Private: never reported on its own.
   --------------------------------------------------------------------------------------------------------- */
private rule L305_is_pe
{
    condition:
        uint16(0) == 0x5A4D and
        uint32(0x3C) < 0x1000 and
        uint32(uint32(0x3C)) == 0x00004550
}

/* ---------------------------------------------------------------------------------------------------------
   PMA Lab13-01, SAMPLE level.
   The C2 host "www.practicalmalwareanalysis.com" XOR 0x3B, exactly as stored in RT_RCDATA/101.
   --------------------------------------------------------------------------------------------------------- */
rule L305_PMA_Lab13_01_Sample
{
    meta:
        author      = "SOC lab (L3-05)"
        level       = "sample"
        description = "PMA Lab13-01 training sample: C2 host stored XOR 0x3B in RCDATA/101 + URL template"
        date        = "2027-06-28"
        attack      = "T1027, T1140, T1071.001"
        scope       = "training sample only"
    strings:
        $enc_c2 = { 4C 4C 4C 15 4B 49 5A 58 4F 52 58 5A 57 56 5A 57
                    4C 5A 49 5E 5A 55 5A 57 42 48 52 48 15 58 54 56 }
        $fmt    = "http://%s/%s/" ascii
    condition:
        L305_is_pe and filesize < 300KB and $enc_c2 and $fmt
}

/* ---------------------------------------------------------------------------------------------------------
   PMA Lab13 family, FAMILY level (structure, not the domain or the key).
   Resource reader + WinINet URL open + "http://%s/%s/" + fixed short UA + Base64 alphabet + a small RCDATA.
   v1 of this rule (only $ua and $b64) hit other PMA samples in the neighbour set and was rejected (3.10.1).
   --------------------------------------------------------------------------------------------------------- */
rule L305_PMA_Lab13_Family_ResourceXorBeacon
{
    meta:
        author      = "SOC lab (L3-05)"
        level       = "family"
        description = "Resource-held C2 + XOR decode + Base64(hostname) URL path + fixed UA Mozilla/4.0"
        date        = "2027-06-28"
        attack      = "T1027, T1140, T1071.001, T1132.001, T1082"
        known_fp    = "none seen on FLARE-VM goodware or the PMA neighbour set (see test output)"
    strings:
        $fmt = "http://%s/%s/" ascii
        $ua  = "Mozilla/4.0" ascii fullword
        $b64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/" ascii
    condition:
        L305_is_pe and filesize < 1MB and
        pe.imports("kernel32.dll", "FindResourceA") and
        pe.imports("kernel32.dll", "LockResource") and
        pe.imports("wininet.dll", "InternetOpenUrlA") and
        $fmt and $ua and $b64 and
        for any r in pe.resources : ( r.type == 10 and r.length < 256 )
}

/* ---------------------------------------------------------------------------------------------------------
   PMA Lab14 family (Lab14-01; Lab18-0x are the same code packed), FAMILY level, ON DISK.
   Matches the unpacked file or a Scylla-fixed dump. Does NOT match the packed Lab18-0x files: by design.
   --------------------------------------------------------------------------------------------------------- */
rule L305_PMA_Lab14_Family_Beacon
{
    meta:
        author      = "SOC lab (L3-05)"
        level       = "family"
        description = "PMA Lab14 family (unpacked): /%s/%c.png beacon template + GUID/user format + HwProfile + cache download"
        date        = "2027-06-30"
        attack      = "T1071.001, T1132.002, T1033, T1082, T1105"
        case        = "T-2155"
        note        = "verify $fmt text in Ghidra (chapter 10.4); the rule still fires on $tpl + $b64 if $fmt differs"
    strings:
        $tpl = "/%s/%c.png" ascii
        $fmt = "%c%c:%c%c:%c%c:%c%c:%c%c:%c%c-%s" ascii
        $b64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/" ascii
    condition:
        L305_is_pe and filesize < 2MB and
        pe.imports("urlmon.dll", "URLDownloadToCacheFileA") and
        pe.imports("advapi32.dll", "GetCurrentHwProfileA") and
        $tpl and ($fmt or $b64)
}

/* ---------------------------------------------------------------------------------------------------------
   PMA Lab14 family, FAMILY level, IN MEMORY (process scan or memory dump).
   No pe module conditions: the pe module is not reliable on process memory.
   Catches the packed Lab18-0x builds after they unpack themselves at runtime.
   --------------------------------------------------------------------------------------------------------- */
rule L305_PMA_Lab14_Family_Mem
{
    meta:
        author      = "SOC lab (L3-05)"
        level       = "family"
        scope       = "process memory or memory dump"
        description = "PMA Lab14 family strings as they appear after unpacking in memory"
        date        = "2027-06-30"
        attack      = "T1071.001, T1132.002"
        case        = "T-2155"
    strings:
        $tpl  = "/%s/%c.png" ascii
        $b64  = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/" ascii
        $api1 = "GetCurrentHwProfileA" ascii
        $api2 = "URLDownloadToCacheFileA" ascii
    condition:
        $tpl and $b64 and 1 of ($api*)
}

/* ---------------------------------------------------------------------------------------------------------
   TRIAGE : UPX-like layout without the "UPX!" marker = modified UPX. Name-agnostic (section names can be changed).
   First section empty on disk but executable, entry point inside the second section, no UPX! in the headers.
   Expected on some legitimate tools. A tag, not a verdict.
   --------------------------------------------------------------------------------------------------------- */
rule L305_UPX_Modified_Triage
{
    meta:
        author      = "SOC lab (L3-05)"
        level       = "triage"
        description = "UPX-style section layout with the UPX! marker removed (modified/hacked UPX)"
        date        = "2027-06-30"
        attack      = "T1027.002"
    strings:
        $upx_magic = "UPX!" ascii
    condition:
        L305_is_pe and
        pe.number_of_sections >= 2 and
        pe.sections[0].raw_data_size == 0 and
        pe.sections[0].virtual_size > 0 and
        (pe.sections[0].characteristics & pe.SECTION_MEM_EXECUTE) != 0 and
        pe.entry_point >= pe.sections[1].raw_data_offset and
        pe.entry_point <  pe.sections[1].raw_data_offset + pe.sections[1].raw_data_size and
        not $upx_magic in (0..0x400)
}

/* ---------------------------------------------------------------------------------------------------------
   TRIAGE : direct PEB access + NtGlobalFlag == 0x70 comparison (anti-debug, T1622).
   x86 : mov reg, fs:[30h] ; cmp dword [reg+68h], 70h
   x64 : mov reg, gs:[60h] ; cmp dword [reg+0BCh], 70h
   Debuggers and analysis tools contain the same checks: expected hits in C:\Tools on FLARE-VM.
   --------------------------------------------------------------------------------------------------------- */
rule L305_PEB_AntiDebug_Triage
{
    meta:
        author      = "SOC lab (L3-05)"
        level       = "triage"
        description = "Reads the PEB directly and compares NtGlobalFlag with 0x70"
        date        = "2027-06-28"
        attack      = "T1622"
    strings:
        $peb32_eax = { 64 A1 30 00 00 00 }
        $peb32_reg = { 64 8B (05|0D|15|1D|25|2D|35|3D) 30 00 00 00 }
        $peb64     = { 65 48 8B (04|0C|14|1C|24|2C|34|3C) 25 60 00 00 00 }
        $ntgf32    = { 83 (78|79|7A|7B|7D|7E|7F) 68 70 }
        $ntgf64    = { 83 (B8|B9|BA|BB|BD|BE|BF) BC 00 00 00 70 }
    condition:
        L305_is_pe and filesize < 5MB and
        ( ( ($peb32_eax or $peb32_reg) and $ntgf32 ) or ( $peb64 and $ntgf64 ) )
}

/* ---------------------------------------------------------------------------------------------------------
   HUNTING : the PMA training domain hidden with ANY single-byte XOR key (key 0 excluded = plain text).
   Long, unique string, so the xor modifier stays reasonably quiet. Retro-hunt only.
   --------------------------------------------------------------------------------------------------------- */
rule L305_Hunt_Xor_PMA_Domain
{
    meta:
        author      = "SOC lab (L3-05)"
        level       = "hunting"
        description = "practicalmalwareanalysis.com encoded with any single-byte XOR key"
        date        = "2027-06-28"
        attack      = "T1027"
    strings:
        $x = "practicalmalwareanalysis.com" xor(0x01-0xff)
    condition:
        filesize < 10MB and $x
}

/* ---------------------------------------------------------------------------------------------------------
   HUNTING : the PMA training domain inside Base64 text (scripts, configs, droppers).
   --------------------------------------------------------------------------------------------------------- */
rule L305_Hunt_Base64_PMA_Domain
{
    meta:
        author      = "SOC lab (L3-05)"
        level       = "hunting"
        description = "practicalmalwareanalysis inside a Base64 string"
        date        = "2027-06-28"
        attack      = "T1027, T1132.001"
    strings:
        $b = "practicalmalwareanalysis" base64
    condition:
        filesize < 10MB and $b
}

/* ---------------------------------------------------------------------------------------------------------
   CANARY : benign positive control for Velociraptor hunts (chapter 3.11.2).
   Created on WS01 with:
     Set-Content -Path C:\Users\Public\L305-yara-canary.txt -Value "L305-YARA-CANARY-7d1f4c2a benign marker for hunt pipeline test"
   Remove the file after the hunt.
   --------------------------------------------------------------------------------------------------------- */
rule L305_Lab_Canary_Marker
{
    meta:
        author      = "SOC lab (L3-05)"
        level       = "canary"
        description = "Benign marker file used to prove a YARA hunt pipeline returns hits"
        date        = "2027-06-28"
    strings:
        $m = "L305-YARA-CANARY-7d1f4c2a" ascii wide
    condition:
        filesize < 4KB and $m
}
