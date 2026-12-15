/*
  L2-07 : Malware triage - first YARA rules

  Where : REMnux (yara) and FLARE-VM (yara64.exe or yara.exe) inside MAL-NET. Later, Velociraptor (L3-04) can
          run the same rules on endpoints - only after the negative tests below.

  Test (positive) on REMnux:
      yara -s -w L2-07-yara-rules.yar -r /cases/pma/
      yara -s -w L2-07-yara-rules.yar -r /cases/T-1040/work/
  Test (negative / false positives) on a clean FLARE-VM:
      yara64.exe -r -w L2-07-yara-rules.yar C:\Windows\System32 "C:\ProgramData\Microsoft\Windows\Start Menu"
      Expected: no output except L207_UPX_packed_PE on legitimately UPX-packed tools (it is a triage tag, not a verdict).

  Syntax: classic YARA 4.x features only (strings with ascii/wide/nocase, hex strings, a simple regex, uint8/uint16/
          uint32, filesize, "N of", the pe module with a for-loop over pe.sections). Kept compatible with YARA-X 1.x;
          verify with YARA-X (yr scan) before relying on it there (chapter 10.4).

  The T-1040 values (machine ID, names) come from the CONSTRUCTED lab case of chapter L1-04 / L2-07.
  The PMA values come from the public Practical Malware Analysis training samples.
  ATT&CK version for the technique IDs in meta: v20.1.
*/

import "pe"

/* ---------------------------------------------------------------------------------------------------------
   Training sample: Practical Malware Analysis Lab03-01 (packed, only ExitProcess imported, strings mostly clear)
   --------------------------------------------------------------------------------------------------------- */
rule L207_PMA_Lab03_01_strings
{
    meta:
        author      = "SOC lab (L2-07)"
        description = "PMA Lab03-01 training sample: mutex, dropped name, Run value, beacon domain"
        date        = "2027-02-15"
        attack      = "T1547.001, T1036.005, T1027.002"
        scope       = "training sample only"
    strings:
        $mutex  = "WinVMX32" ascii
        $drop   = "vmx32to64.exe" ascii nocase
        $runval = "VideoDriver" ascii
        $dom    = "practicalmalwareanalysis.com" ascii nocase
    condition:
        uint16(0) == 0x5A4D and filesize < 200KB and 3 of them
}

/* ---------------------------------------------------------------------------------------------------------
   Triage tag: UPX-packed PE. NOT a malware verdict - legitimate tools are UPX-packed too.
   --------------------------------------------------------------------------------------------------------- */
rule L207_UPX_packed_PE
{
    meta:
        author      = "SOC lab (L2-07)"
        description = "PE with UPX section layout (UPX0 empty on disk, UPX1 present). Triage tag only"
        date        = "2027-02-15"
        attack      = "T1027.002"
    condition:
        uint16(0) == 0x5A4D and
        for any s in pe.sections : ( s.name == "UPX0" and s.raw_data_size == 0 ) and
        for any t in pe.sections : ( t.name == "UPX1" )
}

/* ---------------------------------------------------------------------------------------------------------
   HTML smuggling page that writes a container (ISO/IMG/VHD/ZIP) in the browser (T1027.006)
   Generic: Blob + object URL or msSaveOrOpenBlob + a download name with a container extension
   + a decoding/decompression marker.
   Known false positives: web apps that legitimately offer generated ZIP downloads (rare in mail attachments).
   --------------------------------------------------------------------------------------------------------- */
rule L207_HTML_Smuggling_Container
{
    meta:
        author      = "SOC lab (L2-07)"
        description = "HTML/JS that builds an ISO/IMG/VHD/ZIP in the browser and offers it as a download"
        date        = "2027-02-16"
        attack      = "T1027.006, T1553.005"
        case        = "T-1040 / T-2104 (Invoice_2026_0912.html, constructed lab sample)"
    strings:
        $blob   = "new Blob(" ascii nocase
        $url    = "createObjectURL" ascii
        $save   = "msSaveOrOpenBlob" ascii
        $dl_iso = /\.download\s*=\s*['"][^'"]{1,100}\.(iso|img|vhd|vhdx|zip)['"]/ nocase
        $atob   = "atob(" ascii
        $gz     = "\"H4sI" ascii
        $gz2    = "'H4sI" ascii
        $decomp = "DecompressionStream" ascii
    condition:
        filesize < 5MB and $blob and ($url or $save) and $dl_iso and 1 of ($atob, $gz, $gz2, $decomp)
}

/* ---------------------------------------------------------------------------------------------------------
   ISO 9660 image that contains a Windows shell link (LNK). CD001 sits at 0x8001 in an ISO.
   The LNK signature is HeaderSize 0x4C followed by the LinkCLSID 00021401-0000-0000-C000-000000000046.
   --------------------------------------------------------------------------------------------------------- */
rule L207_ISO_With_LNK
{
    meta:
        author      = "SOC lab (L2-07)"
        description = "ISO 9660 image carrying an LNK file (container delivery)"
        date        = "2027-02-16"
        attack      = "T1553.005, T1204.002"
    strings:
        $lnk = { 4C 00 00 00 01 14 02 00 00 00 00 00 C0 00 00 00 00 00 00 46 }
    condition:
        filesize < 20MB and uint32(0x8001) == 0x30304443 and uint8(0x8005) == 0x31 and $lnk
}

/* ---------------------------------------------------------------------------------------------------------
   LNK that launches PowerShell or cmd with a hidden window or an encoded command.
   LNK arguments are UTF-16LE when the IsUnicode flag is set, so the strings are "wide".
   Known false positives: admin shortcuts that start PowerShell with -WindowStyle Hidden. Test on your Start Menu.
   --------------------------------------------------------------------------------------------------------- */
rule L207_LNK_Interpreter_Hidden_Enc
{
    meta:
        author      = "SOC lab (L2-07)"
        description = "Shell link to powershell/cmd with hidden window or -enc / base64 IEX"
        date        = "2027-02-16"
        attack      = "T1204.002, T1059.001, T1027.010"
    strings:
        $ps     = "powershell" wide nocase
        $cmd    = "cmd.exe" wide nocase
        $hid    = "hidden" wide nocase
        $enc    = "-enc" wide nocase
        $b64iex = "SQBFAFgA" wide
    condition:
        filesize < 1MB and uint32(0) == 0x0000004C and uint32(4) == 0x00021401 and
        ($ps or $cmd) and ($hid or $enc or $b64iex)
}

/* ---------------------------------------------------------------------------------------------------------
   Campaign pivot: LNK built on the attacker machine seen in T-1040 (TrackerDataBlock machine ID, ASCII).
   For threat intelligence and retro-hunting, not for blocking.
   --------------------------------------------------------------------------------------------------------- */
rule L207_T1040_LNK_Builder
{
    meta:
        author      = "SOC lab (L2-07)"
        description = "LNK whose TrackerDataBlock machine ID matches the T-1040 builder (desktop-q7k2m4p)"
        date        = "2027-02-16"
        case        = "T-1040 / T-2104 (constructed lab sample)"
        reference   = "INVOICE.lnk sha256 5e7b2c90a4d13f860b9e57c2f61a8d34c2e09b751d4af63897b0e25c4a8f13d7"
    strings:
        $mid = "desktop-q7k2m4p" ascii nocase
    condition:
        filesize < 1MB and uint32(0) == 0x0000004C and $mid
}
