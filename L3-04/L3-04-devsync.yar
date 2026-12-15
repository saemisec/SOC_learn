/*
  L3-04 : DFIR at enterprise scale
  YARA for the "DeviceSync" beacon script seeded by L3-04-Invoke-IncidentSeed.ps1 (Windows .cmd) and
  L3-04-incident-seed-linux.sh (Linux .sh). Ticket T-2141, 2027-06-17. Chapter sections 3.6 and 4.3.

  Why YARA next to the hash sweep: the two variants have different hashes (CRLF .cmd vs LF .sh, different
  commands), so a hash pivot from WS02 finds WS01 (byte-identical copy) but misses SRV-LNX01. The strings that
  carry the attacker's infrastructure and user agent are the same in both. That is the level of the Pyramid of
  Pain (L1-06) you want for scoping: one step above the hash.

  Use: Velociraptor Generic.Detection.Yara.Glob (parameters PathGlob and YaraRule), or yara -r on a triage folder.
  Expected false positives: none in the lab. In production any file that mentions the domain (an analyst's
  notes, a proxy log, an IOC list) matches: the filesize and curl conditions keep most of those out, not all.
*/

rule L304_DeviceSync_Beacon_Script
{
    meta:
        description = "L3-04 lab: DeviceSync beacon script, Windows and Linux variants"
        author      = "L3-04"
        date        = "2027-06-17"
        reference   = "T-2141"
        tlp         = "TLP:CLEAR (lab infrastructure only)"

    strings:
        $dom  = "sync.l304lab.test" ascii nocase
        $ua   = "DeviceSync/2.1" ascii
        $uri  = "/v1/poll?h=" ascii
        $curl = "curl" ascii nocase

    condition:
        filesize < 4KB and $curl and 2 of ($dom, $ua, $uri)
}
