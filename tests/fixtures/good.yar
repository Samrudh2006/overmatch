rule Good_Beacon_Config : c2 beacon
{
    meta:
        description = "Pinned 12-byte marker from a family config block"
        author = "analyst"
        reference = "https://example.invalid/report"
    strings:
        $marker = { 6A 40 68 00 30 00 00 68 1B 1F 70 6A }
        $note = "qwertyuiopasdfghjkl-family-id" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 5MB and all of them
}
