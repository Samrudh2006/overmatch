rule Single_String_Only : test
{
    meta:
        description = "one string, guarded, described, tagged"
    strings:
        $a = "unique-marker-abcdef"
    condition:
        uint16(0) == 0x5A4D and filesize < 1MB and $a
}
