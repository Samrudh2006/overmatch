rule Short_Nocase : test
{
    meta:
        description = "nocase on a short word"
    strings:
        $a = "abcd" nocase
    condition:
        uint16(0) == 0x5A4D and $a
}
