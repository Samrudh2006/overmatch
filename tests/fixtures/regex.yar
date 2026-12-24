rule Loose_Regex : test
{
    meta:
        description = "unbounded regex and a wildcard jump"
    strings:
        $a = /.*cmd\.exe.*/
        $b = { 4D 5A [200-400] 50 45 }
    condition:
        uint16(0) == 0x5A4D and any of them
}
