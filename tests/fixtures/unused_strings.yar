rule Dead_String : test
{
    meta:
        description = "one string is never tested"
    strings:
        $a = "used marker text"
        $b = "never tested marker"
    condition:
        $a and filesize < 1MB and uint16(0) == 0x5a4d
}

rule Wildcard_Covers_Family : test
{
    meta:
        description = "a wildcard reference covers every string in the family"
    strings:
        $b1 = "first marker"
        $b2 = "second marker"
    condition:
        2 of ($b*) and filesize < 1MB and uint16(0) == 0x5a4d
}

rule Any_Of_Them_Covers_All : test
{
    meta:
        description = "any of them covers every string in the rule"
    strings:
        $x = "first marker"
        $y = "second marker"
        $z = "third marker"
    condition:
        any of them and filesize < 1MB and uint16(0) == 0x5a4d
}
