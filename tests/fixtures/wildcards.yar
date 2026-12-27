rule Wildcard_Defined
{
    meta:
        description = "count of a wildcard family"
    strings:
        $b1 = "first marker"
        $b2 = "second marker"
        $b3 = "third marker"
    condition:
        2 of ($b*) and filesize < 1MB and uint16(0) == 0x5a4d
}

rule Wildcard_Undefined
{
    strings:
        $a1 = "alpha marker"
    condition:
        all of ($x*) and filesize < 1MB
}

rule All_Strings_Wildcard
{
    meta:
        description = "all strings, wildcard spelled without a prefix"
    strings:
        $a = "alpha marker"
        $b = "beta marker"
    condition:
        all of ($*) and filesize < 1MB and uint16(0) == 0x5a4d
}

rule Anonymous_Strings
{
    meta:
        description = "anonymous strings repeated, which libyara compiles"
    strings:
        $ = "first anonymous"
        $ = "second anonymous"
        $ = "third anonymous"
    condition:
        2 of them and filesize < 1MB
}
