rule Bad_Generic_MZ
{
    strings:
        $a = "MZ"
        $b = "This program"
    condition:
        any of them
}

rule Bad_Hex_Wild
{
    meta:
        description = "wildcard heavy"
    strings:
        $h = { 4D 5A ?? ?? ?? ?? ?? ?? ?? ?? 50 45 }
        $r = /.*cmd\.exe.*/
    condition:
        $h or $r
}
