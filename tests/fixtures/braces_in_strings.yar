rule Braces_In_Strings : test
{
    meta:
        description = "literals that contain braces, which used to hide the whole rule"
    strings:
        $a = "type={"
        $b = "}"
        $c = /[a-z]{2,4}\{/
    condition:
        any of them
}
