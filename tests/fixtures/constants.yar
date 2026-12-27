rule Constants : test
{
    meta:
        description = "carries a published constant and one unique string"
    strings:
        $iv = { 01 23 45 67 89 AB CD EF }
        $b64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        $unique = "family_only_marker_9f3a"
    condition:
        all of them
}
