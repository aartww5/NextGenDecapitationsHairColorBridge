# Next-Gen Decapitations - Custom Hair Color Bridge

This is an independent SKSE compatibility patch for the installed Skyrim SE
1.5.97 setup. It hooks the exact `Events::MainEvent::OnDecapitate_Step02`
function in the installed Next-Gen Decapitations 1.4.3.0 DLL. After NGD has
finished creating the severed-head actor, the bridge queries the source actor's
`CustomHairColor.HasCustomHairColor` / `GetHairColor` values and calls
`CustomHairColor.SetHairColor` on the generated head.

The patch does not replace either source DLL, does not edit an ESP, and does
not touch `overwrite\CustomHairColors\hair_colors.txt` or the color-picker
cache. It is deliberately gated by the NGD PE timestamp, image size, and the
Step02 machine-code prologue; a different NGD build refuses to hook.

## Installed-binary gate

- Skyrim SE: `1.5.97.0`
- NextGenDecapitations.dll timestamp: `0x6916E2FA`
- NextGenDecapitations.dll image size: `0x229000`
- NextGenDecapitations.dll SHA-256: `1DC1A3CA811135AC83CCE38A49EA100AECBACD1F2BB9D82881EE30335FA8DEF4`
- Step02 RVA: `0x4AFA0`

## Runtime log

`Documents/My Games/Skyrim Special Edition/SKSE/NextGenDecapitationsHairColorBridge.log`

A successful build and DLL load are not an in-game acceptance test. The first
actual decapitation should be checked in-game and then correlated with this
log and the NGD log.
