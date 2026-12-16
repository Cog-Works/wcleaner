# Effective DPI belongs to the live fixture window, not to the PowerShell process.
# These user32 exports are unavailable on older systems; leave the sample unknown.
if (-not ('Wc02Dpi' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class Wc02Dpi {
    [DllImport("user32.dll", ExactSpelling = true)]
    public static extern uint GetDpiForWindow(IntPtr hwnd);
    [DllImport("user32.dll", ExactSpelling = true)]
    public static extern IntPtr GetWindowDpiAwarenessContext(IntPtr hwnd);
    [DllImport("user32.dll", ExactSpelling = true)]
    public static extern int GetAwarenessFromDpiAwarenessContext(IntPtr context);
}
'@
}

function Get-Wc02WindowDpi {
    param([Parameter(Mandatory=$true)][IntPtr]$Hwnd)
    if ($Hwnd -eq [IntPtr]::Zero) { return $null }
    try {
        $dpi = [Wc02Dpi]::GetDpiForWindow($Hwnd)
        $context = [Wc02Dpi]::GetWindowDpiAwarenessContext($Hwnd)
        $awareness = [Wc02Dpi]::GetAwarenessFromDpiAwarenessContext($context)
    } catch [System.EntryPointNotFoundException] {
        return $null
    } catch [System.DllNotFoundException] {
        return $null
    }
    if ($dpi -eq 0 -or $awareness -notin 0, 1, 2) { return $null }
    return [pscustomobject]@{ Dpi = $dpi; Awareness = $awareness }
}

function Confirm-Wc02WindowDpi {
    param($Sample, [int]$ExpectedDpi)
    # Unaware and system-aware HWNDs can return 96 or the system DPI even
    # when the target display scale is different. Never qualify them as exact.
    if ($ExpectedDpi -and ($null -eq $Sample -or $Sample.Awareness -ne 2 -or $Sample.Dpi -ne $ExpectedDpi)) {
        throw "Expected a per-monitor-aware fixture at $ExpectedDpi DPI, observed: $Sample"
    }
    if ($null -eq $Sample) { return 'window DPI unavailable; scale not verified' }
    $mode = @('unaware', 'system-aware', 'per-monitor-aware')[$Sample.Awareness]
    return ('window DPI {0} ({1:0.##}%, {2})' -f $Sample.Dpi, ($Sample.Dpi / 0.96), $mode)
}
