# Read-only structural validation of the built WCleaner MSI. This does not
# install, repair, unregister, or otherwise execute the package.
param(
    [Parameter(Mandatory=$true)][string]$MsiPath,
    [Parameter(Mandatory=$true)][string]$ExpectedVersion
)

$ErrorActionPreference = 'Stop'

function Invoke-ComMethod {
    param(
        [Parameter(Mandatory=$true)]$Object,
        [Parameter(Mandatory=$true)][string]$Name,
        [object[]]$Arguments = @()
    )
    return $Object.GetType().InvokeMember($Name, 'InvokeMethod', $null, $Object, $Arguments)
}

function Invoke-ComPropertyGet {
    param(
        [Parameter(Mandatory=$true)]$Object,
        [Parameter(Mandatory=$true)][string]$Name,
        [object[]]$Arguments = @()
    )
    return $Object.GetType().InvokeMember($Name, 'GetProperty', $null, $Object, $Arguments)
}

function Get-MsiRows {
    param(
        [Parameter(Mandatory=$true)]$Database,
        [Parameter(Mandatory=$true)][string]$Sql
    )
    $view = Invoke-ComMethod -Object $Database -Name 'OpenView' -Arguments @($Sql)
    Invoke-ComMethod -Object $view -Name 'Execute' | Out-Null
    $rows = @()
    try {
        while ($true) {
            $record = Invoke-ComMethod -Object $view -Name 'Fetch'
            if (-not $record) {
                break
            }
            try {
                $count = [int](Invoke-ComPropertyGet -Object $record -Name 'FieldCount')
                $values = @()
                for ($index = 1; $index -le $count; $index++) {
                    $values += [string](Invoke-ComPropertyGet -Object $record -Name 'StringData' -Arguments @($index))
                }
                $rows += ,$values
            } finally {
                if ($record) {
                    [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($record)
                }
            }
        }
    } finally {
        [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($view)
    }
    return $rows
}

function Require-Condition {
    param(
        [Parameter(Mandatory=$true)][bool]$Condition,
        [Parameter(Mandatory=$true)][string]$Message
    )
    if (-not $Condition) {
        throw $Message
    }
}

$msi = Get-Item $MsiPath -ErrorAction Stop
Require-Condition ($msi.Length -gt 0) 'MSI is empty'
if ($ExpectedVersion -notmatch '^\d+\.\d+\.\d+$') {
    throw "expected MSI version '$ExpectedVersion' is not numeric three-part"
}

$installer = New-Object -ComObject WindowsInstaller.Installer
$database = Invoke-ComMethod -Object $installer -Name 'OpenDatabase' -Arguments @($msi.FullName, 0)
try {
    $propertyRows = Get-MsiRows -Database $database -Sql 'SELECT `Property`, `Value` FROM `Property`'
    $properties = @{}
    foreach ($row in $propertyRows) {
        $properties[$row[0]] = $row[1]
    }
    Require-Condition ($properties['ProductName'] -eq 'WCleaner') 'MSI ProductName is not WCleaner'
    Require-Condition ($properties['ProductVersion'] -eq $ExpectedVersion) "MSI ProductVersion is $($properties['ProductVersion']), expected $ExpectedVersion"
    Require-Condition ($properties['UpgradeCode'] -ieq '{A7E3C9F1-4B2D-4E5A-9C6F-1D8B3A5E7F20}') 'MSI UpgradeCode changed unexpectedly'
    Require-Condition ($properties['ProductCode'] -match '^\{[0-9A-Fa-f-]{36}\}$') 'MSI ProductCode is missing or malformed'
    Require-Condition ($properties['ProductCode'] -ine $properties['UpgradeCode']) 'MSI ProductCode must differ from UpgradeCode'

    $icons = @(Get-MsiRows -Database $database -Sql 'SELECT `Name` FROM `Icon`')
    Require-Condition ($properties['ARPPRODUCTICON'] -eq 'WCleaner.ico' -and
        $icons.Count -eq 1 -and ($icons[0] -join '') -eq 'WCleaner.ico') 'Installed Apps must use the bundled WCleaner icon'

    $actions = @(Get-MsiRows -Database $database -Sql 'SELECT `Action`, `Type`, `Source`, `Target` FROM `CustomAction`')
    Require-Condition ($actions.Count -eq 2) "expected exactly two custom actions, found $($actions.Count)"
    $completionActions = @()
    $shellActions = @()
    foreach ($action in $actions) {
        if ($action[0] -eq 'CompleteUpdateJournal') {
            $completionActions += ,$action
        } elseif ($action[0] -eq 'UninstallShellIntegration') {
            $shellActions += ,$action
        }
    }
    Require-Condition ($completionActions.Count -eq 1) 'completion custom action missing or duplicated'
    Require-Condition ($shellActions.Count -eq 1) 'shell-integration removal custom action missing or duplicated'
    $completion = $completionActions[0]
    Require-Condition ($completion[1] -eq '3154') 'completion custom action type is not deferred/system/non-vital type 3154'
    Require-Condition ($completion[2] -eq 'CliFile') 'completion custom action does not invoke the installed CLI file'
    Require-Condition ($completion[3] -eq 'update complete') 'completion custom action target changed'
    $shellAction = $shellActions[0]
    Require-Condition ($shellAction[1] -eq '1106') 'shell-integration removal custom action type is not deferred/user/non-vital type 1106'
    Require-Condition ($shellAction[2] -eq 'CliFile') 'shell-integration removal custom action does not invoke the installed CLI file'
    Require-Condition ($shellAction[3] -eq 'shell-integration unregister --approve') 'shell-integration removal custom action target changed'

    $sequence = @(Get-MsiRows -Database $database -Sql 'SELECT `Action`, `Condition`, `Sequence` FROM `InstallExecuteSequence` WHERE `Action`=''CompleteUpdateJournal''')
    Require-Condition ($sequence.Count -eq 1) 'completion custom action is not sequenced exactly once'
    Require-Condition ($sequence[0][1] -eq 'NOT REMOVE') 'completion custom action must not run during uninstall'
    Require-Condition ([int]$sequence[0][2] -gt 0) 'completion custom action sequence is invalid'

    $shellSequence = @(Get-MsiRows -Database $database -Sql 'SELECT `Action`, `Condition`, `Sequence` FROM `InstallExecuteSequence` WHERE `Action`=''UninstallShellIntegration''')
    Require-Condition ($shellSequence.Count -eq 1) 'shell-integration removal custom action is not sequenced exactly once'
    Require-Condition ($shellSequence[0][1] -eq 'REMOVE="ALL" AND NOT UPGRADINGPRODUCTCODE') 'shell-integration removal must run only on direct full uninstall, not major upgrade'
    $removeFiles = @(Get-MsiRows -Database $database -Sql 'SELECT `Action`, `Condition`, `Sequence` FROM `InstallExecuteSequence` WHERE `Action`=''RemoveFiles''')
    Require-Condition ($removeFiles.Count -eq 1) 'RemoveFiles standard action is not sequenced exactly once'
    Require-Condition ([int]$shellSequence[0][2] -lt [int]$removeFiles[0][2]) 'shell-integration removal must run before payload files are removed'

    $media = @(Get-MsiRows -Database $database -Sql 'SELECT `Cabinet`, `LastSequence` FROM `Media`')
    Require-Condition ($media.Count -eq 1 -and $media[0][0] -match '^#.+' -and $media[0][1] -eq '3') 'MSI must contain one embedded cabinet with all three executables'
    $links = @(Get-MsiRows -Database $database -Sql 'SELECT `Directory_`, `Target`, `WkDir` FROM `Shortcut`')
    Require-Condition ($links.Count -eq 1 -and $links[0][0] -eq 'ApplicationProgramsFolder' -and
        $links[0][1] -eq '[INSTALLFOLDER]wcleaner-desktop.exe' -and $links[0][2] -eq 'INSTALLFOLDER') 'Start Menu entry must launch the desktop in the installation directory'

    $fileRows = Get-MsiRows -Database $database -Sql 'SELECT `File`, `FileName`, `FileSize` FROM `File`'
    $files = @{}
    foreach ($row in $fileRows) {
        # FileName can contain a short-name|long-name pair. The long name is
        # always the final pipe-separated component in that column value.
        $longName = ($row[1] -split '\|')[-1]
        $files[$row[0]] = @{ Name = $longName; Size = [int64]$row[2] }
    }
    $expectedFiles = @{
        CliFile = 'wcleaner-cli.exe'
        DesktopFile = 'wcleaner-desktop.exe'
        WorkerFile = 'wcleaner-elevated-worker.exe'
    }
    Require-Condition ($files.Count -eq $expectedFiles.Count) "expected exactly $($expectedFiles.Count) payload files, found $($files.Count)"
    foreach ($key in $expectedFiles.Keys) {
        Require-Condition ($files.Contains($key)) "MSI payload file row $key is missing"
        Require-Condition ($files[$key].Name -ieq $expectedFiles[$key]) "MSI payload file $key has unexpected name $($files[$key].Name)"
        Require-Condition ($files[$key].Size -gt 0) "MSI payload file $key is empty"
    }
} finally {
    if ($database) {
        [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($database)
    }
    [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($installer)
}

Write-Output "installer MSI database authoring ok: version $ExpectedVersion, 3 payload files, completion and shell-removal actions present"
