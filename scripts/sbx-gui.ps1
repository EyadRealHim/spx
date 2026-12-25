<#
.SYNOPSIS
  Minimal Windows Forms GUI wrapper for sbx.exe (P4.2).
.DESCRIPTION
  Provides box listing, status inspection, launching programs (with optional
  --low-il), per-box config editing, file recovery, logs, doctor, and deletion.
#>
param(
    [string]$SbxExe = ""
)

Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()

if (-not $SbxExe) {
    $candidates = @(
        (Join-Path $PSScriptRoot "sbx.exe"),
        (Join-Path $PSScriptRoot "..\target\release\sbx.exe"),
        (Join-Path $PSScriptRoot "..\target\debug\sbx.exe")
    )
    foreach ($c in $candidates) {
        if (Test-Path $c) { $SbxExe = (Resolve-Path $c).Path; break }
    }
}
if (-not $SbxExe -or -not (Test-Path $SbxExe)) {
    [System.Windows.Forms.MessageBox]::Show(
        "Could not locate sbx.exe. Place it next to sbx-gui.ps1 or build with cargo build --release.",
        "sbx GUI",
        [System.Windows.Forms.MessageBoxButtons]::OK,
        [System.Windows.Forms.MessageBoxIcon]::Error
    ) | Out-Null
    exit 1
}

function Invoke-Sbx {
    param([string[]]$Arguments)
    $pinfo = New-Object System.Diagnostics.ProcessStartInfo
    $pinfo.FileName = $SbxExe
    $pinfo.RedirectStandardOutput = $true
    $pinfo.RedirectStandardError = $true
    $pinfo.UseShellExecute = $false
    $pinfo.CreateNoWindow = $true
    $escaped = $Arguments | ForEach-Object {
        if ($_ -match '[\s"]') { '"' + ($_ -replace '"', '\"') + '"' } else { $_ }
    }
    $pinfo.Arguments = ($escaped -join ' ')
    $p = [System.Diagnostics.Process]::Start($pinfo)
    $stdout = $p.StandardOutput.ReadToEnd()
    $stderr = $p.StandardError.ReadToEnd()
    $p.WaitForExit()
    return [pscustomobject]@{
        ExitCode = $p.ExitCode
        Output   = ($stdout + $stderr).TrimEnd()
    }
}

$form = New-Object System.Windows.Forms.Form
$form.Text = "sbx - Sandbox Manager"
$form.Size = New-Object System.Drawing.Size(820, 560)
$form.StartPosition = "CenterScreen"

$lblBoxes = New-Object System.Windows.Forms.Label
$lblBoxes.Text = "Boxes"
$lblBoxes.Location = New-Object System.Drawing.Point(12, 12)
$lblBoxes.AutoSize = $true
$form.Controls.Add($lblBoxes)

$listBoxes = New-Object System.Windows.Forms.ListBox
$listBoxes.Location = New-Object System.Drawing.Point(12, 34)
$listBoxes.Size = New-Object System.Drawing.Size(180, 340)
$form.Controls.Add($listBoxes)

$txtNewBox = New-Object System.Windows.Forms.TextBox
$txtNewBox.Location = New-Object System.Drawing.Point(12, 384)
$txtNewBox.Size = New-Object System.Drawing.Size(180, 24)
$form.Controls.Add($txtNewBox)

$btnRefresh = New-Object System.Windows.Forms.Button
$btnRefresh.Text = "Refresh"
$btnRefresh.Location = New-Object System.Drawing.Point(12, 416)
$btnRefresh.Size = New-Object System.Drawing.Size(86, 28)
$form.Controls.Add($btnRefresh)

$btnDoctor = New-Object System.Windows.Forms.Button
$btnDoctor.Text = "Doctor"
$btnDoctor.Location = New-Object System.Drawing.Point(106, 416)
$btnDoctor.Size = New-Object System.Drawing.Size(86, 28)
$form.Controls.Add($btnDoctor)

$btnDelete = New-Object System.Windows.Forms.Button
$btnDelete.Text = "Delete Box"
$btnDelete.Location = New-Object System.Drawing.Point(12, 452)
$btnDelete.Size = New-Object System.Drawing.Size(180, 28)
$form.Controls.Add($btnDelete)

$chkLowIl = New-Object System.Windows.Forms.CheckBox
$chkLowIl.Text = "Low Integrity (--low-il)"
$chkLowIl.Location = New-Object System.Drawing.Point(210, 12)
$chkLowIl.AutoSize = $true
$form.Controls.Add($chkLowIl)

$btnRun = New-Object System.Windows.Forms.Button
$btnRun.Text = "Run Program..."
$btnRun.Location = New-Object System.Drawing.Point(375, 8)
$btnRun.Size = New-Object System.Drawing.Size(110, 28)
$form.Controls.Add($btnRun)

$btnFiles = New-Object System.Windows.Forms.Button
$btnFiles.Text = "Files"
$btnFiles.Location = New-Object System.Drawing.Point(492, 8)
$btnFiles.Size = New-Object System.Drawing.Size(65, 28)
$form.Controls.Add($btnFiles)

$btnLogs = New-Object System.Windows.Forms.Button
$btnLogs.Text = "Logs"
$btnLogs.Location = New-Object System.Drawing.Point(563, 8)
$btnLogs.Size = New-Object System.Drawing.Size(65, 28)
$form.Controls.Add($btnLogs)

$btnConfig = New-Object System.Windows.Forms.Button
$btnConfig.Text = "Config"
$btnConfig.Location = New-Object System.Drawing.Point(634, 8)
$btnConfig.Size = New-Object System.Drawing.Size(65, 28)
$form.Controls.Add($btnConfig)

$btnBlock = New-Object System.Windows.Forms.Button
$btnBlock.Text = "Add Block..."
$btnBlock.Location = New-Object System.Drawing.Point(210, 42)
$btnBlock.Size = New-Object System.Drawing.Size(105, 28)
$form.Controls.Add($btnBlock)

$btnPass = New-Object System.Windows.Forms.Button
$btnPass.Text = "Add Passthrough..."
$btnPass.Location = New-Object System.Drawing.Point(321, 42)
$btnPass.Size = New-Object System.Drawing.Size(125, 28)
$form.Controls.Add($btnPass)

$btnNetBlock = New-Object System.Windows.Forms.Button
$btnNetBlock.Text = "Block Network"
$btnNetBlock.Location = New-Object System.Drawing.Point(452, 42)
$btnNetBlock.Size = New-Object System.Drawing.Size(105, 28)
$form.Controls.Add($btnNetBlock)

$btnNetAllow = New-Object System.Windows.Forms.Button
$btnNetAllow.Text = "Allow Network"
$btnNetAllow.Location = New-Object System.Drawing.Point(563, 42)
$btnNetAllow.Size = New-Object System.Drawing.Size(105, 28)
$form.Controls.Add($btnNetAllow)

$btnClearCfg = New-Object System.Windows.Forms.Button
$btnClearCfg.Text = "Clear Rules"
$btnClearCfg.Location = New-Object System.Drawing.Point(674, 42)
$btnClearCfg.Size = New-Object System.Drawing.Size(110, 28)
$form.Controls.Add($btnClearCfg)

$txtOut = New-Object System.Windows.Forms.TextBox
$txtOut.Multiline = $true
$txtOut.ReadOnly = $true
$txtOut.ScrollBars = "Both"
$txtOut.Font = New-Object System.Drawing.Font("Consolas", 9.5)
$txtOut.Location = New-Object System.Drawing.Point(210, 80)
$txtOut.Size = New-Object System.Drawing.Size(574, 420)
$txtOut.Anchor = "Top, Bottom, Left, Right"
$form.Controls.Add($txtOut)

function Selected-Box {
    if ($listBoxes.SelectedItem) { return [string]$listBoxes.SelectedItem }
    if ($txtNewBox.Text.Trim()) { return $txtNewBox.Text.Trim() }
    return $null
}

function Refresh-Boxes {
    $prev = $listBoxes.SelectedItem
    $listBoxes.Items.Clear()
    $res = Invoke-Sbx @("list")
    foreach ($line in ($res.Output -split "`r?`n")) {
        $name = $line.Trim()
        if ($name -and $name -notlike "no boxes*") {
            [void]$listBoxes.Items.Add($name)
        }
    }
    if ($prev -and $listBoxes.Items.Contains($prev)) {
        $listBoxes.SelectedItem = $prev
    } elseif ($listBoxes.Items.Count -gt 0) {
        $listBoxes.SelectedIndex = 0
    }
}

$listBoxes.Add_SelectedIndexChanged({
    $b = Selected-Box
    if ($b) {
        $res = Invoke-Sbx @("status", $b)
        $txtOut.Text = $res.Output
    }
})

$btnRefresh.Add_Click({ Refresh-Boxes })
$btnDoctor.Add_Click({ $txtOut.Text = (Invoke-Sbx @("doctor")).Output })
$btnFiles.Add_Click({
    $b = Selected-Box; if (-not $b) { return }
    $txtOut.Text = (Invoke-Sbx @("files", $b)).Output
})
$btnLogs.Add_Click({
    $b = Selected-Box; if (-not $b) { return }
    $txtOut.Text = (Invoke-Sbx @("logs", $b)).Output
})
$btnConfig.Add_Click({
    $b = Selected-Box; if (-not $b) { return }
    $txtOut.Text = (Invoke-Sbx @("config", $b)).Output
})
$btnNetBlock.Add_Click({
    $b = Selected-Box; if (-not $b) { return }
    $txtOut.Text = (Invoke-Sbx @("config", $b, "network", "block")).Output
})
$btnNetAllow.Add_Click({
    $b = Selected-Box; if (-not $b) { return }
    $txtOut.Text = (Invoke-Sbx @("config", $b, "network", "allow")).Output
})
$btnClearCfg.Add_Click({
    $b = Selected-Box; if (-not $b) { return }
    $txtOut.Text = (Invoke-Sbx @("config", $b, "clear")).Output
})
$btnBlock.Add_Click({
    $b = Selected-Box; if (-not $b) { return }
    $dlg = New-Object System.Windows.Forms.FolderBrowserDialog
    if ($dlg.ShowDialog() -eq "OK") {
        $txtOut.Text = (Invoke-Sbx @("config", $b, "block", $dlg.SelectedPath)).Output
    }
})
$btnPass.Add_Click({
    $b = Selected-Box; if (-not $b) { return }
    $dlg = New-Object System.Windows.Forms.FolderBrowserDialog
    if ($dlg.ShowDialog() -eq "OK") {
        $txtOut.Text = (Invoke-Sbx @("config", $b, "passthrough", $dlg.SelectedPath)).Output
    }
})
$btnRun.Add_Click({
    $b = Selected-Box; if (-not $b) {
        [System.Windows.Forms.MessageBox]::Show("Select or enter a box name first.", "sbx GUI") | Out-Null
        return
    }
    $dlg = New-Object System.Windows.Forms.OpenFileDialog
    $dlg.Filter = "Executables (*.exe)|*.exe|All files (*.*)|*.*"
    if ($dlg.ShowDialog() -eq "OK") {
        $args = @("run", $b)
        if ($chkLowIl.Checked) { $args += "--low-il" }
        $args += $dlg.FileName
        Start-Process -FilePath $SbxExe -ArgumentList ($args | ForEach-Object {
            if ($_ -match '[\s"]') { '"' + ($_ -replace '"', '\"') + '"' } else { $_ }
        }) | Out-Null
        $txtOut.Text = "Launched '$($dlg.FileName)' in box '$b'."
        Start-Sleep -Milliseconds 300
        Refresh-Boxes
    }
})
$btnDelete.Add_Click({
    $b = Selected-Box; if (-not $b) { return }
    $confirm = [System.Windows.Forms.MessageBox]::Show(
        "Delete box '$b' and all its changes?",
        "Confirm Delete",
        [System.Windows.Forms.MessageBoxButtons]::YesNo,
        [System.Windows.Forms.MessageBoxIcon]::Warning
    )
    if ($confirm -eq "Yes") {
        $txtOut.Text = (Invoke-Sbx @("delete", $b)).Output
        Refresh-Boxes
    }
})

Refresh-Boxes
[void]$form.ShowDialog()
