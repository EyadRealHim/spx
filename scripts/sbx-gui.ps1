<#
.SYNOPSIS
    Minimalist Apple-inspired WPF manager for sbx.exe.
.DESCRIPTION
    Clean, airy light-mode interface with minimal chrome:
      - Sidebar: sbx + '+' button + box list (right-click for Rename/Delete)
      - Header:  Box title + Run + Explore + '...' menu
      - Views:   Changes (box-only diff) | Browse (host files + box changes)
#>
param(
    [string]$SbxExe = ""
)

Add-Type -AssemblyName PresentationFramework
Add-Type -AssemblyName PresentationCore
Add-Type -AssemblyName WindowsBase
Add-Type -AssemblyName System.Windows.Forms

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
    [System.Windows.MessageBox]::Show(
        "Could not locate sbx.exe. Place it next to sbx-gui.ps1 or build with cargo build --release.",
        "sbx",
        [System.Windows.MessageBoxButton]::OK,
        [System.Windows.MessageBoxImage]::Error
    ) | Out-Null
    exit 1
}

function Get-BoxesHome {
    if ($env:SBX_HOME) { return $env:SBX_HOME }
    return (Join-Path $env:LOCALAPPDATA "sbx\boxes")
}

function Get-BoxRoot {
    param([string]$BoxName)
    return (Join-Path (Get-BoxesHome) $BoxName)
}

function Test-ValidBoxName {
    param([string]$Name)
    return ($Name -match '^[A-Za-z0-9_-]{1,40}$')
}

function Get-BoxAreaPath {
    param([string]$BoxName, [string]$Area, [string]$RealPath)
    if (-not $BoxName -or -not $RealPath) { return $null }
    $clean = $RealPath.Trim().TrimEnd('\')
    if ($clean -match '^([A-Za-z]):\\?(.*)$') {
        $drive = $Matches[1].ToUpper()
        $rest  = $Matches[2]
        $base  = Join-Path (Get-BoxRoot $BoxName) "$Area\$drive"
        if ($rest) { return (Join-Path $base $rest) }
        return $base
    }
    return $null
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
        if ($_ -eq "" -or $_ -match '[\s"]') {
            $q = $_ -replace '(\\*)"', '$1$1\"'
            $q = $q -replace '(\\+)$', '$1$1'
            '"' + $q + '"'
        } else {
            $_
        }
    }
    $pinfo.Arguments = ($escaped -join ' ')
    $p = [System.Diagnostics.Process]::Start($pinfo)
    $stdout = $p.StandardOutput.ReadToEnd()
    $stderr = $p.StandardError.ReadToEnd()
    $p.WaitForExit()
    return [pscustomobject]@{
        ExitCode = $p.ExitCode
        StdOut   = $stdout.TrimEnd()
        StdErr   = $stderr.TrimEnd()
        Output   = ($stdout + $stderr).TrimEnd()
    }
}

function Show-NameDialog {
    param(
        [string]$Title,
        [string]$Prompt,
        [string]$DefaultValue = ""
    )
    $dlg = New-Object System.Windows.Window
    $dlg.Title = $Title
    $dlg.Width = 360
    $dlg.Height = 186
    $dlg.ResizeMode = "NoResize"
    $dlg.WindowStartupLocation = "CenterOwner"
    $dlg.Owner = $window
    $dlg.Background = "#FFFFFF"
    $dlg.FontFamily = "Segoe UI"

    $stack = New-Object System.Windows.Controls.StackPanel
    $stack.Margin = "22,20,22,16"

    $lbl = New-Object System.Windows.Controls.TextBlock
    $lbl.Text = $Prompt
    $lbl.FontSize = 14
    $lbl.FontWeight = "SemiBold"
    $lbl.Foreground = "#1D1D1F"
    $lbl.Margin = "0,0,0,10"
    [void]$stack.Children.Add($lbl)

    $tb = New-Object System.Windows.Controls.TextBox
    $tb.Text = $DefaultValue
    $tb.Height = 34
    $tb.Padding = "10,6"
    $tb.FontSize = 13
    $tb.Background = "#F5F5F7"
    $tb.BorderBrush = "#D2D2D7"
    $tb.BorderThickness = "1"
    $tb.Margin = "0,0,0,6"
    [void]$stack.Children.Add($tb)

    $hint = New-Object System.Windows.Controls.TextBlock
    $hint.Text = "Letters, digits, '-' and '_' (max 40)."
    $hint.FontSize = 11
    $hint.Foreground = "#8E8E93"
    $hint.Margin = "2,0,0,14"
    [void]$stack.Children.Add($hint)

    $btns = New-Object System.Windows.Controls.StackPanel
    $btns.Orientation = "Horizontal"
    $btns.HorizontalAlignment = "Right"

    $cancel = New-Object System.Windows.Controls.Button
    $cancel.Content = "Cancel"
    $cancel.Width = 78
    $cancel.Height = 30
    $cancel.Margin = "0,0,8,0"
    $cancel.Style = $window.Resources["BtnSubtle"]
    $cancel.IsCancel = $true
    [void]$btns.Children.Add($cancel)

    $ok = New-Object System.Windows.Controls.Button
    $ok.Content = "Save"
    $ok.Width = 78
    $ok.Height = 30
    $ok.Style = $window.Resources["BtnPrimary"]
    $ok.IsDefault = $true
    $ok.Add_Click({
        $val = $tb.Text.Trim()
        if (-not (Test-ValidBoxName $val)) {
            $hint.Text = "Invalid name. Use letters, digits, '-' or '_'."
            $hint.Foreground = "#FF3B30"
            return
        }
        $dlg.Tag = $val
        $dlg.DialogResult = $true
    })
    [void]$btns.Children.Add($ok)

    [void]$stack.Children.Add($btns)
    $dlg.Content = $stack
    $dlg.Add_Loaded({ $tb.Focus(); $tb.SelectAll() })

    if ($dlg.ShowDialog() -eq $true) { return [string]$dlg.Tag }
    return $null
}

function Show-TextDialog {
    param([string]$Title, [string]$ContentText)
    $dlg = New-Object System.Windows.Window
    $dlg.Title = $Title
    $dlg.Width = 600
    $dlg.Height = 420
    $dlg.WindowStartupLocation = "CenterOwner"
    $dlg.Owner = $window
    $dlg.Background = "#FFFFFF"
    $dlg.FontFamily = "Segoe UI"

    $grid = New-Object System.Windows.Controls.Grid
    $grid.Margin = "18"
    $r1 = New-Object System.Windows.Controls.RowDefinition; $r1.Height = "*"
    $r2 = New-Object System.Windows.Controls.RowDefinition; $r2.Height = "Auto"
    [void]$grid.RowDefinitions.Add($r1)
    [void]$grid.RowDefinitions.Add($r2)

    $tb = New-Object System.Windows.Controls.TextBox
    $tb.Text = $ContentText
    $tb.IsReadOnly = $true
    $tb.FontFamily = "Consolas"
    $tb.FontSize = 12
    $tb.Background = "#F5F5F7"
    $tb.BorderBrush = "#E5E5EA"
    $tb.BorderThickness = "1"
    $tb.Padding = "12"
    $tb.VerticalScrollBarVisibility = "Auto"
    $tb.HorizontalScrollBarVisibility = "Auto"
    $tb.VerticalContentAlignment = "Top"
    [System.Windows.Controls.Grid]::SetRow($tb, 0)
    [void]$grid.Children.Add($tb)

    $close = New-Object System.Windows.Controls.Button
    $close.Content = "Done"
    $close.Width = 78
    $close.Height = 30
    $close.Margin = "0,12,0,0"
    $close.HorizontalAlignment = "Right"
    $close.Style = $window.Resources["BtnSubtle"]
    $close.IsCancel = $true
    [System.Windows.Controls.Grid]::SetRow($close, 1)
    [void]$grid.Children.Add($close)

    $dlg.Content = $grid
    [void]$dlg.ShowDialog()
}

function Show-RulesDialog {
    param([string]$BoxName)
    $dlg = New-Object System.Windows.Window
    $dlg.Title = "Rules - $BoxName"
    $dlg.Width = 520
    $dlg.Height = 380
    $dlg.WindowStartupLocation = "CenterOwner"
    $dlg.Owner = $window
    $dlg.Background = "#FFFFFF"
    $dlg.FontFamily = "Segoe UI"

    $grid = New-Object System.Windows.Controls.Grid
    $grid.Margin = "20"
    $r0 = New-Object System.Windows.Controls.RowDefinition; $r0.Height = "Auto"
    $r1 = New-Object System.Windows.Controls.RowDefinition; $r1.Height = "*"
    $r2 = New-Object System.Windows.Controls.RowDefinition; $r2.Height = "Auto"
    [void]$grid.RowDefinitions.Add($r0)
    [void]$grid.RowDefinitions.Add($r1)
    [void]$grid.RowDefinitions.Add($r2)

    $top = New-Object System.Windows.Controls.StackPanel
    $top.Orientation = "Horizontal"
    $top.Margin = "0,0,0,12"

    $btnBlock = New-Object System.Windows.Controls.Button
    $btnBlock.Content = "+ Block Folder"
    $btnBlock.Height = 30
    $btnBlock.Margin = "0,0,8,0"
    $btnBlock.Style = $window.Resources["BtnSubtle"]
    [void]$top.Children.Add($btnBlock)

    $btnPass = New-Object System.Windows.Controls.Button
    $btnPass.Content = "+ Passthrough"
    $btnPass.Height = 30
    $btnPass.Margin = "0,0,8,0"
    $btnPass.Style = $window.Resources["BtnSubtle"]
    [void]$top.Children.Add($btnPass)

    $btnRemove = New-Object System.Windows.Controls.Button
    $btnRemove.Content = "Remove"
    $btnRemove.Height = 30
    $btnRemove.Style = $window.Resources["BtnSubtle"]
    [void]$top.Children.Add($btnRemove)

    [System.Windows.Controls.Grid]::SetRow($top, 0)
    [void]$grid.Children.Add($top)

    $lb = New-Object System.Windows.Controls.ListBox
    $lb.Background = "#F5F5F7"
    $lb.BorderBrush = "#E5E5EA"
    $lb.BorderThickness = "1"
    $lb.FontFamily = "Consolas"
    $lb.FontSize = 12
    $lb.Padding = "4"
    [System.Windows.Controls.Grid]::SetRow($lb, 1)
    [void]$grid.Children.Add($lb)

    $loadRules = {
        $lb.Items.Clear()
        $cf = Invoke-Sbx @("config", $BoxName)
        if ($cf.ExitCode -eq 0) {
            foreach ($line in ($cf.StdOut -split "`r?`n")) {
                $t = $line.Trim()
                if ($t -and $t -notlike "no config rules*") { [void]$lb.Items.Add($t) }
            }
        }
    }

    $btnBlock.Add_Click({
        $fb = New-Object System.Windows.Forms.FolderBrowserDialog
        if ($fb.ShowDialog() -eq "OK") {
            [void](Invoke-Sbx @("config", $BoxName, "block", $fb.SelectedPath))
            & $loadRules
        }
    })
    $btnPass.Add_Click({
        $fb = New-Object System.Windows.Forms.FolderBrowserDialog
        if ($fb.ShowDialog() -eq "OK") {
            [void](Invoke-Sbx @("config", $BoxName, "passthrough", $fb.SelectedPath))
            & $loadRules
        }
    })
    $btnRemove.Add_Click({
        $sel = [string]$lb.SelectedItem
        if (-not $sel) { return }
        if ($sel -match '^\s*(\S+)\s*=\s*(.+)$') {
            $kind = $Matches[1].Trim()
            $val  = $Matches[2].Trim()
            if ($kind -eq "network") {
                [void](Invoke-Sbx @("config", $BoxName, "network", "allow"))
            } else {
                [void](Invoke-Sbx @("config", $BoxName, "remove", $kind, $val))
            }
            & $loadRules
        }
    })

    $done = New-Object System.Windows.Controls.Button
    $done.Content = "Done"
    $done.Width = 78
    $done.Height = 30
    $done.Margin = "0,12,0,0"
    $done.HorizontalAlignment = "Right"
    $done.Style = $window.Resources["BtnPrimary"]
    $done.IsCancel = $true
    [System.Windows.Controls.Grid]::SetRow($done, 2)
    [void]$grid.Children.Add($done)

    $dlg.Content = $grid
    & $loadRules
    [void]$dlg.ShowDialog()
    Update-BoxView
}

function Show-PolicyDialog {
    param([string]$BoxName)
    $dlg = New-Object System.Windows.Window
    $dlg.Title = "Policy Check - $BoxName"
    $dlg.Width = 500
    $dlg.Height = 230
    $dlg.ResizeMode = "NoResize"
    $dlg.WindowStartupLocation = "CenterOwner"
    $dlg.Owner = $window
    $dlg.Background = "#FFFFFF"
    $dlg.FontFamily = "Segoe UI"

    $stack = New-Object System.Windows.Controls.StackPanel
    $stack.Margin = "20"

    $row = New-Object System.Windows.Controls.Grid
    $row.Margin = "0,0,0,14"
    $c0 = New-Object System.Windows.Controls.ColumnDefinition; $c0.Width = "*"
    $c1 = New-Object System.Windows.Controls.ColumnDefinition; $c1.Width = "8"
    $c2 = New-Object System.Windows.Controls.ColumnDefinition; $c2.Width = "96"
    $c3 = New-Object System.Windows.Controls.ColumnDefinition; $c3.Width = "8"
    $c4 = New-Object System.Windows.Controls.ColumnDefinition; $c4.Width = "Auto"
    [void]$row.ColumnDefinitions.Add($c0)
    [void]$row.ColumnDefinitions.Add($c1)
    [void]$row.ColumnDefinitions.Add($c2)
    [void]$row.ColumnDefinitions.Add($c3)
    [void]$row.ColumnDefinitions.Add($c4)

    $tb = New-Object System.Windows.Controls.TextBox
    $tb.Text = "C:\Temp\example.txt"
    $tb.Height = 32
    $tb.FontFamily = "Consolas"
    $tb.Padding = "8,4"
    [System.Windows.Controls.Grid]::SetColumn($tb, 0)
    [void]$row.Children.Add($tb)

    $cmb = New-Object System.Windows.Controls.ComboBox
    $cmb.Height = 32
    $cmb.VerticalContentAlignment = "Center"
    foreach ($op in @("read","write","delete","setinfo")) { [void]$cmb.Items.Add($op) }
    $cmb.SelectedIndex = 0
    [System.Windows.Controls.Grid]::SetColumn($cmb, 2)
    [void]$row.Children.Add($cmb)

    $btn = New-Object System.Windows.Controls.Button
    $btn.Content = "Check"
    $btn.Height = 32
    $btn.Padding = "14,0"
    $btn.Style = $window.Resources["BtnPrimary"]
    [System.Windows.Controls.Grid]::SetColumn($btn, 4)
    [void]$row.Children.Add($btn)
    [void]$stack.Children.Add($row)

    $resBox = New-Object System.Windows.Controls.Border
    $resBox.Background = "#F5F5F7"
    $resBox.CornerRadius = "8"
    $resBox.Padding = "14,12"
    $resText = New-Object System.Windows.Controls.TextBlock
    $resText.Text = "Enter a path to see how this box handles it."
    $resText.FontFamily = "Consolas"
    $resText.FontSize = 12
    $resText.Foreground = "#3A3A3C"
    $resText.TextWrapping = "Wrap"
    $resBox.Child = $resText
    [void]$stack.Children.Add($resBox)

    $btn.Add_Click({
        $p = $tb.Text.Trim()
        $op = [string]$cmb.SelectedItem
        if (-not $p) { return }
        $r = Invoke-Sbx @("policy", $BoxName, $p, $op)
        $resText.Text = $r.Output
    })

    $dlg.Content = $stack
    [void]$dlg.ShowDialog()
}

[xml]$xaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="sbx"
        Width="920" Height="600"
        MinWidth="720" MinHeight="480"
        WindowStartupLocation="CenterScreen"
        Background="#FFFFFF"
        Foreground="#1D1D1F"
        FontFamily="Segoe UI"
        FontSize="13">
    <Window.Resources>
        <!-- Primary System Blue button -->
        <Style x:Key="BtnPrimary" TargetType="Button">
            <Setter Property="Background" Value="#007AFF"/>
            <Setter Property="Foreground" Value="#FFFFFF"/>
            <Setter Property="BorderThickness" Value="0"/>
            <Setter Property="Padding" Value="15,0"/>
            <Setter Property="FontSize" Value="12.5"/>
            <Setter Property="FontWeight" Value="SemiBold"/>
            <Setter Property="Cursor" Value="Hand"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="Button">
                        <Border x:Name="bd" Background="{TemplateBinding Background}" CornerRadius="7" Padding="{TemplateBinding Padding}">
                            <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
                        </Border>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsMouseOver" Value="True">
                                <Setter TargetName="bd" Property="Background" Value="#0066D6"/>
                            </Trigger>
                            <Trigger Property="IsPressed" Value="True">
                                <Setter TargetName="bd" Property="Background" Value="#0052AD"/>
                            </Trigger>
                            <Trigger Property="IsEnabled" Value="False">
                                <Setter TargetName="bd" Property="Opacity" Value="0.4"/>
                            </Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>

        <!-- Quiet secondary button -->
        <Style x:Key="BtnSubtle" TargetType="Button">
            <Setter Property="Background" Value="#F2F2F7"/>
            <Setter Property="Foreground" Value="#1D1D1F"/>
            <Setter Property="BorderThickness" Value="0"/>
            <Setter Property="Padding" Value="13,0"/>
            <Setter Property="FontSize" Value="12.5"/>
            <Setter Property="FontWeight" Value="Medium"/>
            <Setter Property="Cursor" Value="Hand"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="Button">
                        <Border x:Name="bd" Background="{TemplateBinding Background}" CornerRadius="7" Padding="{TemplateBinding Padding}">
                            <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
                        </Border>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsMouseOver" Value="True">
                                <Setter TargetName="bd" Property="Background" Value="#E5E5EA"/>
                            </Trigger>
                            <Trigger Property="IsPressed" Value="True">
                                <Setter TargetName="bd" Property="Background" Value="#D8D8DF"/>
                            </Trigger>
                            <Trigger Property="IsEnabled" Value="False">
                                <Setter TargetName="bd" Property="Opacity" Value="0.4"/>
                            </Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>

        <!-- Ghost icon button -->
        <Style x:Key="BtnIcon" TargetType="Button">
            <Setter Property="Background" Value="Transparent"/>
            <Setter Property="Foreground" Value="#6E6E73"/>
            <Setter Property="BorderThickness" Value="0"/>
            <Setter Property="FontSize" Value="15"/>
            <Setter Property="Cursor" Value="Hand"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="Button">
                        <Border x:Name="bd" Background="{TemplateBinding Background}" CornerRadius="6">
                            <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
                        </Border>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsMouseOver" Value="True">
                                <Setter TargetName="bd" Property="Background" Value="#E5E5EA"/>
                                <Setter Property="Foreground" Value="#1D1D1F"/>
                            </Trigger>
                            <Trigger Property="IsPressed" Value="True">
                                <Setter TargetName="bd" Property="Background" Value="#D8D8DF"/>
                            </Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>

        <!-- Finder-style sidebar item -->
        <Style x:Key="SidebarItem" TargetType="ListBoxItem">
            <Setter Property="Background" Value="Transparent"/>
            <Setter Property="Foreground" Value="#1D1D1F"/>
            <Setter Property="Padding" Value="11,7"/>
            <Setter Property="Margin" Value="0,1"/>
            <Setter Property="Cursor" Value="Hand"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="ListBoxItem">
                        <Border x:Name="bd" Background="{TemplateBinding Background}" CornerRadius="6" Padding="{TemplateBinding Padding}">
                            <ContentPresenter/>
                        </Border>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsMouseOver" Value="True">
                                <Setter TargetName="bd" Property="Background" Value="#E5E5EA"/>
                            </Trigger>
                            <Trigger Property="IsSelected" Value="True">
                                <Setter TargetName="bd" Property="Background" Value="#007AFF"/>
                                <Setter Property="Foreground" Value="#FFFFFF"/>
                                <Setter Property="FontWeight" Value="SemiBold"/>
                            </Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>

        <!-- Minimal list row -->
        <Style x:Key="CleanRow" TargetType="ListBoxItem">
            <Setter Property="Background" Value="Transparent"/>
            <Setter Property="Foreground" Value="#1D1D1F"/>
            <Setter Property="Padding" Value="10,7"/>
            <Setter Property="HorizontalContentAlignment" Value="Stretch"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="ListBoxItem">
                        <Border x:Name="bd" Background="{TemplateBinding Background}" CornerRadius="6" Padding="{TemplateBinding Padding}" Margin="0,1">
                            <ContentPresenter/>
                        </Border>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsMouseOver" Value="True">
                                <Setter TargetName="bd" Property="Background" Value="#F5F5F7"/>
                            </Trigger>
                            <Trigger Property="IsSelected" Value="True">
                                <Setter TargetName="bd" Property="Background" Value="#EBF3FF"/>
                                <Setter Property="Foreground" Value="#0055B3"/>
                            </Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>

        <!-- Two-way Segmented control -->
        <Style x:Key="SegTab" TargetType="RadioButton">
            <Setter Property="Foreground" Value="#6E6E73"/>
            <Setter Property="FontSize" Value="12.5"/>
            <Setter Property="FontWeight" Value="Medium"/>
            <Setter Property="Padding" Value="18,5"/>
            <Setter Property="Cursor" Value="Hand"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="RadioButton">
                        <Border x:Name="bd" Background="Transparent" CornerRadius="6" Padding="{TemplateBinding Padding}">
                            <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
                        </Border>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsMouseOver" Value="True">
                                <Setter Property="Foreground" Value="#1D1D1F"/>
                            </Trigger>
                            <Trigger Property="IsChecked" Value="True">
                                <Setter TargetName="bd" Property="Background" Value="#FFFFFF"/>
                                <Setter Property="Foreground" Value="#1D1D1F"/>
                                <Setter Property="FontWeight" Value="SemiBold"/>
                            </Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>

        <!-- Minimal TextBox -->
        <Style TargetType="TextBox">
            <Setter Property="Background" Value="#F5F5F7"/>
            <Setter Property="Foreground" Value="#1D1D1F"/>
            <Setter Property="BorderThickness" Value="0"/>
            <Setter Property="Padding" Value="10,0"/>
            <Setter Property="VerticalContentAlignment" Value="Center"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="TextBox">
                        <Border x:Name="bd" Background="{TemplateBinding Background}" BorderBrush="Transparent" BorderThickness="1" CornerRadius="6">
                            <ScrollViewer x:Name="PART_ContentHost" Margin="1"/>
                        </Border>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsFocused" Value="True">
                                <Setter TargetName="bd" Property="Background" Value="#FFFFFF"/>
                                <Setter TargetName="bd" Property="BorderBrush" Value="#007AFF"/>
                            </Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>
    </Window.Resources>

    <Grid>
        <Grid.ColumnDefinitions>
            <ColumnDefinition Width="220"/>
            <ColumnDefinition Width="*"/>
        </Grid.ColumnDefinitions>

        <!-- Left Sidebar -->
        <Border Grid.Column="0" Background="#F2F2F7" BorderBrush="#E5E5EA" BorderThickness="0,0,1,0">
            <Grid Margin="12,16,12,14">
                <Grid.RowDefinitions>
                    <RowDefinition Height="Auto"/>
                    <RowDefinition Height="*"/>
                </Grid.RowDefinitions>

                <Grid Grid.Row="0" Margin="6,0,2,14">
                    <TextBlock Text="sbx" FontSize="18" FontWeight="SemiBold" Foreground="#1D1D1F" VerticalAlignment="Center"/>
                    <Button x:Name="BtnNewBox" Content="+" Width="28" Height="28" FontSize="17"
                            Style="{StaticResource BtnIcon}" HorizontalAlignment="Right" ToolTip="New box"/>
                </Grid>

                <ListBox x:Name="ListBoxes"
                         Grid.Row="1"
                         Background="Transparent"
                         BorderThickness="0"
                         ItemContainerStyle="{StaticResource SidebarItem}"
                         ScrollViewer.HorizontalScrollBarVisibility="Disabled">
                    <ListBox.ContextMenu>
                        <ContextMenu>
                            <MenuItem x:Name="CtxRunBox" Header="Run Program..."/>
                            <MenuItem x:Name="CtxExploreBox" Header="Explore Box Only"/>
                            <MenuItem x:Name="CtxBrowseExplorer" Header="Browse in Explorer..."/>
                            <Separator/>
                            <MenuItem x:Name="CtxRenameBox" Header="Rename..."/>
                            <MenuItem x:Name="CtxDeleteBox" Header="Delete"/>
                        </ContextMenu>
                    </ListBox.ContextMenu>
                </ListBox>
            </Grid>
        </Border>

        <!-- Main Workspace -->
        <Grid Grid.Column="1" Margin="28,22,28,16">
            <Grid.RowDefinitions>
                <RowDefinition Height="Auto"/>
                <RowDefinition Height="Auto"/>
                <RowDefinition Height="*"/>
                <RowDefinition Height="Auto"/>
            </Grid.RowDefinitions>

            <!-- Header: Title + 3 Clean Actions -->
            <Grid Grid.Row="0" Margin="0,0,0,18">
                <Grid.ColumnDefinitions>
                    <ColumnDefinition Width="*"/>
                    <ColumnDefinition Width="Auto"/>
                </Grid.ColumnDefinitions>

                <StackPanel Grid.Column="0" VerticalAlignment="Center">
                    <TextBlock x:Name="LblBoxTitle" Text="No box" FontSize="24" FontWeight="SemiBold" Foreground="#1D1D1F"/>
                    <TextBlock x:Name="LblBoxMeta" Text="Click + to create a box" FontSize="12" Foreground="#8E8E93" Margin="0,2,0,0"/>
                </StackPanel>

                <StackPanel Grid.Column="1" Orientation="Horizontal" VerticalAlignment="Center">
                    <Button x:Name="BtnRun" Content="Run" Height="31" Margin="0,0,8,0" Style="{StaticResource BtnPrimary}"/>
                    <Button x:Name="BtnExplore" Content="Explore" Height="31" Margin="0,0,6,0" Style="{StaticResource BtnSubtle}" ToolTip="Open box files in Windows Explorer"/>
                    <Button x:Name="BtnMore" Content="···" Width="31" Height="31" FontSize="14" Style="{StaticResource BtnSubtle}" ToolTip="More actions">
                        <Button.ContextMenu>
                            <ContextMenu x:Name="MoreMenu">
                                <MenuItem x:Name="MenuRename" Header="Rename Box..."/>
                                <MenuItem x:Name="MenuDelete" Header="Delete Box"/>
                                <Separator/>
                                <MenuItem x:Name="MenuLowIl" Header="Low Integrity Mode" IsCheckable="True"/>
                                <MenuItem x:Name="MenuToggleNet" Header="Block Network"/>
                                <MenuItem x:Name="MenuRules" Header="Rules..."/>
                                <MenuItem x:Name="MenuPolicy" Header="Policy Check..."/>
                                <Separator/>
                                <MenuItem x:Name="MenuLogs" Header="View Logs"/>
                                <MenuItem x:Name="MenuDoctor" Header="Doctor"/>
                                <MenuItem x:Name="MenuRefresh" Header="Refresh"/>
                            </ContextMenu>
                        </Button.ContextMenu>
                    </Button>
                </StackPanel>
            </Grid>

            <!-- 2-Way View Switch -->
            <Border Grid.Row="1" Background="#F2F2F7" CornerRadius="8" Padding="3" HorizontalAlignment="Left" Margin="0,0,0,14">
                <StackPanel Orientation="Horizontal">
                    <RadioButton x:Name="SegChanges" Content="Changes" Style="{StaticResource SegTab}" IsChecked="True"/>
                    <RadioButton x:Name="SegBrowse" Content="Browse" Style="{StaticResource SegTab}"/>
                </StackPanel>
            </Border>

            <!-- Content Area -->
            <Grid Grid.Row="2">
                <!-- View 1: Changes (box-only diff) -->
                <ListBox x:Name="ListChanges"
                         Background="Transparent"
                         BorderThickness="0"
                         ItemContainerStyle="{StaticResource CleanRow}"
                         ScrollViewer.HorizontalScrollBarVisibility="Disabled">
                    <ListBox.ContextMenu>
                        <ContextMenu>
                            <MenuItem x:Name="CtxRevealChange" Header="Show in Explorer"/>
                            <MenuItem x:Name="CtxRecoverChange" Header="Recover to..."/>
                        </ContextMenu>
                    </ListBox.ContextMenu>
                </ListBox>

                <!-- View 2: Browse (host files + box changes together) -->
                <Grid x:Name="PanelBrowse" Visibility="Collapsed">
                    <Grid.RowDefinitions>
                        <RowDefinition Height="Auto"/>
                        <RowDefinition Height="*"/>
                    </Grid.RowDefinitions>

                    <Grid Grid.Row="0" Margin="0,0,0,10">
                        <Grid.ColumnDefinitions>
                            <ColumnDefinition Width="Auto"/>
                            <ColumnDefinition Width="*"/>
                            <ColumnDefinition Width="Auto"/>
                            <ColumnDefinition Width="Auto"/>
                        </Grid.ColumnDefinitions>
                        <Button x:Name="BtnBrowseUp" Grid.Column="0" Content="↑" Width="28" Height="28" Margin="0,0,6,0"
                                Style="{StaticResource BtnIcon}" ToolTip="Parent folder"/>
                        <TextBox x:Name="TxtBrowsePath" Grid.Column="1" Height="28" FontSize="12" FontFamily="Consolas"/>
                        <Button x:Name="BtnBrowsePick" Grid.Column="2" Content="Folder..." Height="28" Margin="6,0,0,0"
                                Style="{StaticResource BtnSubtle}" FontSize="12"/>
                        <Button x:Name="BtnBrowseExplorer" Grid.Column="3" Content="Open in Explorer" Height="28" Margin="6,0,0,0"
                                Style="{StaticResource BtnPrimary}" FontSize="12" ToolTip="Open this folder in Windows Explorer inside the box (browse host + box files)"/>
                    </Grid>

                    <ListBox x:Name="ListBrowse"
                             Grid.Row="1"
                             Background="Transparent"
                             BorderThickness="0"
                             ItemContainerStyle="{StaticResource CleanRow}"
                             ScrollViewer.HorizontalScrollBarVisibility="Disabled">
                        <ListBox.ContextMenu>
                            <ContextMenu>
                                <MenuItem x:Name="CtxBrowseOpen" Header="Open"/>
                                <MenuItem x:Name="CtxBrowseReveal" Header="Show in Explorer"/>
                                <MenuItem x:Name="CtxBrowseRecover" Header="Recover to..."/>
                            </ContextMenu>
                        </ListBox.ContextMenu>
                    </ListBox>
                </Grid>
            </Grid>

            <!-- Quiet inline feedback -->
            <TextBlock x:Name="LblStatus" Grid.Row="3" Text="" FontSize="11.5" Foreground="#8E8E93" Margin="2,10,0,0"/>
        </Grid>
    </Grid>
</Window>
'@

$reader = New-Object System.Xml.XmlNodeReader $xaml
$window = [System.Windows.Markup.XamlReader]::Load($reader)

# Controls
$BtnNewBox        = $window.FindName("BtnNewBox")
$ListBoxes        = $window.FindName("ListBoxes")
$CtxRunBox        = $window.FindName("CtxRunBox")
$CtxExploreBox    = $window.FindName("CtxExploreBox")
$CtxBrowseExplorer = $window.FindName("CtxBrowseExplorer")
$CtxRenameBox     = $window.FindName("CtxRenameBox")
$CtxDeleteBox     = $window.FindName("CtxDeleteBox")

$LblBoxTitle      = $window.FindName("LblBoxTitle")
$LblBoxMeta       = $window.FindName("LblBoxMeta")
$BtnRun           = $window.FindName("BtnRun")
$BtnExplore       = $window.FindName("BtnExplore")
$BtnMore          = $window.FindName("BtnMore")
$MoreMenu         = $window.FindName("MoreMenu")

$MenuRename       = $window.FindName("MenuRename")
$MenuDelete       = $window.FindName("MenuDelete")
$MenuLowIl        = $window.FindName("MenuLowIl")
$MenuToggleNet    = $window.FindName("MenuToggleNet")
$MenuRules        = $window.FindName("MenuRules")
$MenuPolicy       = $window.FindName("MenuPolicy")
$MenuLogs         = $window.FindName("MenuLogs")
$MenuDoctor       = $window.FindName("MenuDoctor")
$MenuRefresh      = $window.FindName("MenuRefresh")

$SegChanges       = $window.FindName("SegChanges")
$SegBrowse        = $window.FindName("SegBrowse")

$ListChanges      = $window.FindName("ListChanges")
$CtxRevealChange  = $window.FindName("CtxRevealChange")
$CtxRecoverChange = $window.FindName("CtxRecoverChange")

$PanelBrowse      = $window.FindName("PanelBrowse")
$BtnBrowseUp      = $window.FindName("BtnBrowseUp")
$TxtBrowsePath    = $window.FindName("TxtBrowsePath")
$BtnBrowsePick    = $window.FindName("BtnBrowsePick")
$BtnBrowseExplorer = $window.FindName("BtnBrowseExplorer")
$ListBrowse       = $window.FindName("ListBrowse")
$CtxBrowseOpen    = $window.FindName("CtxBrowseOpen")
$CtxBrowseReveal  = $window.FindName("CtxBrowseReveal")
$CtxBrowseRecover = $window.FindName("CtxBrowseRecover")

$LblStatus        = $window.FindName("LblStatus")

$bc = [System.Windows.Media.BrushConverter]::new()
$brushMuted  = $bc.ConvertFromString("#8E8E93")
$brushText   = $bc.ConvertFromString("#1D1D1F")
$brushBlue   = $bc.ConvertFromString("#007AFF")
$brushGreen  = $bc.ConvertFromString("#248A3D")
$brushOrange = $bc.ConvertFromString("#D97706")
$brushRed    = $bc.ConvertFromString("#FF3B30")

$script:CurrentNetwork = "allowed"
$script:CurrentBrowsePath = [Environment]::GetFolderPath("Desktop")
if (-not (Test-Path $script:CurrentBrowsePath)) { $script:CurrentBrowsePath = "C:\" }

function Set-Status {
    param([string]$Message, [bool]$IsError = $false)
    $LblStatus.Text = $Message
    $LblStatus.Foreground = if ($IsError) { $brushRed } else { $brushMuted }
}

function Selected-Box {
    if ($ListBoxes.SelectedItem) { return [string]$ListBoxes.SelectedItem }
    return $null
}

function New-ListRow {
    param(
        [string]$Primary,
        [string]$Badge = "",
        $BadgeBrush = $null,
        $TagObj = $null
    )
    $item = New-Object System.Windows.Controls.ListBoxItem
    $item.Style = $window.Resources["CleanRow"]
    $item.Tag = $TagObj

    $g = New-Object System.Windows.Controls.Grid
    $c0 = New-Object System.Windows.Controls.ColumnDefinition; $c0.Width = "*"
    $c1 = New-Object System.Windows.Controls.ColumnDefinition; $c1.Width = "Auto"
    [void]$g.ColumnDefinitions.Add($c0)
    [void]$g.ColumnDefinitions.Add($c1)

    $tb = New-Object System.Windows.Controls.TextBlock
    $tb.Text = $Primary
    $tb.FontSize = 12.5
    $tb.Foreground = $brushText
    $tb.TextTrimming = "CharacterEllipsis"
    [System.Windows.Controls.Grid]::SetColumn($tb, 0)
    [void]$g.Children.Add($tb)

    if ($Badge) {
        $bd = New-Object System.Windows.Controls.TextBlock
        $bd.Text = $Badge
        $bd.FontSize = 11
        $bd.FontWeight = "SemiBold"
        $bd.Foreground = if ($BadgeBrush) { $BadgeBrush } else { $brushMuted }
        $bd.Margin = "12,0,0,0"
        $bd.VerticalAlignment = "Center"
        [System.Windows.Controls.Grid]::SetColumn($bd, 1)
        [void]$g.Children.Add($bd)
    }

    $item.Content = $g
    return $item
}

function Update-BrowseView {
    param([string]$FolderPath = "")
    if ($FolderPath) { $script:CurrentBrowsePath = $FolderPath }
    $path = $script:CurrentBrowsePath.Trim()
    if (-not $path) { return }
    $TxtBrowsePath.Text = $path
    $ListBrowse.Items.Clear()

    $b = Selected-Box
    $entries = @{}

    # 1. Host directory entries (real original files)
    if (Test-Path -LiteralPath $path) {
        try {
            foreach ($it in (Get-ChildItem -LiteralPath $path -Force -ErrorAction SilentlyContinue)) {
                $key = $it.Name.ToLowerInvariant()
                $entries[$key] = [pscustomobject]@{
                    Name   = $it.Name
                    Full   = $it.FullName
                    Shadow = $null
                    IsDir  = $it.PSIsContainer
                    State  = "host"
                }
            }
        } catch {}
    }

    # 2. Overlay box shadow entries and hide box-deleted entries
    if ($b) {
        $shadowDir = Get-BoxAreaPath $b "drive" $path
        if ($shadowDir -and (Test-Path -LiteralPath $shadowDir)) {
            try {
                foreach ($it in (Get-ChildItem -LiteralPath $shadowDir -Force -ErrorAction SilentlyContinue)) {
                    $key = $it.Name.ToLowerInvariant()
                    $realFull = Join-Path $path $it.Name
                    if ($entries.ContainsKey($key)) {
                        $entries[$key].Shadow = $it.FullName
                        if (-not $it.PSIsContainer) { $entries[$key].State = "modified" }
                    } else {
                        $entries[$key] = [pscustomobject]@{
                            Name   = $it.Name
                            Full   = $realFull
                            Shadow = $it.FullName
                            IsDir  = $it.PSIsContainer
                            State  = "new"
                        }
                    }
                }
            } catch {}
        }

        $deletedDir = Get-BoxAreaPath $b "deleted" $path
        if ($deletedDir -and (Test-Path -LiteralPath $deletedDir)) {
            try {
                foreach ($it in (Get-ChildItem -LiteralPath $deletedDir -Force -ErrorAction SilentlyContinue)) {
                    $key = $it.Name.ToLowerInvariant()
                    if ($entries.ContainsKey($key)) { $entries.Remove($key) }
                }
            } catch {}
        }
    }

    $sorted = $entries.Values | Sort-Object @{ Expression = { -not $_.IsDir } }, Name
    foreach ($e in $sorted) {
        $label = if ($e.IsDir) { "$($e.Name)/" } else { $e.Name }
        $badge = switch ($e.State) {
            "new"      { "Box" }
            "modified" { "Modified" }
            default    { "" }
        }
        $bBrush = switch ($e.State) {
            "new"      { $brushBlue }
            "modified" { $brushOrange }
            default    { $brushMuted }
        }
        [void]$ListBrowse.Items.Add((New-ListRow -Primary $label -Badge $badge -BadgeBrush $bBrush -TagObj $e))
    }

    if ($ListBrowse.Items.Count -eq 0) {
        [void]$ListBrowse.Items.Add((New-ListRow -Primary "Folder is empty" -Badge "" -TagObj $null))
    }
}

function Update-BoxView {
    $b = Selected-Box
    if (-not $b) {
        $LblBoxTitle.Text = "No box"
        $LblBoxMeta.Text = "Click + to create a box"
        $BtnRun.IsEnabled = $false
        $BtnExplore.IsEnabled = $false
        $ListChanges.Items.Clear()
        return
    }

    $LblBoxTitle.Text = $b
    $BtnRun.IsEnabled = $true
    $BtnExplore.IsEnabled = $true

    $changesSummary = "0 changes"
    $script:CurrentNetwork = "allowed"

    $st = Invoke-Sbx @("status", $b)
    if ($st.ExitCode -eq 0) {
        if ($st.Output -match 'changes:\s*(\d+)\s*new,\s*(\d+)\s*modified,\s*(\d+)\s*deleted') {
            $total = [int]$Matches[1] + [int]$Matches[2] + [int]$Matches[3]
            $changesSummary = if ($total -eq 1) { "1 change" } else { "$total changes" }
        }
        if ($st.Output -match 'network:\s*(\S+)') {
            $script:CurrentNetwork = $Matches[1]
        }
    }
    $LblBoxMeta.Text = "$changesSummary  ·  Network $script:CurrentNetwork"
    $MenuToggleNet.Header = if ($script:CurrentNetwork -eq "blocked") { "Allow Network" } else { "Block Network" }

    $ListChanges.Items.Clear()
    $fl = Invoke-Sbx @("files", $b)
    if ($fl.ExitCode -eq 0) {
        foreach ($line in ($fl.StdOut -split "`r?`n")) {
            $t = $line.Trim()
            if ($t -match '^(new|modified|deleted)\s+(.+)$') {
                $kind = $Matches[1]
                $real = $Matches[2].Trim()
                $badgeBrush = switch ($kind) {
                    "new"      { $brushGreen }
                    "modified" { $brushOrange }
                    "deleted"  { $brushRed }
                }
                $tag = [pscustomobject]@{ Kind = $kind; Real = $real }
                [void]$ListChanges.Items.Add((New-ListRow -Primary $real -Badge $kind -BadgeBrush $badgeBrush -TagObj $tag))
            }
        }
    }
    if ($ListChanges.Items.Count -eq 0) {
        [void]$ListChanges.Items.Add((New-ListRow -Primary "No changes yet" -Badge "" -TagObj $null))
    }

    if ($SegBrowse.IsChecked) { Update-BrowseView }
}

function Refresh-Boxes {
    param([string]$SelectName = "")
    $prev = if ($SelectName) { $SelectName } else { [string]$ListBoxes.SelectedItem }
    $ListBoxes.Items.Clear()
    $res = Invoke-Sbx @("list")
    foreach ($line in ($res.StdOut -split "`r?`n")) {
        $name = $line.Trim()
        if ($name -and $name -notlike "no boxes*") { [void]$ListBoxes.Items.Add($name) }
    }
    if ($prev -and $ListBoxes.Items.Contains($prev)) {
        $ListBoxes.SelectedItem = $prev
    } elseif ($ListBoxes.Items.Count -gt 0) {
        $ListBoxes.SelectedIndex = 0
    } else {
        Update-BoxView
    }
}

function Create-NewBox {
    $name = Show-NameDialog -Title "New Box" -Prompt "Name your box"
    if (-not $name) { return }
    $root = Get-BoxRoot $name
    if (Test-Path $root) {
        Refresh-Boxes -SelectName $name
        Set-Status "'$name' already exists."
        return
    }
    try {
        New-Item -ItemType Directory -Force -Path (Join-Path $root "drive") | Out-Null
        Refresh-Boxes -SelectName $name
        Set-Status "Created '$name'."
    } catch {
        Set-Status "Could not create '$name': $($_.Exception.Message)" $true
    }
}

function Rename-SelectedBox {
    $old = Selected-Box
    if (-not $old) { return }
    $newName = Show-NameDialog -Title "Rename Box" -Prompt "Rename '$old' to" -DefaultValue $old
    if (-not $newName -or $newName -eq $old) { return }
    $oldRoot = Get-BoxRoot $old
    $newRoot = Get-BoxRoot $newName
    if (Test-Path $newRoot) {
        Set-Status "A box named '$newName' already exists." $true
        return
    }
    try {
        Rename-Item -Path $oldRoot -NewName $newName -ErrorAction Stop
        Refresh-Boxes -SelectName $newName
        Set-Status "Renamed '$old' to '$newName'."
    } catch {
        Set-Status "Could not rename '$old' (close programs running in it first)." $true
    }
}

function Delete-SelectedBox {
    $b = Selected-Box
    if (-not $b) { return }
    $confirm = [System.Windows.MessageBox]::Show(
        "Delete '$b' and all of its isolated files?",
        "Delete Box",
        [System.Windows.MessageBoxButton]::YesNo,
        [System.Windows.MessageBoxImage]::Warning
    )
    if ($confirm -eq "Yes") {
        $res = Invoke-Sbx @("delete", $b)
        Set-Status $(if ($res.ExitCode -eq 0) { "Deleted '$b'." } else { $res.Output }) ($res.ExitCode -ne 0)
        Refresh-Boxes
    }
}

function Run-ProgramInBox {
    $b = Selected-Box
    if (-not $b) { return }
    $dlg = New-Object System.Windows.Forms.OpenFileDialog
    $dlg.Title = "Run Program in '$b'"
    $dlg.Filter = "Executables (*.exe)|*.exe|All files (*.*)|*.*"
    if ($dlg.ShowDialog() -eq "OK") {
        $launchArgs = @("run", $b)
        if ($MenuLowIl.IsChecked) { $launchArgs += "--low-il" }
        $launchArgs += $dlg.FileName
        $argStr = ($launchArgs | ForEach-Object {
            if ($_ -match '[\s"]') { '"' + ($_ -replace '"', '\"') + '"' } else { $_ }
        }) -join ' '
        Start-Process -FilePath $SbxExe -ArgumentList $argStr | Out-Null
        Set-Status "Launched $([System.IO.Path]::GetFileName($dlg.FileName)) in '$b'."
        Start-Sleep -Milliseconds 350
        Refresh-Boxes -SelectName $b
    }
}

function Explore-Box {
    $b = Selected-Box
    if (-not $b) { return }
    $root = Get-BoxRoot $b
    $drive = Join-Path $root "drive"
    $target = if (Test-Path $drive) { $drive } elseif (Test-Path $root) { $root } else { $null }
    if (-not $target) { Set-Status "No folder on disk yet for '$b'." $true; return }
    Start-Process -FilePath "explorer.exe" -ArgumentList "`"$target`""
    Set-Status "Opened '$b' in Explorer."
}

function Reveal-Change {
    $b = Selected-Box
    $item = $ListChanges.SelectedItem
    if (-not $b -or -not $item -or -not $item.Tag) { Explore-Box; return }
    $shadow = Get-BoxAreaPath $b "drive" $item.Tag.Real
    if ($shadow -and (Test-Path $shadow)) {
        Start-Process -FilePath "explorer.exe" -ArgumentList "/select,`"$shadow`""
        return
    }
    Explore-Box
}

function Recover-Path {
    param([string]$RealPath)
    $b = Selected-Box
    if (-not $b -or -not $RealPath) { return }
    if ($RealPath.EndsWith("\")) { Set-Status "Select a file, not a folder." $true; return }
    $dlg = New-Object System.Windows.Forms.SaveFileDialog
    $dlg.FileName = [System.IO.Path]::GetFileName($RealPath)
    if ($dlg.ShowDialog() -eq "OK") {
        $res = Invoke-Sbx @("recover", $b, $RealPath, $dlg.FileName, "--force")
        Set-Status $res.Output ($res.ExitCode -ne 0)
    }
}

function Browse-InExplorer {
    param([string]$FolderPath = "")
    $b = Selected-Box
    if (-not $b) { return }
    $target = if ($FolderPath) { $FolderPath.Trim() } else { $script:CurrentBrowsePath.Trim() }
    if (-not $target -or -not (Test-Path -LiteralPath $target)) {
        $target = [Environment]::GetFolderPath("Desktop")
    }
    $launchArgs = @("run", $b)
    if ($MenuLowIl.IsChecked) { $launchArgs += "--low-il" }
    $launchArgs += @("C:\Windows\explorer.exe", "/separate,/n,$target")
    $argStr = ($launchArgs | ForEach-Object {
        if ($_ -match '[\s"]') { '"' + ($_ -replace '"', '\"') + '"' } else { $_ }
    }) -join ' '
    Start-Process -FilePath $SbxExe -ArgumentList $argStr | Out-Null
    Set-Status "Opened '$target' in Windows Explorer inside '$b'."
}

function Open-BrowseSelection {
    $item = $ListBrowse.SelectedItem
    if (-not $item -or -not $item.Tag) { return }
    $e = $item.Tag
    if ($e.IsDir) {
        Update-BrowseView $e.Full
        return
    }
    $target = if ($e.Shadow -and (Test-Path $e.Shadow)) { $e.Shadow } else { $e.Full }
    if (Test-Path $target) {
        Start-Process -FilePath "explorer.exe" -ArgumentList "/select,`"$target`""
    }
}

# Events
$ListBoxes.Add_SelectionChanged({ Update-BoxView })
$BtnNewBox.Add_Click({ Create-NewBox })
$BtnRun.Add_Click({ Run-ProgramInBox })
$BtnExplore.Add_Click({ Explore-Box })
$BtnMore.Add_Click({
    $MoreMenu.PlacementTarget = $BtnMore
    $MoreMenu.Placement = [System.Windows.Controls.Primitives.PlacementMode]::Bottom
    $MoreMenu.IsOpen = $true
})

$CtxRunBox.Add_Click({ Run-ProgramInBox })
$CtxExploreBox.Add_Click({ Explore-Box })
$CtxBrowseExplorer.Add_Click({
    $fb = New-Object System.Windows.Forms.FolderBrowserDialog
    $fb.Description = "Choose a folder to browse in Windows Explorer"
    $fb.SelectedPath = $script:CurrentBrowsePath
    if ($fb.ShowDialog() -eq "OK") {
        $script:CurrentBrowsePath = $fb.SelectedPath
        Browse-InExplorer $fb.SelectedPath
    }
})
$CtxRenameBox.Add_Click({ Rename-SelectedBox })
$CtxDeleteBox.Add_Click({ Delete-SelectedBox })

$MenuRename.Add_Click({ Rename-SelectedBox })
$MenuDelete.Add_Click({ Delete-SelectedBox })
$MenuToggleNet.Add_Click({
    $b = Selected-Box; if (-not $b) { return }
    $next = if ($script:CurrentNetwork -eq "blocked") { "allow" } else { "block" }
    $res = Invoke-Sbx @("config", $b, "network", $next)
    Set-Status "Network set to $next." ($res.ExitCode -ne 0)
    Update-BoxView
})
$MenuRules.Add_Click({ $b = Selected-Box; if ($b) { Show-RulesDialog $b } })
$MenuPolicy.Add_Click({ $b = Selected-Box; if ($b) { Show-PolicyDialog $b } })
$MenuLogs.Add_Click({
    $b = Selected-Box; if (-not $b) { return }
    $res = Invoke-Sbx @("logs", $b)
    Show-TextDialog -Title "Logs - $b" -ContentText $res.Output
})
$MenuDoctor.Add_Click({
    $res = Invoke-Sbx @("doctor")
    Show-TextDialog -Title "Doctor" -ContentText $res.Output
})
$MenuRefresh.Add_Click({ Refresh-Boxes; Set-Status "Refreshed." })

$SegChanges.Add_Checked({
    $ListChanges.Visibility = "Visible"
    $PanelBrowse.Visibility = "Collapsed"
})
$SegBrowse.Add_Checked({
    $ListChanges.Visibility = "Collapsed"
    $PanelBrowse.Visibility = "Visible"
    Update-BrowseView
})

$ListChanges.Add_MouseDoubleClick({ Reveal-Change })
$CtxRevealChange.Add_Click({ Reveal-Change })
$CtxRecoverChange.Add_Click({
    $item = $ListChanges.SelectedItem
    if ($item -and $item.Tag -and $item.Tag.Kind -ne "deleted") { Recover-Path $item.Tag.Real }
})

$BtnBrowseUp.Add_Click({
    $parent = Split-Path -Parent $script:CurrentBrowsePath
    if ($parent) { Update-BrowseView $parent }
})
$TxtBrowsePath.Add_KeyDown({
    if ($_.Key -eq "Return") { Update-BrowseView $TxtBrowsePath.Text }
})
$BtnBrowseExplorer.Add_Click({ Browse-InExplorer $TxtBrowsePath.Text })
$BtnBrowsePick.Add_Click({
    $fb = New-Object System.Windows.Forms.FolderBrowserDialog
    $fb.SelectedPath = $script:CurrentBrowsePath
    if ($fb.ShowDialog() -eq "OK") { Update-BrowseView $fb.SelectedPath }
})
$ListBrowse.Add_MouseDoubleClick({ Open-BrowseSelection })
$CtxBrowseOpen.Add_Click({ Open-BrowseSelection })
$CtxBrowseReveal.Add_Click({
    $item = $ListBrowse.SelectedItem
    if (-not $item -or -not $item.Tag) { return }
    $e = $item.Tag
    $target = if ($e.Shadow -and (Test-Path $e.Shadow)) { $e.Shadow } else { $e.Full }
    if (Test-Path $target) { Start-Process -FilePath "explorer.exe" -ArgumentList "/select,`"$target`"" }
})
$CtxBrowseRecover.Add_Click({
    $item = $ListBrowse.SelectedItem
    if ($item -and $item.Tag -and $item.Tag.State -ne "host" -and -not $item.Tag.IsDir) {
        Recover-Path $item.Tag.Full
    } else {
        Set-Status "Only box files can be recovered." $true
    }
})

Refresh-Boxes
[void]$window.ShowDialog()
