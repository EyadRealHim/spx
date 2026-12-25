<#
.SYNOPSIS
    Apple-inspired minimalist WPF desktop manager for sbx.exe.
.DESCRIPTION
    Clean light-mode workspace with box create/rename/delete, launching programs
    in any box, two Explorer modes (Explore Box shadow folder + Browse Merged
    inside the sandbox), visual rule management, policy dry-run, and logs/doctor.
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

function Get-ShadowPath {
    param([string]$BoxName, [string]$RealPath)
    $clean = $RealPath.Trim().TrimEnd('\')
    if ($clean -match '^([A-Za-z]):\\?(.*)$') {
        $drive = $Matches[1].ToUpper()
        $rest  = $Matches[2]
        $root  = Get-BoxRoot $BoxName
        if ($rest) { return (Join-Path (Join-Path $root "drive\$drive") $rest) }
        return (Join-Path $root "drive\$drive")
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
    $dlg.Width = 380
    $dlg.Height = 195
    $dlg.ResizeMode = "NoResize"
    $dlg.WindowStartupLocation = "CenterOwner"
    $dlg.Owner = $window
    $dlg.Background = "#F5F5F7"
    $dlg.FontFamily = "Segoe UI"

    $stack = New-Object System.Windows.Controls.StackPanel
    $stack.Margin = "22,20,22,18"

    $lbl = New-Object System.Windows.Controls.TextBlock
    $lbl.Text = $Prompt
    $lbl.FontSize = 13
    $lbl.FontWeight = "SemiBold"
    $lbl.Foreground = "#1D1D1F"
    $lbl.Margin = "0,0,0,10"
    [void]$stack.Children.Add($lbl)

    $tb = New-Object System.Windows.Controls.TextBox
    $tb.Text = $DefaultValue
    $tb.Height = 34
    $tb.Padding = "10,6"
    $tb.FontSize = 13
    $tb.Background = "#FFFFFF"
    $tb.BorderBrush = "#D2D2D7"
    $tb.BorderThickness = "1"
    $tb.Margin = "0,0,0,6"
    [void]$stack.Children.Add($tb)

    $hint = New-Object System.Windows.Controls.TextBlock
    $hint.Text = "Letters, digits, '-' and '_' (up to 40 characters)."
    $hint.FontSize = 11
    $hint.Foreground = "#8E8E93"
    $hint.Margin = "2,0,0,14"
    [void]$stack.Children.Add($hint)

    $btns = New-Object System.Windows.Controls.StackPanel
    $btns.Orientation = "Horizontal"
    $btns.HorizontalAlignment = "Right"

    $cancel = New-Object System.Windows.Controls.Button
    $cancel.Content = "Cancel"
    $cancel.Width = 82
    $cancel.Height = 32
    $cancel.Margin = "0,0,8,0"
    $cancel.Style = $window.Resources["BtnSecondary"]
    $cancel.IsCancel = $true
    [void]$btns.Children.Add($cancel)

    $ok = New-Object System.Windows.Controls.Button
    $ok.Content = "Save"
    $ok.Width = 82
    $ok.Height = 32
    $ok.Style = $window.Resources["BtnPrimary"]
    $ok.IsDefault = $true
    $ok.Add_Click({
        $val = $tb.Text.Trim()
        if (-not (Test-ValidBoxName $val)) {
            $hint.Text = "Invalid name. Use letters, digits, '-' or '_' (max 40)."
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

[xml]$xaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="sbx"
        Width="1040" Height="680"
        MinWidth="880" MinHeight="560"
        WindowStartupLocation="CenterScreen"
        Background="#F5F5F7"
        Foreground="#1D1D1F"
        FontFamily="Segoe UI"
        FontSize="13">
    <Window.Resources>
        <!-- Apple-inspired soft button -->
        <Style x:Key="BtnSecondary" TargetType="Button">
            <Setter Property="Background" Value="#FFFFFF"/>
            <Setter Property="Foreground" Value="#1D1D1F"/>
            <Setter Property="BorderBrush" Value="#D2D2D7"/>
            <Setter Property="BorderThickness" Value="1"/>
            <Setter Property="Padding" Value="13,6"/>
            <Setter Property="FontSize" Value="12.5"/>
            <Setter Property="Cursor" Value="Hand"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="Button">
                        <Border x:Name="bd"
                                Background="{TemplateBinding Background}"
                                BorderBrush="{TemplateBinding BorderBrush}"
                                BorderThickness="{TemplateBinding BorderThickness}"
                                CornerRadius="8"
                                Padding="{TemplateBinding Padding}">
                            <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
                        </Border>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsMouseOver" Value="True">
                                <Setter TargetName="bd" Property="Background" Value="#F2F2F7"/>
                                <Setter TargetName="bd" Property="BorderBrush" Value="#C7C7CC"/>
                            </Trigger>
                            <Trigger Property="IsPressed" Value="True">
                                <Setter TargetName="bd" Property="Background" Value="#E5E5EA"/>
                            </Trigger>
                            <Trigger Property="IsEnabled" Value="False">
                                <Setter TargetName="bd" Property="Opacity" Value="0.45"/>
                            </Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>

        <!-- Primary System Blue button -->
        <Style x:Key="BtnPrimary" TargetType="Button" BasedOn="{StaticResource BtnSecondary}">
            <Setter Property="Background" Value="#007AFF"/>
            <Setter Property="Foreground" Value="#FFFFFF"/>
            <Setter Property="BorderBrush" Value="#007AFF"/>
            <Setter Property="FontWeight" Value="SemiBold"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="Button">
                        <Border x:Name="bd"
                                Background="{TemplateBinding Background}"
                                BorderBrush="{TemplateBinding BorderBrush}"
                                BorderThickness="1"
                                CornerRadius="8"
                                Padding="{TemplateBinding Padding}">
                            <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
                        </Border>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsMouseOver" Value="True">
                                <Setter TargetName="bd" Property="Background" Value="#0066D6"/>
                                <Setter TargetName="bd" Property="BorderBrush" Value="#0066D6"/>
                            </Trigger>
                            <Trigger Property="IsPressed" Value="True">
                                <Setter TargetName="bd" Property="Background" Value="#0055B3"/>
                            </Trigger>
                            <Trigger Property="IsEnabled" Value="False">
                                <Setter TargetName="bd" Property="Opacity" Value="0.45"/>
                            </Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>

        <!-- Subtle destructive button -->
        <Style x:Key="BtnDanger" TargetType="Button" BasedOn="{StaticResource BtnSecondary}">
            <Setter Property="Background" Value="#FFFFFF"/>
            <Setter Property="Foreground" Value="#FF3B30"/>
            <Setter Property="BorderBrush" Value="#F2D1CF"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="Button">
                        <Border x:Name="bd"
                                Background="{TemplateBinding Background}"
                                BorderBrush="{TemplateBinding BorderBrush}"
                                BorderThickness="1"
                                CornerRadius="8"
                                Padding="{TemplateBinding Padding}">
                            <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
                        </Border>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsMouseOver" Value="True">
                                <Setter TargetName="bd" Property="Background" Value="#FFF2F1"/>
                                <Setter TargetName="bd" Property="BorderBrush" Value="#FF3B30"/>
                            </Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>

        <!-- Quiet sidebar icon/text action -->
        <Style x:Key="BtnQuiet" TargetType="Button">
            <Setter Property="Background" Value="Transparent"/>
            <Setter Property="Foreground" Value="#3A3A3C"/>
            <Setter Property="BorderThickness" Value="0"/>
            <Setter Property="Padding" Value="10,5"/>
            <Setter Property="FontSize" Value="12"/>
            <Setter Property="Cursor" Value="Hand"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="Button">
                        <Border x:Name="bd" Background="{TemplateBinding Background}" CornerRadius="6" Padding="{TemplateBinding Padding}">
                            <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
                        </Border>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsMouseOver" Value="True">
                                <Setter TargetName="bd" Property="Background" Value="#E0E0E6"/>
                            </Trigger>
                            <Trigger Property="IsPressed" Value="True">
                                <Setter TargetName="bd" Property="Background" Value="#D4D4DC"/>
                            </Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>

        <!-- Clean light TextBox -->
        <Style TargetType="TextBox">
            <Setter Property="Background" Value="#FFFFFF"/>
            <Setter Property="Foreground" Value="#1D1D1F"/>
            <Setter Property="BorderBrush" Value="#D2D2D7"/>
            <Setter Property="BorderThickness" Value="1"/>
            <Setter Property="Padding" Value="10,6"/>
            <Setter Property="VerticalContentAlignment" Value="Center"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="TextBox">
                        <Border x:Name="bd"
                                Background="{TemplateBinding Background}"
                                BorderBrush="{TemplateBinding BorderBrush}"
                                BorderThickness="{TemplateBinding BorderThickness}"
                                CornerRadius="8">
                            <ScrollViewer x:Name="PART_ContentHost" Margin="1"/>
                        </Border>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsFocused" Value="True">
                                <Setter TargetName="bd" Property="BorderBrush" Value="#007AFF"/>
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
            <Setter Property="Padding" Value="12,8"/>
            <Setter Property="Margin" Value="0,1"/>
            <Setter Property="Cursor" Value="Hand"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="ListBoxItem">
                        <Border x:Name="bd" Background="{TemplateBinding Background}" CornerRadius="7" Padding="{TemplateBinding Padding}">
                            <ContentPresenter/>
                        </Border>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsMouseOver" Value="True">
                                <Setter TargetName="bd" Property="Background" Value="#E2E2E8"/>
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

        <!-- Clean list row -->
        <Style x:Key="CleanRow" TargetType="ListBoxItem">
            <Setter Property="Background" Value="Transparent"/>
            <Setter Property="Foreground" Value="#1D1D1F"/>
            <Setter Property="Padding" Value="12,8"/>
            <Setter Property="HorizontalContentAlignment" Value="Stretch"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="ListBoxItem">
                        <Border x:Name="bd" Background="{TemplateBinding Background}" CornerRadius="6" Padding="{TemplateBinding Padding}" Margin="0,1">
                            <ContentPresenter/>
                        </Border>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsMouseOver" Value="True">
                                <Setter TargetName="bd" Property="Background" Value="#F2F2F7"/>
                            </Trigger>
                            <Trigger Property="IsSelected" Value="True">
                                <Setter TargetName="bd" Property="Background" Value="#E8F1FF"/>
                                <Setter Property="Foreground" Value="#0055B3"/>
                            </Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>

        <!-- Segmented control RadioButton -->
        <Style x:Key="SegmentTab" TargetType="RadioButton">
            <Setter Property="Foreground" Value="#3A3A3C"/>
            <Setter Property="FontSize" Value="12.5"/>
            <Setter Property="FontWeight" Value="Medium"/>
            <Setter Property="Padding" Value="16,6"/>
            <Setter Property="Cursor" Value="Hand"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="RadioButton">
                        <Border x:Name="bd" Background="Transparent" CornerRadius="7" Padding="{TemplateBinding Padding}">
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
    </Window.Resources>

    <Grid>
        <Grid.ColumnDefinitions>
            <ColumnDefinition Width="244"/>
            <ColumnDefinition Width="*"/>
        </Grid.ColumnDefinitions>

        <!-- Left Finder-style Sidebar -->
        <Border Grid.Column="0" Background="#ECECEF" BorderBrush="#DCDCE1" BorderThickness="0,0,1,0">
            <Grid Margin="14,18,14,14">
                <Grid.RowDefinitions>
                    <RowDefinition Height="Auto"/>
                    <RowDefinition Height="Auto"/>
                    <RowDefinition Height="*"/>
                    <RowDefinition Height="Auto"/>
                </Grid.RowDefinitions>

                <!-- Header -->
                <StackPanel Grid.Row="0" Margin="6,0,0,16">
                    <TextBlock Text="sbx" FontSize="20" FontWeight="SemiBold" Foreground="#1D1D1F"/>
                    <TextBlock Text="Sandboxes" FontSize="12" Foreground="#6E6E73" Margin="0,-1,0,0"/>
                </StackPanel>

                <!-- New Box primary sidebar button -->
                <Button x:Name="BtnNewBox" Grid.Row="1" Content="+  New Box" Height="34"
                        Style="{StaticResource BtnSecondary}" FontWeight="Medium" Margin="0,0,0,16"/>

                <!-- Box list -->
                <DockPanel Grid.Row="2">
                    <Grid DockPanel.Dock="Top" Margin="6,0,6,6">
                        <TextBlock Text="MY BOXES" FontSize="10.5" FontWeight="SemiBold" Foreground="#8E8E93"/>
                        <TextBlock x:Name="LblBoxCount" Text="0" FontSize="10.5" Foreground="#8E8E93" HorizontalAlignment="Right"/>
                    </Grid>
                    <ListBox x:Name="ListBoxes"
                             Background="Transparent"
                             BorderThickness="0"
                             ItemContainerStyle="{StaticResource SidebarItem}"
                             ScrollViewer.HorizontalScrollBarVisibility="Disabled">
                        <ListBox.ContextMenu>
                            <ContextMenu>
                                <MenuItem x:Name="CtxRunBox" Header="Run Program..."/>
                                <MenuItem x:Name="CtxExploreBox" Header="Explore Box"/>
                                <MenuItem x:Name="CtxBrowseMerged" Header="Browse Merged"/>
                                <Separator/>
                                <MenuItem x:Name="CtxRenameBox" Header="Rename..."/>
                                <MenuItem x:Name="CtxDeleteBox" Header="Delete"/>
                            </ContextMenu>
                        </ListBox.ContextMenu>
                    </ListBox>
                </DockPanel>

                <!-- Footer utility row -->
                <StackPanel Grid.Row="3" Margin="0,10,0,0">
                    <Border Height="1" Background="#DCDCE1" Margin="0,0,0,8"/>
                    <Grid>
                        <Grid.ColumnDefinitions>
                            <ColumnDefinition Width="*"/>
                            <ColumnDefinition Width="*"/>
                            <ColumnDefinition Width="*"/>
                        </Grid.ColumnDefinitions>
                        <Button x:Name="BtnRenameBox" Grid.Column="0" Content="Rename" Style="{StaticResource BtnQuiet}"/>
                        <Button x:Name="BtnRefresh" Grid.Column="1" Content="Refresh" Style="{StaticResource BtnQuiet}"/>
                        <Button x:Name="BtnDoctor" Grid.Column="2" Content="Doctor" Style="{StaticResource BtnQuiet}"/>
                    </Grid>
                </StackPanel>
            </Grid>
        </Border>

        <!-- Right Main Area -->
        <Grid Grid.Column="1">
            <Grid.RowDefinitions>
                <RowDefinition Height="Auto"/>
                <RowDefinition Height="Auto"/>
                <RowDefinition Height="Auto"/>
                <RowDefinition Height="*"/>
                <RowDefinition Height="Auto"/>
            </Grid.RowDefinitions>

            <!-- Top Action Header -->
            <Grid Grid.Row="0" Margin="30,24,30,14">
                <Grid.ColumnDefinitions>
                    <ColumnDefinition Width="*"/>
                    <ColumnDefinition Width="Auto"/>
                </Grid.ColumnDefinitions>

                <StackPanel Grid.Column="0" VerticalAlignment="Center">
                    <TextBlock x:Name="LblBoxTitle" Text="Select a box" FontSize="24" FontWeight="SemiBold" Foreground="#1D1D1F"/>
                    <StackPanel Orientation="Horizontal" Margin="0,4,0,0">
                        <TextBlock x:Name="LblNetworkMeta" Text="Network: -" FontSize="12" Foreground="#6E6E73" Margin="0,0,14,0"/>
                        <TextBlock x:Name="LblRegistryMeta" Text="Registry: -" FontSize="12" Foreground="#6E6E73"/>
                    </StackPanel>
                </StackPanel>

                <StackPanel Grid.Column="1" Orientation="Horizontal" VerticalAlignment="Center">
                    <CheckBox x:Name="ChkLowIl" Content="Low Integrity" Foreground="#3A3A3C"
                              VerticalAlignment="Center" Margin="0,0,14,0" FontSize="12.5" Cursor="Hand"
                              ToolTip="Run with a Low Integrity restricted token (--low-il)"/>
                    <Button x:Name="BtnDeleteBox" Content="Delete" Style="{StaticResource BtnDanger}" Height="34" Margin="0,0,8,0"/>
                    <Button x:Name="BtnRun" Content="Run Program..." Style="{StaticResource BtnPrimary}" Height="34" Padding="18,0"/>
                </StackPanel>
            </Grid>

            <!-- Explorer Mode Cards (Two Distinct Modes) -->
            <Grid Grid.Row="1" Margin="30,2,30,16">
                <Grid.ColumnDefinitions>
                    <ColumnDefinition Width="*"/>
                    <ColumnDefinition Width="14"/>
                    <ColumnDefinition Width="*"/>
                    <ColumnDefinition Width="14"/>
                    <ColumnDefinition Width="Auto"/>
                </Grid.ColumnDefinitions>

                <!-- Explore Box (shadow only) -->
                <Border Grid.Column="0" Background="#FFFFFF" BorderBrush="#E5E5EA" BorderThickness="1" CornerRadius="12" Padding="16,12">
                    <Grid>
                        <Grid.ColumnDefinitions>
                            <ColumnDefinition Width="*"/>
                            <ColumnDefinition Width="Auto"/>
                        </Grid.ColumnDefinitions>
                        <StackPanel VerticalAlignment="Center">
                            <TextBlock Text="Explore Box" FontSize="13.5" FontWeight="SemiBold" Foreground="#1D1D1F"/>
                            <TextBlock Text="Only files created or modified inside this box" FontSize="11.5" Foreground="#6E6E73" Margin="0,2,0,0"/>
                        </StackPanel>
                        <Button x:Name="BtnExploreBox" Grid.Column="1" Content="Open" Style="{StaticResource BtnSecondary}" Height="30" Padding="14,0"/>
                    </Grid>
                </Border>

                <!-- Browse Merged (real + box together) -->
                <Border Grid.Column="2" Background="#FFFFFF" BorderBrush="#E5E5EA" BorderThickness="1" CornerRadius="12" Padding="16,12">
                    <Grid>
                        <Grid.ColumnDefinitions>
                            <ColumnDefinition Width="*"/>
                            <ColumnDefinition Width="Auto"/>
                        </Grid.ColumnDefinitions>
                        <StackPanel VerticalAlignment="Center">
                            <TextBlock Text="Browse Merged" FontSize="13.5" FontWeight="SemiBold" Foreground="#1D1D1F"/>
                            <TextBlock Text="Original host files and box changes together" FontSize="11.5" Foreground="#6E6E73" Margin="0,2,0,0"/>
                        </StackPanel>
                        <Button x:Name="BtnBrowseMerged" Grid.Column="1" Content="Browse" Style="{StaticResource BtnPrimary}" Height="30" Padding="14,0"/>
                    </Grid>
                </Border>

                <!-- Compact Change Summary -->
                <Border Grid.Column="4" Background="#FFFFFF" BorderBrush="#E5E5EA" BorderThickness="1" CornerRadius="12" Padding="16,10">
                    <StackPanel Orientation="Horizontal" VerticalAlignment="Center">
                        <StackPanel Margin="0,0,14,0" HorizontalAlignment="Center">
                            <TextBlock x:Name="LblStatNew" Text="0" FontSize="16" FontWeight="SemiBold" Foreground="#34C759" HorizontalAlignment="Center"/>
                            <TextBlock Text="New" FontSize="10.5" Foreground="#8E8E93" HorizontalAlignment="Center"/>
                        </StackPanel>
                        <StackPanel Margin="0,0,14,0" HorizontalAlignment="Center">
                            <TextBlock x:Name="LblStatMod" Text="0" FontSize="16" FontWeight="SemiBold" Foreground="#FF9500" HorizontalAlignment="Center"/>
                            <TextBlock Text="Mod" FontSize="10.5" Foreground="#8E8E93" HorizontalAlignment="Center"/>
                        </StackPanel>
                        <StackPanel HorizontalAlignment="Center">
                            <TextBlock x:Name="LblStatDel" Text="0" FontSize="16" FontWeight="SemiBold" Foreground="#FF3B30" HorizontalAlignment="Center"/>
                            <TextBlock Text="Del" FontSize="10.5" Foreground="#8E8E93" HorizontalAlignment="Center"/>
                        </StackPanel>
                    </StackPanel>
                </Border>
            </Grid>

            <!-- Apple-style Segmented Control -->
            <Border Grid.Row="2" Background="#E5E5EA" CornerRadius="9" Padding="3" HorizontalAlignment="Left" Margin="30,0,30,14">
                <StackPanel Orientation="Horizontal">
                    <RadioButton x:Name="SegFiles" Content="Changes" Style="{StaticResource SegmentTab}" IsChecked="True"/>
                    <RadioButton x:Name="SegRules" Content="Rules" Style="{StaticResource SegmentTab}"/>
                    <RadioButton x:Name="SegPolicy" Content="Policy Test" Style="{StaticResource SegmentTab}"/>
                    <RadioButton x:Name="SegLogs" Content="Logs &amp; Doctor" Style="{StaticResource SegmentTab}"/>
                </StackPanel>
            </Border>

            <!-- Tab Content Panels -->
            <Grid Grid.Row="3" Margin="30,0,30,18">
                <!-- Panel 1: Changes -->
                <Border x:Name="PanelFiles" Background="#FFFFFF" BorderBrush="#E5E5EA" BorderThickness="1" CornerRadius="12" Padding="14">
                    <Grid>
                        <Grid.RowDefinitions>
                            <RowDefinition Height="Auto"/>
                            <RowDefinition Height="*"/>
                        </Grid.RowDefinitions>
                        <Grid Grid.Row="0" Margin="4,0,4,10">
                            <TextBlock Text="Double-click an item to highlight it in Windows Explorer." FontSize="12" Foreground="#8E8E93" VerticalAlignment="Center"/>
                            <StackPanel Orientation="Horizontal" HorizontalAlignment="Right">
                                <Button x:Name="BtnRevealFile" Content="Show in Explorer" Style="{StaticResource BtnSecondary}" Height="30" Margin="0,0,8,0"/>
                                <Button x:Name="BtnRecoverFile" Content="Recover..." Style="{StaticResource BtnSecondary}" Height="30"/>
                            </StackPanel>
                        </Grid>
                        <ListBox x:Name="ListFiles"
                                 Grid.Row="1"
                                 Background="Transparent"
                                 BorderThickness="0"
                                 FontFamily="Consolas"
                                 FontSize="12"
                                 ItemContainerStyle="{StaticResource CleanRow}">
                            <ListBox.ContextMenu>
                                <ContextMenu>
                                    <MenuItem x:Name="CtxRevealFile" Header="Show in Explorer"/>
                                    <MenuItem x:Name="CtxRecoverFile" Header="Recover to..."/>
                                </ContextMenu>
                            </ListBox.ContextMenu>
                        </ListBox>
                    </Grid>
                </Border>

                <!-- Panel 2: Rules -->
                <Border x:Name="PanelRules" Visibility="Collapsed" Background="#FFFFFF" BorderBrush="#E5E5EA" BorderThickness="1" CornerRadius="12" Padding="14">
                    <Grid>
                        <Grid.RowDefinitions>
                            <RowDefinition Height="Auto"/>
                            <RowDefinition Height="*"/>
                        </Grid.RowDefinitions>
                        <WrapPanel Grid.Row="0" Margin="4,0,4,10">
                            <Button x:Name="BtnAddBlock" Content="+ Block Folder" Style="{StaticResource BtnSecondary}" Height="30" Margin="0,0,8,4"/>
                            <Button x:Name="BtnAddPass" Content="+ Passthrough Folder" Style="{StaticResource BtnSecondary}" Height="30" Margin="0,0,8,4"/>
                            <Button x:Name="BtnNetBlock" Content="Block Network" Style="{StaticResource BtnSecondary}" Height="30" Margin="0,0,8,4"/>
                            <Button x:Name="BtnNetAllow" Content="Allow Network" Style="{StaticResource BtnSecondary}" Height="30" Margin="0,0,8,4"/>
                            <Button x:Name="BtnRemoveRule" Content="Remove" Style="{StaticResource BtnSecondary}" Height="30" Margin="0,0,8,4"/>
                            <Button x:Name="BtnClearRules" Content="Clear All" Style="{StaticResource BtnDanger}" Height="30" Margin="0,0,0,4"/>
                        </WrapPanel>
                        <ListBox x:Name="ListRules"
                                 Grid.Row="1"
                                 Background="Transparent"
                                 BorderThickness="0"
                                 FontFamily="Consolas"
                                 FontSize="12"
                                 ItemContainerStyle="{StaticResource CleanRow}"/>
                    </Grid>
                </Border>

                <!-- Panel 3: Policy Test -->
                <Border x:Name="PanelPolicy" Visibility="Collapsed" Background="#FFFFFF" BorderBrush="#E5E5EA" BorderThickness="1" CornerRadius="12" Padding="20">
                    <StackPanel>
                        <TextBlock Text="Test how this box handles any path" FontSize="14" FontWeight="SemiBold" Foreground="#1D1D1F"/>
                        <TextBlock Text="Dry-run against sbx.conf and the minifilter policy engine." FontSize="12" Foreground="#6E6E73" Margin="0,2,0,14"/>
                        <Grid Margin="0,0,0,14">
                            <Grid.ColumnDefinitions>
                                <ColumnDefinition Width="*"/>
                                <ColumnDefinition Width="10"/>
                                <ColumnDefinition Width="120"/>
                                <ColumnDefinition Width="10"/>
                                <ColumnDefinition Width="Auto"/>
                            </Grid.ColumnDefinitions>
                            <TextBox x:Name="TxtPolicyPath" Grid.Column="0" Height="34" FontFamily="Consolas" Text="C:\Temp\example.txt"/>
                            <ComboBox x:Name="CmbPolicyOp" Grid.Column="2" Height="34" SelectedIndex="0" VerticalContentAlignment="Center">
                                <ComboBoxItem Content="read"/>
                                <ComboBoxItem Content="write"/>
                                <ComboBoxItem Content="delete"/>
                                <ComboBoxItem Content="setinfo"/>
                            </ComboBox>
                            <Button x:Name="BtnTestPolicy" Grid.Column="4" Content="Evaluate" Height="34" Padding="18,0" Style="{StaticResource BtnPrimary}"/>
                        </Grid>
                        <Border Background="#F5F5F7" BorderBrush="#E5E5EA" BorderThickness="1" CornerRadius="10" Padding="16,14">
                            <StackPanel>
                                <TextBlock x:Name="LblPolicyBadge" Text="READY" FontSize="11.5" FontWeight="Bold" Foreground="#8E8E93"/>
                                <TextBlock x:Name="LblPolicyDetail" Text="Enter a path and click Evaluate."
                                           FontFamily="Consolas" FontSize="12.5" Foreground="#1D1D1F" TextWrapping="Wrap" Margin="0,5,0,0"/>
                            </StackPanel>
                        </Border>
                    </StackPanel>
                </Border>

                <!-- Panel 4: Logs & Doctor -->
                <Border x:Name="PanelLogs" Visibility="Collapsed" Background="#FFFFFF" BorderBrush="#E5E5EA" BorderThickness="1" CornerRadius="12" Padding="14">
                    <Grid>
                        <Grid.RowDefinitions>
                            <RowDefinition Height="Auto"/>
                            <RowDefinition Height="*"/>
                        </Grid.RowDefinitions>
                        <StackPanel Grid.Row="0" Orientation="Horizontal" Margin="4,0,4,10">
                            <Button x:Name="BtnViewLogs" Content="Load Box Logs" Style="{StaticResource BtnSecondary}" Height="30" Margin="0,0,8,0"/>
                            <Button x:Name="BtnViewDoctor" Content="Run Doctor" Style="{StaticResource BtnSecondary}" Height="30" Margin="0,0,8,0"/>
                            <Button x:Name="BtnCopyConsole" Content="Copy" Style="{StaticResource BtnSecondary}" Height="30"/>
                        </StackPanel>
                        <TextBox x:Name="TxtConsole"
                                 Grid.Row="1"
                                 Background="#F5F5F7"
                                 BorderBrush="#E5E5EA"
                                 IsReadOnly="True"
                                 AcceptsReturn="True"
                                 TextWrapping="NoWrap"
                                 VerticalScrollBarVisibility="Auto"
                                 HorizontalScrollBarVisibility="Auto"
                                 VerticalContentAlignment="Top"
                                 FontFamily="Consolas"
                                 FontSize="12"
                                 Foreground="#1D1D1F"/>
                    </Grid>
                </Border>
            </Grid>

            <!-- Subtle Status Footer -->
            <Border Grid.Row="4" Background="#EFEFF2" BorderBrush="#DCDCE1" BorderThickness="0,1,0,0" Padding="30,7">
                <TextBlock x:Name="LblStatus" Text="Ready" FontSize="11.5" Foreground="#6E6E73"/>
            </Border>
        </Grid>
    </Grid>
</Window>
'@

$reader = New-Object System.Xml.XmlNodeReader $xaml
$window = [System.Windows.Markup.XamlReader]::Load($reader)

# Bind controls
$BtnNewBox        = $window.FindName("BtnNewBox")
$LblBoxCount      = $window.FindName("LblBoxCount")
$ListBoxes        = $window.FindName("ListBoxes")
$BtnRenameBox     = $window.FindName("BtnRenameBox")
$BtnRefresh       = $window.FindName("BtnRefresh")
$BtnDoctor        = $window.FindName("BtnDoctor")
$CtxRunBox        = $window.FindName("CtxRunBox")
$CtxExploreBox    = $window.FindName("CtxExploreBox")
$CtxBrowseMerged  = $window.FindName("CtxBrowseMerged")
$CtxRenameBox     = $window.FindName("CtxRenameBox")
$CtxDeleteBox     = $window.FindName("CtxDeleteBox")

$LblBoxTitle      = $window.FindName("LblBoxTitle")
$LblNetworkMeta   = $window.FindName("LblNetworkMeta")
$LblRegistryMeta  = $window.FindName("LblRegistryMeta")
$ChkLowIl         = $window.FindName("ChkLowIl")
$BtnDeleteBox     = $window.FindName("BtnDeleteBox")
$BtnRun           = $window.FindName("BtnRun")

$BtnExploreBox    = $window.FindName("BtnExploreBox")
$BtnBrowseMerged  = $window.FindName("BtnBrowseMerged")
$LblStatNew       = $window.FindName("LblStatNew")
$LblStatMod       = $window.FindName("LblStatMod")
$LblStatDel       = $window.FindName("LblStatDel")

$SegFiles         = $window.FindName("SegFiles")
$SegRules         = $window.FindName("SegRules")
$SegPolicy        = $window.FindName("SegPolicy")
$SegLogs          = $window.FindName("SegLogs")

$PanelFiles       = $window.FindName("PanelFiles")
$PanelRules       = $window.FindName("PanelRules")
$PanelPolicy      = $window.FindName("PanelPolicy")
$PanelLogs        = $window.FindName("PanelLogs")

$BtnRevealFile    = $window.FindName("BtnRevealFile")
$BtnRecoverFile   = $window.FindName("BtnRecoverFile")
$ListFiles        = $window.FindName("ListFiles")
$CtxRevealFile    = $window.FindName("CtxRevealFile")
$CtxRecoverFile   = $window.FindName("CtxRecoverFile")

$BtnAddBlock      = $window.FindName("BtnAddBlock")
$BtnAddPass       = $window.FindName("BtnAddPass")
$BtnNetBlock      = $window.FindName("BtnNetBlock")
$BtnNetAllow      = $window.FindName("BtnNetAllow")
$BtnRemoveRule    = $window.FindName("BtnRemoveRule")
$BtnClearRules    = $window.FindName("BtnClearRules")
$ListRules        = $window.FindName("ListRules")

$TxtPolicyPath    = $window.FindName("TxtPolicyPath")
$CmbPolicyOp      = $window.FindName("CmbPolicyOp")
$BtnTestPolicy    = $window.FindName("BtnTestPolicy")
$LblPolicyBadge   = $window.FindName("LblPolicyBadge")
$LblPolicyDetail  = $window.FindName("LblPolicyDetail")

$BtnViewLogs      = $window.FindName("BtnViewLogs")
$BtnViewDoctor    = $window.FindName("BtnViewDoctor")
$BtnCopyConsole   = $window.FindName("BtnCopyConsole")
$TxtConsole       = $window.FindName("TxtConsole")
$LblStatus        = $window.FindName("LblStatus")

$bc = [System.Windows.Media.BrushConverter]::new()
$brushMuted = $bc.ConvertFromString("#6E6E73")
$brushGreen = $bc.ConvertFromString("#248A3D")
$brushRed   = $bc.ConvertFromString("#FF3B30")
$brushBlue  = $bc.ConvertFromString("#007AFF")

function Set-Status {
    param([string]$Message, [bool]$IsError = $false)
    $LblStatus.Text = $Message
    $LblStatus.Foreground = if ($IsError) { $brushRed } else { $brushMuted }
}

function Show-Panel {
    param([string]$Which)
    $PanelFiles.Visibility  = if ($Which -eq "files")  { "Visible" } else { "Collapsed" }
    $PanelRules.Visibility  = if ($Which -eq "rules")  { "Visible" } else { "Collapsed" }
    $PanelPolicy.Visibility = if ($Which -eq "policy") { "Visible" } else { "Collapsed" }
    $PanelLogs.Visibility   = if ($Which -eq "logs")   { "Visible" } else { "Collapsed" }
}

$SegFiles.Add_Checked({ Show-Panel "files" })
$SegRules.Add_Checked({ Show-Panel "rules" })
$SegPolicy.Add_Checked({ Show-Panel "policy" })
$SegLogs.Add_Checked({ Show-Panel "logs" })

function Selected-Box {
    if ($ListBoxes.SelectedItem) { return [string]$ListBoxes.SelectedItem }
    return $null
}

function Update-BoxView {
    $b = Selected-Box
    if (-not $b) {
        $LblBoxTitle.Text = "Select a box"
        $LblNetworkMeta.Text = "Network: -"
        $LblRegistryMeta.Text = "Registry: -"
        $LblStatNew.Text = "0"; $LblStatMod.Text = "0"; $LblStatDel.Text = "0"
        $ListFiles.Items.Clear()
        $ListRules.Items.Clear()
        return
    }
    $LblBoxTitle.Text = $b

    $st = Invoke-Sbx @("status", $b)
    if ($st.ExitCode -eq 0) {
        if ($st.Output -match 'changes:\s*(\d+)\s*new,\s*(\d+)\s*modified,\s*(\d+)\s*deleted') {
            $LblStatNew.Text = $Matches[1]
            $LblStatMod.Text = $Matches[2]
            $LblStatDel.Text = $Matches[3]
        }
        if ($st.Output -match 'network:\s*(\S+)') {
            $LblNetworkMeta.Text = "Network: $($Matches[1])"
            $LblNetworkMeta.Foreground = if ($Matches[1] -eq "blocked") { $brushRed } else { $brushGreen }
        }
        if ($st.Output -match 'registry shadow:\s*(\S+)') {
            $LblRegistryMeta.Text = "Registry: $($Matches[1])"
        }
    } else {
        $LblStatNew.Text = "0"; $LblStatMod.Text = "0"; $LblStatDel.Text = "0"
        $LblNetworkMeta.Text = "Network: allowed"
        $LblNetworkMeta.Foreground = $brushMuted
        $LblRegistryMeta.Text = "Registry: none"
    }

    $ListFiles.Items.Clear()
    $fl = Invoke-Sbx @("files", $b)
    if ($fl.ExitCode -eq 0) {
        foreach ($line in ($fl.StdOut -split "`r?`n")) {
            $t = $line.Trim()
            if ($t -and $t -ne "no file changes") { [void]$ListFiles.Items.Add($t) }
        }
    }

    $ListRules.Items.Clear()
    $cf = Invoke-Sbx @("config", $b)
    if ($cf.ExitCode -eq 0) {
        foreach ($line in ($cf.StdOut -split "`r?`n")) {
            $t = $line.Trim()
            if ($t -and $t -notlike "no config rules*") { [void]$ListRules.Items.Add($t) }
        }
    }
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
    $LblBoxCount.Text = [string]$ListBoxes.Items.Count
    if ($prev -and $ListBoxes.Items.Contains($prev)) {
        $ListBoxes.SelectedItem = $prev
    } elseif ($ListBoxes.Items.Count -gt 0) {
        $ListBoxes.SelectedIndex = 0
    } else {
        Update-BoxView
    }
}

function Create-NewBox {
    $name = Show-NameDialog -Title "New Box" -Prompt "Name your new sandbox"
    if (-not $name) { return }
    $root = Get-BoxRoot $name
    $drive = Join-Path $root "drive"
    if (Test-Path $root) {
        Refresh-Boxes -SelectName $name
        Set-Status "Box '$name' already exists."
        return
    }
    try {
        New-Item -ItemType Directory -Force -Path $drive | Out-Null
        Refresh-Boxes -SelectName $name
        Set-Status "Created box '$name'."
    } catch {
        Set-Status "Failed to create box '$name': $($_.Exception.Message)" $true
    }
}

function Rename-SelectedBox {
    $old = Selected-Box
    if (-not $old) { Set-Status "Select a box to rename." $true; return }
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
        Set-Status "Could not rename '$old' (is a program still running in it?): $($_.Exception.Message)" $true
    }
}

function Delete-SelectedBox {
    $b = Selected-Box
    if (-not $b) { Set-Status "Select a box to delete." $true; return }
    $confirm = [System.Windows.MessageBox]::Show(
        "Delete box '$b' and all of its isolated files and registry changes?",
        "Delete Box",
        [System.Windows.MessageBoxButton]::YesNo,
        [System.Windows.MessageBoxImage]::Warning
    )
    if ($confirm -eq "Yes") {
        $res = Invoke-Sbx @("delete", $b)
        $msg = if ($res.Output) { $res.Output } else { "Deleted box '$b'." }
        Set-Status $msg ($res.ExitCode -ne 0)
        Refresh-Boxes
    }
}

function Run-ProgramInBox {
    $b = Selected-Box
    if (-not $b) { Set-Status "Create or select a box first." $true; return }
    $dlg = New-Object System.Windows.Forms.OpenFileDialog
    $dlg.Title = "Run Program in '$b'"
    $dlg.Filter = "Executables (*.exe)|*.exe|All files (*.*)|*.*"
    if ($dlg.ShowDialog() -eq "OK") {
        $launchArgs = @("run", $b)
        if ($ChkLowIl.IsChecked) { $launchArgs += "--low-il" }
        $launchArgs += $dlg.FileName
        $argStr = ($launchArgs | ForEach-Object {
            if ($_ -match '[\s"]') { '"' + ($_ -replace '"', '\"') + '"' } else { $_ }
        }) -join ' '
        Start-Process -FilePath $SbxExe -ArgumentList $argStr | Out-Null
        Set-Status "Launched '$([System.IO.Path]::GetFileName($dlg.FileName))' in '$b'."
        Start-Sleep -Milliseconds 350
        Refresh-Boxes -SelectName $b
    }
}

function Explore-BoxShadow {
    $b = Selected-Box
    if (-not $b) { Set-Status "Select a box first." $true; return }
    $root = Get-BoxRoot $b
    $drive = Join-Path $root "drive"
    $target = if (Test-Path $drive) { $drive } elseif (Test-Path $root) { $root } else { $null }
    if (-not $target) {
        Set-Status "Box '$b' has no folder on disk yet." $true
        return
    }
    Start-Process -FilePath "explorer.exe" -ArgumentList "`"$target`""
    Set-Status "Opened box-only files for '$b' in Windows Explorer."
}

function Browse-BoxMerged {
    $b = Selected-Box
    if (-not $b) { Set-Status "Select a box first." $true; return }
    $dlg = New-Object System.Windows.Forms.FolderBrowserDialog
    $dlg.Description = "Choose a folder to browse (merged view: host files + '$b' changes)"
    $dlg.SelectedPath = [Environment]::GetFolderPath("Desktop")
    if ($dlg.ShowDialog() -eq "OK") {
        $folder = $dlg.SelectedPath
        $launchArgs = @("run", $b)
        if ($ChkLowIl.IsChecked) { $launchArgs += "--low-il" }
        $launchArgs += @("C:\Windows\explorer.exe", "/separate,/n,$folder")
        $argStr = ($launchArgs | ForEach-Object {
            if ($_ -match '[\s"]') { '"' + ($_ -replace '"', '\"') + '"' } else { $_ }
        }) -join ' '
        Start-Process -FilePath $SbxExe -ArgumentList $argStr | Out-Null
        Set-Status "Opened merged Explorer view for '$folder' inside '$b'."
    }
}

function Reveal-SelectedFile {
    $b = Selected-Box
    if (-not $b) { Set-Status "Select a box first." $true; return }
    $sel = [string]$ListFiles.SelectedItem
    if (-not $sel) { Explore-BoxShadow; return }
    if ($sel -match '^(new|modified|deleted)\s+(.+)$') {
        $real = $Matches[2].Trim()
        $shadow = Get-ShadowPath $b $real
        if ($shadow -and (Test-Path $shadow)) {
            Start-Process -FilePath "explorer.exe" -ArgumentList "/select,`"$shadow`""
            Set-Status "Revealed '$real' in Windows Explorer."
            return
        }
        $parent = if ($shadow) { Split-Path -Parent $shadow } else { $null }
        if ($parent -and (Test-Path $parent)) {
            Start-Process -FilePath "explorer.exe" -ArgumentList "`"$parent`""
            Set-Status "Opened parent folder in Windows Explorer."
            return
        }
    }
    Explore-BoxShadow
}

function Recover-SelectedFile {
    $b = Selected-Box
    if (-not $b) { Set-Status "Select a box first." $true; return }
    $sel = [string]$ListFiles.SelectedItem
    if (-not $sel) { Set-Status "Select a changed file first." $true; return }
    if ($sel -match '^(new|modified)\s+(.+)$') {
        $src = $Matches[2].Trim()
        if ($src.EndsWith("\")) { Set-Status "Select a file (not a folder) to recover." $true; return }
        $dlg = New-Object System.Windows.Forms.SaveFileDialog
        $dlg.FileName = [System.IO.Path]::GetFileName($src)
        if ($dlg.ShowDialog() -eq "OK") {
            $res = Invoke-Sbx @("recover", $b, $src, $dlg.FileName, "--force")
            Set-Status $res.Output ($res.ExitCode -ne 0)
        }
    } else {
        Set-Status "Only new or modified files can be recovered." $true
    }
}

# Wire events
$ListBoxes.Add_SelectionChanged({ Update-BoxView })
$BtnNewBox.Add_Click({ Create-NewBox })
$BtnRenameBox.Add_Click({ Rename-SelectedBox })
$BtnDeleteBox.Add_Click({ Delete-SelectedBox })
$BtnRefresh.Add_Click({ Refresh-Boxes; Set-Status "Boxes refreshed." })
$BtnRun.Add_Click({ Run-ProgramInBox })
$BtnExploreBox.Add_Click({ Explore-BoxShadow })
$BtnBrowseMerged.Add_Click({ Browse-BoxMerged })

$CtxRunBox.Add_Click({ Run-ProgramInBox })
$CtxExploreBox.Add_Click({ Explore-BoxShadow })
$CtxBrowseMerged.Add_Click({ Browse-BoxMerged })
$CtxRenameBox.Add_Click({ Rename-SelectedBox })
$CtxDeleteBox.Add_Click({ Delete-SelectedBox })

$BtnRevealFile.Add_Click({ Reveal-SelectedFile })
$CtxRevealFile.Add_Click({ Reveal-SelectedFile })
$ListFiles.Add_MouseDoubleClick({ Reveal-SelectedFile })
$BtnRecoverFile.Add_Click({ Recover-SelectedFile })
$CtxRecoverFile.Add_Click({ Recover-SelectedFile })

$BtnDoctor.Add_Click({
    $res = Invoke-Sbx @("doctor")
    $TxtConsole.Text = $res.Output
    $SegLogs.IsChecked = $true
    Set-Status "Doctor check complete."
})
$BtnViewDoctor.Add_Click({
    $res = Invoke-Sbx @("doctor")
    $TxtConsole.Text = $res.Output
    Set-Status "Doctor check complete."
})
$BtnViewLogs.Add_Click({
    $b = Selected-Box; if (-not $b) { Set-Status "Select a box first." $true; return }
    $res = Invoke-Sbx @("logs", $b)
    $TxtConsole.Text = $res.Output
    Set-Status "Loaded logs for '$b'." ($res.ExitCode -ne 0)
})
$BtnCopyConsole.Add_Click({
    if ($TxtConsole.Text) {
        [System.Windows.Clipboard]::SetText($TxtConsole.Text)
        Set-Status "Copied to clipboard."
    }
})

$BtnAddBlock.Add_Click({
    $b = Selected-Box; if (-not $b) { Set-Status "Select a box first." $true; return }
    $dlg = New-Object System.Windows.Forms.FolderBrowserDialog
    if ($dlg.ShowDialog() -eq "OK") {
        $res = Invoke-Sbx @("config", $b, "block", $dlg.SelectedPath)
        Set-Status $res.Output ($res.ExitCode -ne 0)
        Refresh-Boxes -SelectName $b
    }
})
$BtnAddPass.Add_Click({
    $b = Selected-Box; if (-not $b) { Set-Status "Select a box first." $true; return }
    $dlg = New-Object System.Windows.Forms.FolderBrowserDialog
    if ($dlg.ShowDialog() -eq "OK") {
        $res = Invoke-Sbx @("config", $b, "passthrough", $dlg.SelectedPath)
        Set-Status $res.Output ($res.ExitCode -ne 0)
        Refresh-Boxes -SelectName $b
    }
})
$BtnNetBlock.Add_Click({
    $b = Selected-Box; if (-not $b) { Set-Status "Select a box first." $true; return }
    $res = Invoke-Sbx @("config", $b, "network", "block")
    Set-Status $res.Output ($res.ExitCode -ne 0)
    Refresh-Boxes -SelectName $b
})
$BtnNetAllow.Add_Click({
    $b = Selected-Box; if (-not $b) { Set-Status "Select a box first." $true; return }
    $res = Invoke-Sbx @("config", $b, "network", "allow")
    Set-Status $res.Output ($res.ExitCode -ne 0)
    Refresh-Boxes -SelectName $b
})
$BtnRemoveRule.Add_Click({
    $b = Selected-Box; if (-not $b) { return }
    $sel = [string]$ListRules.SelectedItem
    if (-not $sel) { Set-Status "Select a rule to remove." $true; return }
    if ($sel -match '^\s*(\S+)\s*=\s*(.+)$') {
        $kind = $Matches[1].Trim()
        $val  = $Matches[2].Trim()
        $res = if ($kind -eq "network") {
            Invoke-Sbx @("config", $b, "network", "allow")
        } else {
            Invoke-Sbx @("config", $b, "remove", $kind, $val)
        }
        Set-Status $res.Output ($res.ExitCode -ne 0)
        Update-BoxView
    }
})
$BtnClearRules.Add_Click({
    $b = Selected-Box; if (-not $b) { return }
    $res = Invoke-Sbx @("config", $b, "clear")
    Set-Status $res.Output ($res.ExitCode -ne 0)
    Update-BoxView
})

$BtnTestPolicy.Add_Click({
    $b = Selected-Box; if (-not $b) { Set-Status "Select a box first." $true; return }
    $path = $TxtPolicyPath.Text.Trim()
    if (-not $path) { Set-Status "Enter a path to evaluate." $true; return }
    $op = ([System.Windows.Controls.ComboBoxItem]$CmbPolicyOp.SelectedItem).Content.ToString()
    $res = Invoke-Sbx @("policy", $b, $path, $op)
    if ($res.ExitCode -ne 0) {
        $LblPolicyBadge.Text = "ERROR"
        $LblPolicyBadge.Foreground = $brushRed
        $LblPolicyDetail.Text = $res.Output
        Set-Status $res.Output $true
        return
    }
    $out = $res.StdOut.Trim()
    if ($out -eq "allow") {
        $LblPolicyBadge.Text = "ALLOW"
        $LblPolicyBadge.Foreground = $brushGreen
        $LblPolicyDetail.Text = "Host path is permitted directly for '$op'."
    } elseif ($out -eq "deny") {
        $LblPolicyBadge.Text = "DENY"
        $LblPolicyBadge.Foreground = $brushRed
        $LblPolicyDetail.Text = "Access refused (ACCESS_DENIED) for '$op'."
    } else {
        $LblPolicyBadge.Text = "REDIRECT"
        $LblPolicyBadge.Foreground = $brushBlue
        $LblPolicyDetail.Text = $out -replace '^redirect\s+', ''
    }
    Set-Status "Evaluated '$op' on '$path'."
})

Refresh-Boxes
[void]$window.ShowDialog()
