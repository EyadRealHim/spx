<#
.SYNOPSIS
    Modern minimalist WPF desktop manager for sbx.exe.
.DESCRIPTION
    Provides a clean dark-mode workspace for managing boxes, launching programs
    (with optional --low-il), inspecting and recovering changed files, editing
    sbx.conf rules, dry-running policies via `sbx policy`, and viewing logs/doctor.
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

[xml]$xaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="sbx"
        Width="1060" Height="680"
        MinWidth="900" MinHeight="580"
        WindowStartupLocation="CenterScreen"
        Background="#0E1015"
        Foreground="#E6E8EE"
        FontFamily="Segoe UI"
        FontSize="13">
    <Window.Resources>
        <SolidColorBrush x:Key="BgCanvas" Color="#0E1015"/>
        <SolidColorBrush x:Key="BgSidebar" Color="#14171F"/>
        <SolidColorBrush x:Key="BgSurface" Color="#191D26"/>
        <SolidColorBrush x:Key="BgInput" Color="#11141B"/>
        <SolidColorBrush x:Key="BgHover" Color="#232836"/>
        <SolidColorBrush x:Key="BorderHairline" Color="#252A36"/>
        <SolidColorBrush x:Key="TextPrimary" Color="#E6E8EE"/>
        <SolidColorBrush x:Key="TextMuted" Color="#8892A6"/>
        <SolidColorBrush x:Key="AccentBlue" Color="#3B82F6"/>
        <SolidColorBrush x:Key="AccentBlueHover" Color="#2563EB"/>
        <SolidColorBrush x:Key="AccentGreen" Color="#10B981"/>
        <SolidColorBrush x:Key="AccentAmber" Color="#F59E0B"/>
        <SolidColorBrush x:Key="AccentRed" Color="#EF4444"/>

        <!-- Minimal flat button -->
        <Style x:Key="BtnSecondary" TargetType="Button">
            <Setter Property="Background" Value="#1E222D"/>
            <Setter Property="Foreground" Value="#E6E8EE"/>
            <Setter Property="BorderBrush" Value="#2A303E"/>
            <Setter Property="BorderThickness" Value="1"/>
            <Setter Property="Padding" Value="12,6"/>
            <Setter Property="Cursor" Value="Hand"/>
            <Setter Property="FontSize" Value="12.5"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="Button">
                        <Border x:Name="bd"
                                Background="{TemplateBinding Background}"
                                BorderBrush="{TemplateBinding BorderBrush}"
                                BorderThickness="{TemplateBinding BorderThickness}"
                                CornerRadius="6"
                                Padding="{TemplateBinding Padding}">
                            <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
                        </Border>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsMouseOver" Value="True">
                                <Setter TargetName="bd" Property="Background" Value="#272D3C"/>
                                <Setter TargetName="bd" Property="BorderBrush" Value="#384052"/>
                            </Trigger>
                            <Trigger Property="IsPressed" Value="True">
                                <Setter TargetName="bd" Property="Background" Value="#191D26"/>
                            </Trigger>
                            <Trigger Property="IsEnabled" Value="False">
                                <Setter TargetName="bd" Property="Opacity" Value="0.45"/>
                            </Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>

        <!-- Primary accent button -->
        <Style x:Key="BtnPrimary" TargetType="Button" BasedOn="{StaticResource BtnSecondary}">
            <Setter Property="Background" Value="#3B82F6"/>
            <Setter Property="Foreground" Value="#FFFFFF"/>
            <Setter Property="BorderBrush" Value="#3B82F6"/>
            <Setter Property="FontWeight" Value="SemiBold"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="Button">
                        <Border x:Name="bd"
                                Background="{TemplateBinding Background}"
                                BorderBrush="{TemplateBinding BorderBrush}"
                                BorderThickness="1"
                                CornerRadius="6"
                                Padding="{TemplateBinding Padding}">
                            <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
                        </Border>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsMouseOver" Value="True">
                                <Setter TargetName="bd" Property="Background" Value="#2563EB"/>
                                <Setter TargetName="bd" Property="BorderBrush" Value="#2563EB"/>
                            </Trigger>
                            <Trigger Property="IsPressed" Value="True">
                                <Setter TargetName="bd" Property="Background" Value="#1D4ED8"/>
                            </Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>

        <!-- Subtle destructive button -->
        <Style x:Key="BtnDanger" TargetType="Button" BasedOn="{StaticResource BtnSecondary}">
            <Setter Property="Background" Value="Transparent"/>
            <Setter Property="Foreground" Value="#F87171"/>
            <Setter Property="BorderBrush" Value="#3B2327"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="Button">
                        <Border x:Name="bd"
                                Background="{TemplateBinding Background}"
                                BorderBrush="{TemplateBinding BorderBrush}"
                                BorderThickness="1"
                                CornerRadius="6"
                                Padding="{TemplateBinding Padding}">
                            <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
                        </Border>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsMouseOver" Value="True">
                                <Setter TargetName="bd" Property="Background" Value="#2D171B"/>
                                <Setter TargetName="bd" Property="BorderBrush" Value="#EF4444"/>
                            </Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>

        <!-- Modern dark TextBox -->
        <Style TargetType="TextBox">
            <Setter Property="Background" Value="#11141B"/>
            <Setter Property="Foreground" Value="#E6E8EE"/>
            <Setter Property="CaretBrush" Value="#E6E8EE"/>
            <Setter Property="BorderBrush" Value="#262C3A"/>
            <Setter Property="BorderThickness" Value="1"/>
            <Setter Property="Padding" Value="9,6"/>
            <Setter Property="VerticalContentAlignment" Value="Center"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="TextBox">
                        <Border x:Name="bd"
                                Background="{TemplateBinding Background}"
                                BorderBrush="{TemplateBinding BorderBrush}"
                                BorderThickness="{TemplateBinding BorderThickness}"
                                CornerRadius="6">
                            <ScrollViewer x:Name="PART_ContentHost" Margin="1"/>
                        </Border>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsFocused" Value="True">
                                <Setter TargetName="bd" Property="BorderBrush" Value="#3B82F6"/>
                            </Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>

        <!-- Sidebar box list item -->
        <Style x:Key="BoxListItem" TargetType="ListBoxItem">
            <Setter Property="Background" Value="Transparent"/>
            <Setter Property="Foreground" Value="#C4CAD6"/>
            <Setter Property="Padding" Value="10,8"/>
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
                                <Setter TargetName="bd" Property="Background" Value="#1D222D"/>
                            </Trigger>
                            <Trigger Property="IsSelected" Value="True">
                                <Setter TargetName="bd" Property="Background" Value="#1E293B"/>
                                <Setter Property="Foreground" Value="#FFFFFF"/>
                                <Setter Property="FontWeight" Value="SemiBold"/>
                            </Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>

        <!-- Clean underline TabControl -->
        <Style TargetType="TabControl">
            <Setter Property="Background" Value="Transparent"/>
            <Setter Property="BorderThickness" Value="0"/>
            <Setter Property="Padding" Value="0"/>
        </Style>
        <Style TargetType="TabItem">
            <Setter Property="Background" Value="Transparent"/>
            <Setter Property="Foreground" Value="#8892A6"/>
            <Setter Property="Padding" Value="4,8"/>
            <Setter Property="Margin" Value="0,0,22,0"/>
            <Setter Property="Cursor" Value="Hand"/>
            <Setter Property="FontSize" Value="13"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="TabItem">
                        <Border x:Name="bd" BorderThickness="0,0,0,2" BorderBrush="Transparent" Padding="{TemplateBinding Padding}" Margin="{TemplateBinding Margin}">
                            <ContentPresenter ContentSource="Header" HorizontalAlignment="Center" VerticalAlignment="Center"/>
                        </Border>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsMouseOver" Value="True">
                                <Setter Property="Foreground" Value="#E6E8EE"/>
                            </Trigger>
                            <Trigger Property="IsSelected" Value="True">
                                <Setter TargetName="bd" Property="BorderBrush" Value="#3B82F6"/>
                                <Setter Property="Foreground" Value="#FFFFFF"/>
                                <Setter Property="FontWeight" Value="SemiBold"/>
                            </Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>

        <!-- Data row ListBox item -->
        <Style x:Key="RowListItem" TargetType="ListBoxItem">
            <Setter Property="Background" Value="Transparent"/>
            <Setter Property="Foreground" Value="#E6E8EE"/>
            <Setter Property="Padding" Value="10,7"/>
            <Setter Property="HorizontalContentAlignment" Value="Stretch"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="ListBoxItem">
                        <Border x:Name="bd" Background="{TemplateBinding Background}" CornerRadius="5" Padding="{TemplateBinding Padding}" Margin="0,1">
                            <ContentPresenter/>
                        </Border>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsMouseOver" Value="True">
                                <Setter TargetName="bd" Property="Background" Value="#1E232F"/>
                            </Trigger>
                            <Trigger Property="IsSelected" Value="True">
                                <Setter TargetName="bd" Property="Background" Value="#1E293B"/>
                            </Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>
    </Window.Resources>

    <Grid>
        <Grid.ColumnDefinitions>
            <ColumnDefinition Width="248"/>
            <ColumnDefinition Width="*"/>
        </Grid.ColumnDefinitions>

        <!-- Sidebar -->
        <Border Grid.Column="0" Background="#14171F" BorderBrush="#252A36" BorderThickness="0,0,1,0">
            <Grid Margin="16">
                <Grid.RowDefinitions>
                    <RowDefinition Height="Auto"/>
                    <RowDefinition Height="Auto"/>
                    <RowDefinition Height="*"/>
                    <RowDefinition Height="Auto"/>
                </Grid.RowDefinitions>

                <!-- Brand header -->
                <StackPanel Grid.Row="0" Margin="2,2,0,18">
                    <StackPanel Orientation="Horizontal" VerticalAlignment="Center">
                        <Border Width="22" Height="22" CornerRadius="6" Background="#3B82F6" Margin="0,0,9,0">
                            <TextBlock Text="S" FontWeight="Bold" FontSize="12" Foreground="White"
                                       HorizontalAlignment="Center" VerticalAlignment="Center"/>
                        </Border>
                        <TextBlock Text="sbx" FontSize="17" FontWeight="SemiBold" Foreground="#FFFFFF"/>
                    </StackPanel>
                    <TextBlock Text="Sandbox Manager" FontSize="11.5" Foreground="#8892A6" Margin="31,-2,0,0"/>
                </StackPanel>

                <!-- New / Select box input -->
                <Grid Grid.Row="1" Margin="0,0,0,14">
                    <Grid.ColumnDefinitions>
                        <ColumnDefinition Width="*"/>
                        <ColumnDefinition Width="Auto"/>
                    </Grid.ColumnDefinitions>
                    <TextBox x:Name="TxtNewBox" Grid.Column="0" FontSize="12.5" Height="32" ToolTip="Enter a new or existing box name"/>
                    <Button x:Name="BtnCreateBox" Grid.Column="1" Content="+" Width="32" Height="32" Margin="6,0,0,0"
                            Style="{StaticResource BtnSecondary}" FontSize="15" Padding="0" ToolTip="Select or create box"/>
                </Grid>

                <!-- Boxes list -->
                <DockPanel Grid.Row="2">
                    <Grid DockPanel.Dock="Top" Margin="2,0,2,8">
                        <TextBlock Text="BOXES" FontSize="10.5" FontWeight="SemiBold" Foreground="#6B7487"/>
                        <TextBlock x:Name="LblBoxCount" Text="0" FontSize="10.5" Foreground="#6B7487" HorizontalAlignment="Right"/>
                    </Grid>
                    <ListBox x:Name="ListBoxes"
                             Background="Transparent"
                             BorderThickness="0"
                             ItemContainerStyle="{StaticResource BoxListItem}"
                             ScrollViewer.HorizontalScrollBarVisibility="Disabled"/>
                </DockPanel>

                <!-- Sidebar footer actions -->
                <StackPanel Grid.Row="3" Margin="0,12,0,0">
                    <Grid Margin="0,0,0,8">
                        <Grid.ColumnDefinitions>
                            <ColumnDefinition Width="*"/>
                            <ColumnDefinition Width="8"/>
                            <ColumnDefinition Width="*"/>
                        </Grid.ColumnDefinitions>
                        <Button x:Name="BtnRefresh" Grid.Column="0" Content="Refresh" Style="{StaticResource BtnSecondary}"/>
                        <Button x:Name="BtnDoctor" Grid.Column="2" Content="Doctor" Style="{StaticResource BtnSecondary}"/>
                    </Grid>
                    <Button x:Name="BtnDeleteBox" Content="Delete Box" Style="{StaticResource BtnDanger}"/>
                </StackPanel>
            </Grid>
        </Border>

        <!-- Main Workspace -->
        <Grid Grid.Column="1">
            <Grid.RowDefinitions>
                <RowDefinition Height="Auto"/>
                <RowDefinition Height="Auto"/>
                <RowDefinition Height="*"/>
                <RowDefinition Height="Auto"/>
            </Grid.RowDefinitions>

            <!-- Top Header -->
            <Border Grid.Row="0" Padding="28,22,28,16" BorderBrush="#1C202A" BorderThickness="0,0,0,1">
                <Grid>
                    <Grid.ColumnDefinitions>
                        <ColumnDefinition Width="*"/>
                        <ColumnDefinition Width="Auto"/>
                    </Grid.ColumnDefinitions>

                    <StackPanel Grid.Column="0" VerticalAlignment="Center">
                        <TextBlock x:Name="LblBoxTitle" Text="No box selected" FontSize="22" FontWeight="SemiBold" Foreground="#FFFFFF"/>
                        <StackPanel Orientation="Horizontal" Margin="0,6,0,0">
                            <Border x:Name="BadgeNetwork" Background="#1A2230" BorderBrush="#283548" BorderThickness="1" CornerRadius="10" Padding="9,2" Margin="0,0,8,0">
                                <TextBlock x:Name="LblNetworkBadge" Text="network: -" FontSize="11" Foreground="#94A3B8"/>
                            </Border>
                            <Border x:Name="BadgeRegistry" Background="#1A2230" BorderBrush="#283548" BorderThickness="1" CornerRadius="10" Padding="9,2">
                                <TextBlock x:Name="LblRegistryBadge" Text="registry: -" FontSize="11" Foreground="#94A3B8"/>
                            </Border>
                        </StackPanel>
                    </StackPanel>

                    <StackPanel Grid.Column="1" Orientation="Horizontal" VerticalAlignment="Center">
                        <CheckBox x:Name="ChkLowIl" Content="Low Integrity (--low-il)" Foreground="#C4CAD6"
                                  VerticalAlignment="Center" Margin="0,0,16,0" FontSize="12.5" Cursor="Hand"/>
                        <Button x:Name="BtnExplore" Content="Explore Contents" Style="{StaticResource BtnSecondary}" Padding="13,8" Margin="0,0,8,0" ToolTip="Open the box's isolated files in Windows Explorer"/>
                        <Button x:Name="BtnRun" Content="Run Program..." Style="{StaticResource BtnPrimary}" Padding="16,8"/>
                    </StackPanel>
                </Grid>
            </Border>

            <!-- KPI Cards -->
            <Grid Grid.Row="1" Margin="28,18,28,8">
                <Grid.ColumnDefinitions>
                    <ColumnDefinition Width="*"/>
                    <ColumnDefinition Width="12"/>
                    <ColumnDefinition Width="*"/>
                    <ColumnDefinition Width="12"/>
                    <ColumnDefinition Width="*"/>
                </Grid.ColumnDefinitions>

                <Border Grid.Column="0" Background="#161A23" BorderBrush="#252A36" BorderThickness="1" CornerRadius="8" Padding="16,12">
                    <StackPanel>
                        <TextBlock Text="NEW FILES" FontSize="10.5" FontWeight="SemiBold" Foreground="#8892A6"/>
                        <TextBlock x:Name="LblStatNew" Text="0" FontSize="22" FontWeight="SemiBold" Foreground="#10B981" Margin="0,2,0,0"/>
                    </StackPanel>
                </Border>
                <Border Grid.Column="2" Background="#161A23" BorderBrush="#252A36" BorderThickness="1" CornerRadius="8" Padding="16,12">
                    <StackPanel>
                        <TextBlock Text="MODIFIED" FontSize="10.5" FontWeight="SemiBold" Foreground="#8892A6"/>
                        <TextBlock x:Name="LblStatMod" Text="0" FontSize="22" FontWeight="SemiBold" Foreground="#F59E0B" Margin="0,2,0,0"/>
                    </StackPanel>
                </Border>
                <Border Grid.Column="4" Background="#161A23" BorderBrush="#252A36" BorderThickness="1" CornerRadius="8" Padding="16,12">
                    <StackPanel>
                        <TextBlock Text="DELETED" FontSize="10.5" FontWeight="SemiBold" Foreground="#8892A6"/>
                        <TextBlock x:Name="LblStatDel" Text="0" FontSize="22" FontWeight="SemiBold" Foreground="#F87171" Margin="0,2,0,0"/>
                    </StackPanel>
                </Border>
            </Grid>

            <!-- Main Tabs -->
            <TabControl x:Name="MainTabs" Grid.Row="2" Margin="28,6,28,16">
                <!-- Files Tab -->
                <TabItem Header="Files">
                    <Grid Margin="0,14,0,0">
                        <Grid.RowDefinitions>
                            <RowDefinition Height="Auto"/>
                            <RowDefinition Height="*"/>
                        </Grid.RowDefinitions>
                        <StackPanel Grid.Row="0" Orientation="Horizontal" Margin="0,0,0,10">
                            <Button x:Name="BtnExploreFiles" Content="Open in Explorer" Style="{StaticResource BtnPrimary}" Margin="0,0,8,0" ToolTip="Browse isolated files natively in Windows Explorer"/>
                            <Button x:Name="BtnRevealFile" Content="Show Selected" Style="{StaticResource BtnSecondary}" Margin="0,0,8,0" ToolTip="Highlight the selected file in Windows Explorer"/>
                            <Button x:Name="BtnRecoverFile" Content="Recover Selected..." Style="{StaticResource BtnSecondary}" Margin="0,0,8,0"/>
                            <Button x:Name="BtnRefreshFiles" Content="Refresh" Style="{StaticResource BtnSecondary}"/>
                        </StackPanel>
                        <Border Grid.Row="1" Background="#14171F" BorderBrush="#252A36" BorderThickness="1" CornerRadius="8" Padding="6">
                            <ListBox x:Name="ListFiles"
                                     Background="Transparent"
                                     BorderThickness="0"
                                     FontFamily="Consolas"
                                     FontSize="12"
                                     ToolTip="Double-click an entry to reveal it in Windows Explorer"
                                     ItemContainerStyle="{StaticResource RowListItem}">
                                <ListBox.ContextMenu>
                                    <ContextMenu>
                                        <MenuItem x:Name="CtxRevealFile" Header="Show in Explorer"/>
                                        <MenuItem x:Name="CtxRecoverFile" Header="Recover to..."/>
                                    </ContextMenu>
                                </ListBox.ContextMenu>
                            </ListBox>
                        </Border>
                    </Grid>
                </TabItem>

                <!-- Rules Tab -->
                <TabItem Header="Rules">
                    <Grid Margin="0,14,0,0">
                        <Grid.RowDefinitions>
                            <RowDefinition Height="Auto"/>
                            <RowDefinition Height="*"/>
                        </Grid.RowDefinitions>
                        <WrapPanel Grid.Row="0" Margin="0,0,0,10">
                            <Button x:Name="BtnAddBlock" Content="+ Block Folder" Style="{StaticResource BtnSecondary}" Margin="0,0,8,6"/>
                            <Button x:Name="BtnAddPass" Content="+ Passthrough Folder" Style="{StaticResource BtnSecondary}" Margin="0,0,8,6"/>
                            <Button x:Name="BtnNetBlock" Content="Block Network" Style="{StaticResource BtnSecondary}" Margin="0,0,8,6"/>
                            <Button x:Name="BtnNetAllow" Content="Allow Network" Style="{StaticResource BtnSecondary}" Margin="0,0,8,6"/>
                            <Button x:Name="BtnRemoveRule" Content="Remove Selected" Style="{StaticResource BtnSecondary}" Margin="0,0,8,6"/>
                            <Button x:Name="BtnClearRules" Content="Clear All" Style="{StaticResource BtnDanger}" Margin="0,0,0,6"/>
                        </WrapPanel>
                        <Border Grid.Row="1" Background="#14171F" BorderBrush="#252A36" BorderThickness="1" CornerRadius="8" Padding="6">
                            <ListBox x:Name="ListRules"
                                     Background="Transparent"
                                     BorderThickness="0"
                                     FontFamily="Consolas"
                                     FontSize="12"
                                     ItemContainerStyle="{StaticResource RowListItem}"/>
                        </Border>
                    </Grid>
                </TabItem>

                <!-- Policy Test Tab -->
                <TabItem Header="Policy Test">
                    <StackPanel Margin="0,16,0,0">
                        <TextBlock Text="Dry-run a path against the selected box's rules and minifilter policy engine."
                                   Foreground="#8892A6" FontSize="12.5" Margin="0,0,0,14"/>
                        <Grid Margin="0,0,0,12">
                            <Grid.ColumnDefinitions>
                                <ColumnDefinition Width="*"/>
                                <ColumnDefinition Width="10"/>
                                <ColumnDefinition Width="130"/>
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
                        <Border x:Name="PolicyResultCard" Background="#14171F" BorderBrush="#252A36" BorderThickness="1" CornerRadius="8" Padding="18,16">
                            <StackPanel>
                                <TextBlock x:Name="LblPolicyBadge" Text="READY" FontSize="12" FontWeight="Bold" Foreground="#8892A6"/>
                                <TextBlock x:Name="LblPolicyDetail" Text="Enter a path and click Evaluate to inspect the decision."
                                           FontFamily="Consolas" FontSize="12.5" Foreground="#C4CAD6" TextWrapping="Wrap" Margin="0,6,0,0"/>
                            </StackPanel>
                        </Border>
                    </StackPanel>
                </TabItem>

                <!-- Logs & Diagnostics Tab -->
                <TabItem Header="Logs &amp; Doctor">
                    <Grid Margin="0,14,0,0">
                        <Grid.RowDefinitions>
                            <RowDefinition Height="Auto"/>
                            <RowDefinition Height="*"/>
                        </Grid.RowDefinitions>
                        <StackPanel Grid.Row="0" Orientation="Horizontal" Margin="0,0,0,10">
                            <Button x:Name="BtnViewLogs" Content="Load Box Logs" Style="{StaticResource BtnSecondary}" Margin="0,0,8,0"/>
                            <Button x:Name="BtnViewDoctor" Content="Run Doctor" Style="{StaticResource BtnSecondary}" Margin="0,0,8,0"/>
                            <Button x:Name="BtnCopyConsole" Content="Copy Output" Style="{StaticResource BtnSecondary}"/>
                        </StackPanel>
                        <Border Grid.Row="1" Background="#11141B" BorderBrush="#252A36" BorderThickness="1" CornerRadius="8" Padding="8">
                            <TextBox x:Name="TxtConsole"
                                     Background="Transparent"
                                     BorderThickness="0"
                                     IsReadOnly="True"
                                     AcceptsReturn="True"
                                     TextWrapping="NoWrap"
                                     VerticalScrollBarVisibility="Auto"
                                     HorizontalScrollBarVisibility="Auto"
                                     VerticalContentAlignment="Top"
                                     FontFamily="Consolas"
                                     FontSize="12"
                                     Foreground="#D4D8E1"/>
                        </Border>
                    </Grid>
                </TabItem>
            </TabControl>

            <!-- Status bar -->
            <Border Grid.Row="3" Background="#12151C" BorderBrush="#252A36" BorderThickness="0,1,0,0" Padding="28,8">
                <TextBlock x:Name="LblStatus" Text="Ready" FontSize="11.5" Foreground="#8892A6"/>
            </Border>
        </Grid>
    </Grid>
</Window>
'@

$reader = New-Object System.Xml.XmlNodeReader $xaml
$window = [System.Windows.Markup.XamlReader]::Load($reader)

# Grab named controls
$TxtNewBox        = $window.FindName("TxtNewBox")
$BtnCreateBox     = $window.FindName("BtnCreateBox")
$LblBoxCount      = $window.FindName("LblBoxCount")
$ListBoxes        = $window.FindName("ListBoxes")
$BtnRefresh       = $window.FindName("BtnRefresh")
$BtnDoctor        = $window.FindName("BtnDoctor")
$BtnDeleteBox     = $window.FindName("BtnDeleteBox")
$LblBoxTitle      = $window.FindName("LblBoxTitle")
$LblNetworkBadge  = $window.FindName("LblNetworkBadge")
$LblRegistryBadge = $window.FindName("LblRegistryBadge")
$ChkLowIl         = $window.FindName("ChkLowIl")
$BtnExplore       = $window.FindName("BtnExplore")
$BtnExploreFiles  = $window.FindName("BtnExploreFiles")
$BtnRevealFile    = $window.FindName("BtnRevealFile")
$CtxRevealFile    = $window.FindName("CtxRevealFile")
$CtxRecoverFile   = $window.FindName("CtxRecoverFile")
$BtnRun           = $window.FindName("BtnRun")
$LblStatNew       = $window.FindName("LblStatNew")
$LblStatMod       = $window.FindName("LblStatMod")
$LblStatDel       = $window.FindName("LblStatDel")
$MainTabs         = $window.FindName("MainTabs")
$BtnRecoverFile   = $window.FindName("BtnRecoverFile")
$BtnRefreshFiles  = $window.FindName("BtnRefreshFiles")
$ListFiles        = $window.FindName("ListFiles")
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

$brushMuted = [System.Windows.Media.BrushConverter]::new().ConvertFromString("#8892A6")
$brushGreen = [System.Windows.Media.BrushConverter]::new().ConvertFromString("#10B981")
$brushRed   = [System.Windows.Media.BrushConverter]::new().ConvertFromString("#F87171")
$brushBlue  = [System.Windows.Media.BrushConverter]::new().ConvertFromString("#60A5FA")

function Set-Status {
    param([string]$Message, [bool]$IsError = $false)
    $LblStatus.Text = $Message
    $LblStatus.Foreground = if ($IsError) { $brushRed } else { $brushMuted }
}

function Selected-Box {
    if ($ListBoxes.SelectedItem) { return [string]$ListBoxes.SelectedItem }
    $typed = $TxtNewBox.Text.Trim()
    if ($typed) { return $typed }
    return $null
}

function Update-BoxView {
    $b = Selected-Box
    if (-not $b) {
        $LblBoxTitle.Text = "No box selected"
        $LblNetworkBadge.Text = "network: -"
        $LblRegistryBadge.Text = "registry: -"
        $LblStatNew.Text = "0"; $LblStatMod.Text = "0"; $LblStatDel.Text = "0"
        $ListFiles.Items.Clear()
        $ListRules.Items.Clear()
        return
    }
    $LblBoxTitle.Text = $b

    # Status summary
    $st = Invoke-Sbx @("status", $b)
    if ($st.ExitCode -eq 0) {
        if ($st.Output -match 'changes:\s*(\d+)\s*new,\s*(\d+)\s*modified,\s*(\d+)\s*deleted') {
            $LblStatNew.Text = $Matches[1]
            $LblStatMod.Text = $Matches[2]
            $LblStatDel.Text = $Matches[3]
        }
        if ($st.Output -match 'network:\s*(\S+)') {
            $LblNetworkBadge.Text = "network: $($Matches[1])"
            $LblNetworkBadge.Foreground = if ($Matches[1] -eq "blocked") { $brushRed } else { $brushGreen }
        }
        if ($st.Output -match 'registry shadow:\s*(\S+)') {
            $LblRegistryBadge.Text = "registry: $($Matches[1])"
        }
    } else {
        $LblStatNew.Text = "0"; $LblStatMod.Text = "0"; $LblStatDel.Text = "0"
        $LblNetworkBadge.Text = "network: new box"
        $LblNetworkBadge.Foreground = $brushMuted
        $LblRegistryBadge.Text = "registry: none"
    }

    # Files list
    $ListFiles.Items.Clear()
    $fl = Invoke-Sbx @("files", $b)
    if ($fl.ExitCode -eq 0) {
        foreach ($line in ($fl.StdOut -split "`r?`n")) {
            $t = $line.Trim()
            if ($t -and $t -ne "no file changes") {
                [void]$ListFiles.Items.Add($t)
            }
        }
    }

    # Rules list
    $ListRules.Items.Clear()
    $cf = Invoke-Sbx @("config", $b)
    if ($cf.ExitCode -eq 0) {
        foreach ($line in ($cf.StdOut -split "`r?`n")) {
            $t = $line.Trim()
            if ($t -and $t -notlike "no config rules*") {
                [void]$ListRules.Items.Add($t)
            }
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
        if ($name -and $name -notlike "no boxes*") {
            [void]$ListBoxes.Items.Add($name)
        }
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

$ListBoxes.Add_SelectionChanged({ Update-BoxView })

$BtnCreateBox.Add_Click({
    $name = $TxtNewBox.Text.Trim()
    if (-not $name) { Set-Status "Enter a box name first." $true; return }
    if (-not $ListBoxes.Items.Contains($name)) {
        [void]$ListBoxes.Items.Add($name)
        $LblBoxCount.Text = [string]$ListBoxes.Items.Count
    }
    $ListBoxes.SelectedItem = $name
    $TxtNewBox.Text = ""
    Set-Status "Selected '$name'. Run a program or add a rule to create it on disk."
})

function Get-BoxRoot {
    param([string]$BoxName)
    $homeDir = if ($env:SBX_HOME) { $env:SBX_HOME } else { Join-Path $env:LOCALAPPDATA "sbx\boxes" }
    return (Join-Path $homeDir $BoxName)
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

function Open-BoxInExplorer {
    $b = Selected-Box
    if (-not $b) { Set-Status "Select or enter a box name first." $true; return }
    $root = Get-BoxRoot $b
    $drive = Join-Path $root "drive"
    $target = if (Test-Path $drive) { $drive } elseif (Test-Path $root) { $root } else { $null }
    if (-not $target) {
        Set-Status "Box '$b' has no folder on disk yet. Run a program in it first." $true
        return
    }
    Start-Process -FilePath "explorer.exe" -ArgumentList "`"$target`""
    Set-Status "Opened '$target' in Windows Explorer."
}

function Reveal-SelectedFile {
    $b = Selected-Box
    if (-not $b) { Set-Status "Select a box first." $true; return }
    $sel = [string]$ListFiles.SelectedItem
    if (-not $sel) { Open-BoxInExplorer; return }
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
    Open-BoxInExplorer
}

$BtnExplore.Add_Click({ Open-BoxInExplorer })
$BtnExploreFiles.Add_Click({ Open-BoxInExplorer })
$BtnRevealFile.Add_Click({ Reveal-SelectedFile })
$CtxRevealFile.Add_Click({ Reveal-SelectedFile })
$ListFiles.Add_MouseDoubleClick({ Reveal-SelectedFile })
$CtxRecoverFile.Add_Click({ $BtnRecoverFile.RaiseEvent((New-Object System.Windows.RoutedEventArgs ([System.Windows.Controls.Primitives.ButtonBase]::ClickEvent))) })

$BtnRefresh.Add_Click({ Refresh-Boxes; Set-Status "Boxes refreshed." })
$BtnRefreshFiles.Add_Click({ Update-BoxView; Set-Status "Files refreshed." })

$BtnDoctor.Add_Click({
    $res = Invoke-Sbx @("doctor")
    $TxtConsole.Text = $res.Output
    $MainTabs.SelectedIndex = 3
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
        Set-Status "Output copied to clipboard."
    }
})

$BtnAddBlock.Add_Click({
    $b = Selected-Box; if (-not $b) { Set-Status "Select or enter a box name first." $true; return }
    $dlg = New-Object System.Windows.Forms.FolderBrowserDialog
    if ($dlg.ShowDialog() -eq "OK") {
        $res = Invoke-Sbx @("config", $b, "block", $dlg.SelectedPath)
        Set-Status $res.Output ($res.ExitCode -ne 0)
        Refresh-Boxes -SelectName $b
    }
})
$BtnAddPass.Add_Click({
    $b = Selected-Box; if (-not $b) { Set-Status "Select or enter a box name first." $true; return }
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
        if ($kind -eq "network") {
            $res = Invoke-Sbx @("config", $b, "network", "allow")
        } else {
            $res = Invoke-Sbx @("config", $b, "remove", $kind, $val)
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

$BtnRecoverFile.Add_Click({
    $b = Selected-Box; if (-not $b) { Set-Status "Select a box first." $true; return }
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

$BtnRun.Add_Click({
    $b = Selected-Box
    if (-not $b) { Set-Status "Select or enter a box name first." $true; return }
    $dlg = New-Object System.Windows.Forms.OpenFileDialog
    $dlg.Filter = "Executables (*.exe)|*.exe|All files (*.*)|*.*"
    if ($dlg.ShowDialog() -eq "OK") {
        $launchArgs = @("run", $b)
        if ($ChkLowIl.IsChecked) { $launchArgs += "--low-il" }
        $launchArgs += $dlg.FileName
        $argStr = ($launchArgs | ForEach-Object {
            if ($_ -match '[\s"]') { '"' + ($_ -replace '"', '\"') + '"' } else { $_ }
        }) -join ' '
        Start-Process -FilePath $SbxExe -ArgumentList $argStr | Out-Null
        Set-Status "Launched '$([System.IO.Path]::GetFileName($dlg.FileName))' in box '$b'."
        Start-Sleep -Milliseconds 350
        Refresh-Boxes -SelectName $b
    }
})

$BtnDeleteBox.Add_Click({
    $b = Selected-Box; if (-not $b) { return }
    $confirm = [System.Windows.MessageBox]::Show(
        "Delete box '$b' and all its isolated files and registry changes?",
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
})

Refresh-Boxes
[void]$window.ShowDialog()
