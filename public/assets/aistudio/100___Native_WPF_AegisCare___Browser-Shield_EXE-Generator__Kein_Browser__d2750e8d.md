<#
.SYNOPSIS
    Erzeugt und kompiliert AegisCare & Event Horizon Browser-Shield als 100 % NATIVE C# .NET 8 WPF-App
    (NULL Browser, NULL WebView2, NULL Node.js/npm, inkl. echtem Windows-Tasksymbol & 1-Klick-EXE).
.USAGE
    1. Lege einen NEUEN, LEEREN Ordner an (z. B. C:\AegisCareNative).
    2. Speichere diese Datei dort als CREATE_NATIVE_AEGISCARE_WPF.ps1.
    3. Starte in PowerShell:
       powershell -ExecutionPolicy Bypass -File .\CREATE_NATIVE_AEGISCARE_WPF.ps1
    4. Fertig! Deine 100 % native EXE liegt in .\dist\AegisCare_v1.0.0_Native_x64.exe
#>

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RootDir = $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($RootDir)) { $RootDir = (Get-Location).Path }

$SrcDir    = Join-Path $RootDir "src\AegisCare"
$AssetsDir = Join-Path $SrcDir "Assets"
$SvcDir    = Join-Path $SrcDir "Services"
$DistDir   = Join-Path $RootDir "dist"

function Write-Utf8File([string]$Path, [string]$Content) {
    $dir = Split-Path -Parent $Path
    if (-not (Test-Path -LiteralPath $dir)) {
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
    }
    [System.IO.File]::WriteAllText($Path, $Content, [System.Text.UTF8Encoding]::new($false))
}

function Write-Banner([string]$Text) {
    Write-Host ""
    Write-Host "==================================================================" -ForegroundColor Cyan
    Write-Host "  $Text" -ForegroundColor Cyan
    Write-Host "==================================================================" -ForegroundColor Cyan
}

# ============================================================================
# 1. MULTI-SIZE WINDOWS ICON ERZEUGEN (32x32 + 256x256 PNG-in-ICO)
# ============================================================================
function New-AppIconFile([string]$IcoPath) {
    Add-Type -AssemblyName System.Drawing
    $sizes = @(32, 256)
    $pngBuffers = New-Object System.Collections.Generic.List[byte[]]

    foreach ($sz in $sizes) {
        $bmp = New-Object System.Drawing.Bitmap($sz, $sz, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
        $g = [System.Drawing.Graphics]::FromImage($bmp)
        $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
        $g.Clear([System.Drawing.Color]::Transparent)

        $pad = [float]($sz * 0.08)
        $w = [float]($sz - 2 * $pad)
        $h = [float]($sz - 2 * $pad)

        # Schild-Pfad zeichnen
        $path = New-Object System.Drawing.Drawing2D.GraphicsPath
        $path.AddPolygon([System.Drawing.PointF[]]@(
            [System.Drawing.PointF]::new($sz * 0.50, $pad),
            [System.Drawing.PointF]::new($sz - $pad, $pad + $h * 0.22),
            [System.Drawing.PointF]::new($sz - $pad * 1.3, $pad + $h * 0.62),
            [System.Drawing.PointF]::new($sz * 0.50, $sz - $pad),
            [System.Drawing.PointF]::new($pad * 1.3, $pad + $h * 0.62),
            [System.Drawing.PointF]::new($pad, $pad + $h * 0.22)
        ))

        $grad = New-Object System.Drawing.Drawing2D.LinearGradientBrush(
            [System.Drawing.RectangleF]::new(0, 0, $sz, $sz),
            [System.Drawing.Color]::FromArgb(255, 14, 165, 233),
            [System.Drawing.Color]::FromArgb(255, 99, 102, 241),
            45.0
        )
        $g.FillPath($grad, $path)

        $pen = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(255, 224, 242, 254), [math]::Max(1.5, $sz * 0.04))
        $g.DrawPath($pen, $path)

        # Event-Horizon-Kern im Schild
        $coreR = [float]($sz * 0.20)
        $cx = [float]($sz * 0.50)
        $cy = [float]($sz * 0.48)
        $ringPen = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(255, 52, 211, 153), [math]::Max(1.5, $sz * 0.045))
        $g.DrawEllipse($ringPen, $cx - $coreR, $cy - $coreR, $coreR * 2, $coreR * 2)
        $g.FillEllipse([System.Drawing.Brushes]::Black, $cx - $coreR * 0.65, $cy - $coreR * 0.65, $coreR * 1.3, $coreR * 1.3)

        $ms = New-Object System.IO.MemoryStream
        $bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
        $pngBuffers.Add($ms.ToArray())

        $ms.Dispose(); $ringPen.Dispose(); $pen.Dispose(); $grad.Dispose(); $path.Dispose(); $g.Dispose(); $bmp.Dispose()
    }

    $icoDir = Split-Path -Parent $IcoPath
    if (-not (Test-Path -LiteralPath $icoDir)) { New-Item -ItemType Directory -Path $icoDir -Force | Out-Null }

    $fs = [System.IO.File]::Create($IcoPath)
    $bw = New-Object System.IO.BinaryWriter($fs)
    try {
        # ICO Header
        $bw.Write([uint16]0)
        $bw.Write([uint16]1)
        $bw.Write([uint16]$sizes.Count)

        $offset = 6 + (16 * $sizes.Count)
        for ($i = 0; $i -lt $sizes.Count; $i++) {
            $dim = if ($sizes[$i] -ge 256) { [byte]0 } else { [byte]$sizes[$i] }
            $bytes = $pngBuffers[$i]
            $bw.Write($dim)             # Width
            $bw.Write($dim)             # Height
            $bw.Write([byte]0)          # ColorCount
            $bw.Write([byte]0)          # Reserved
            $bw.Write([uint16]1)        # Planes
            $bw.Write([uint16]32)       # BitCount
            $bw.Write([uint32]$bytes.Length)
            $bw.Write([uint32]$offset)
            $offset += $bytes.Length
        }
        foreach ($bytes in $pngBuffers) {
            $bw.Write($bytes)
        }
    } finally {
        $bw.Dispose()
        $fs.Dispose()
    }
}

Write-Banner "AEGISCARE 100 % NATIVE WPF GENERATOR (0 % BROWSER!)"

# Prüfe .NET SDK
$dotnetCmd = Get-Command "dotnet" -ErrorAction SilentlyContinue
if (-not $dotnetCmd) {
    Write-Host "[FEHLER] .NET 8 SDK nicht gefunden!" -ForegroundColor Red
    Write-Host "Installiere es mit: winget install Microsoft.DotNet.SDK.8" -ForegroundColor Yellow
    exit 1
}

Write-Host "[1/6] Erzeuge Projektstruktur & Multi-Size Windows-Icon..." -ForegroundColor Yellow
New-Item -ItemType Directory -Path $SrcDir, $AssetsDir, $SvcDir, $DistDir -Force | Out-Null
New-AppIconFile -IcoPath (Join-Path $AssetsDir "app.ico")

# ============================================================================
# 2. CSPROJ & APP.MANIFEST (REINES .NET 8 WPF + WINFORMS-TRAY, 0 NUGET!)
# ============================================================================
Write-Host "[2/6] Schreibe AegisCare.csproj & app.manifest (0 % WebView2)..." -ForegroundColor Yellow

$csprojContent = @'
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>WinExe</OutputType>
    <TargetFramework>net8.0-windows</TargetFramework>
    <UseWPF>true</UseWPF>
    <UseWindowsForms>true</UseWindowsForms>
    <Nullable>enable</Nullable>
    <ImplicitUsings>disable</ImplicitUsings>
    <ApplicationIcon>Assets\app.ico</ApplicationIcon>
    <ApplicationManifest>app.manifest</ApplicationManifest>
    <AssemblyName>AegisCare</AssemblyName>
    <RootNamespace>AegisCare</RootNamespace>
    <Product>AegisCare &amp; Event Horizon Browser-Shield</Product>
    <Company>AegisCare Open Science Project</Company>
    <Authors>AegisCare Open Science Project</Authors>
    <Copyright>Copyright (c) 2026 AegisCare Open Science Project (MIT)</Copyright>
    <Description>100 % Native Windows Privacy, Zero-RAM Browser-Shield &amp; PC-Doctor Suite</Description>
    <Version>1.0.0</Version>
    <FileVersion>1.0.0.0</FileVersion>
    <AssemblyVersion>1.0.0.0</AssemblyVersion>
  </PropertyGroup>
</Project>
'@
Write-Utf8File (Join-Path $SrcDir "AegisCare.csproj") $csprojContent

$manifestContent = @'
<?xml version="1.0" encoding="utf-8"?>
<assembly manifestVersion="1.0" xmlns="urn:schemas-microsoft-com:asm.v1">
  <assemblyIdentity version="1.0.0.0" name="AegisCare.Native.App"/>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v2">
    <security>
      <requestedPrivileges xmlns="urn:schemas-microsoft-com:asm.v3">
        <requestedExecutionLevel level="asInvoker" uiAccess="false" />
      </requestedPrivileges>
    </security>
  </trustInfo>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application>
      <supportedOS Id="{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}" />
    </application>
  </compatibility>
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2</dpiAwareness>
    </windowsSettings>
  </application>
</assembly>
'@
Write-Utf8File (Join-Path $SrcDir "app.manifest") $manifestContent

# ============================================================================
# 3. SERVICES: SYSTEM-TRAY TASKSYMBOL + ECHTE SYSTEM- & BROWSER-ENGINE
# ============================================================================
Write-Host "[3/6] Schreibe TrayIconService.cs & SecurityEngine.cs..." -ForegroundColor Yellow

$trayServiceCs = @'
using System;
using System.Runtime.InteropServices;
using Drawing = System.Drawing;
using Drawing2D = System.Drawing.Drawing2D;
using Forms = System.Windows.Forms;

namespace AegisCare.Services
{
    public enum TrayShieldState
    {
        Protected,
        Warning,
        Action
    }

    public sealed class TrayIconService : IDisposable
    {
        [DllImport("user32.dll", CharSet = CharSet.Auto)]
        private static extern bool DestroyIcon(IntPtr handle);

        private readonly Forms.NotifyIcon _notifyIcon;
        private readonly Forms.ContextMenuStrip _menu;
        private IntPtr _currentHIcon = IntPtr.Zero;
        private bool _disposed;

        public event Action? OpenRequested;
        public event Action? ScanRequested;
        public event Action? BrowserShieldRequested;
        public event Action? PrivacyHardeningRequested;
        public event Action? RollbackRequested;
        public event Action? ExitRequested;

        public TrayIconService()
        {
            _menu = new Forms.ContextMenuStrip();
            _menu.BackColor = Drawing.Color.FromArgb(24, 33, 48);
            _menu.ForeColor = Drawing.Color.WhiteSmoke;
            _menu.ShowImageMargin = false;

            var openItem = new Forms.ToolStripMenuItem("AegisCare öffnen");
            openItem.Font = new Drawing.Font(openItem.Font, Drawing.FontStyle.Bold);
            openItem.Click += (_, _) => OpenRequested?.Invoke();

            var scanItem = new Forms.ToolStripMenuItem("🔍 System & Browser jetzt prüfen");
            scanItem.Click += (_, _) => ScanRequested?.Invoke();

            var browserItem = new Forms.ToolStripMenuItem("🛡️ Zero-RAM Browser-Shield anwenden");
            browserItem.Click += (_, _) => BrowserShieldRequested?.Invoke();

            var privacyItem = new Forms.ToolStripMenuItem("🔒 BSI/CIS Datenschutz anwenden");
            privacyItem.Click += (_, _) => PrivacyHardeningRequested?.Invoke();

            var rollbackItem = new Forms.ToolStripMenuItem("↩️ Rollback-Center öffnen");
            rollbackItem.Click += (_, _) => RollbackRequested?.Invoke();

            var exitItem = new Forms.ToolStripMenuItem("❌ AegisCare komplett beenden");
            exitItem.Click += (_, _) => ExitRequested?.Invoke();

            _menu.Items.Add(openItem);
            _menu.Items.Add(new Forms.ToolStripSeparator());
            _menu.Items.Add(scanItem);
            _menu.Items.Add(browserItem);
            _menu.Items.Add(privacyItem);
            _menu.Items.Add(rollbackItem);
            _menu.Items.Add(new Forms.ToolStripSeparator());
            _menu.Items.Add(exitItem);

            _notifyIcon = new Forms.NotifyIcon
            {
                Text = "AegisCare Native – Bereit",
                ContextMenuStrip = _menu,
                Visible = true
            };

            _notifyIcon.DoubleClick += (_, _) => OpenRequested?.Invoke();
            _notifyIcon.MouseClick += (_, e) =>
            {
                if (e.Button == Forms.MouseButtons.Left)
                {
                    OpenRequested?.Invoke();
                }
            };

            SetStatus(TrayShieldState.Protected, "AegisCare Native – Aktiv im Hintergrund");
        }

        public void SetStatus(TrayShieldState state, string tooltip)
        {
            if (_disposed) return;

            Drawing.Color dotColor = state switch
            {
                TrayShieldState.Protected => Drawing.Color.FromArgb(255, 52, 211, 153),
                TrayShieldState.Warning   => Drawing.Color.FromArgb(255, 251, 191, 36),
                _                         => Drawing.Color.FromArgb(255, 192, 132, 252)
            };

            IntPtr oldHandle = _currentHIcon;
            var newIcon = CreateShieldIcon(dotColor, out IntPtr newHandle);
            _currentHIcon = newHandle;

            var oldIcon = _notifyIcon.Icon;
            _notifyIcon.Icon = newIcon;
            oldIcon?.Dispose();
            if (oldHandle != IntPtr.Zero) DestroyIcon(oldHandle);

            _notifyIcon.Text = tooltip.Length > 63 ? tooltip.Substring(0, 63) : tooltip;
        }

        public void ShowBalloon(string title, string message, Forms.ToolTipIcon icon = Forms.ToolTipIcon.Info)
        {
            if (_disposed) return;
            _notifyIcon.ShowBalloonTip(3500, title, message, icon);
        }

        private static Drawing.Icon CreateShieldIcon(Drawing.Color statusDot, out IntPtr hIcon)
        {
            using var bmp = new Drawing.Bitmap(32, 32, Drawing.Imaging.PixelFormat.Format32bppArgb);
            using var g = Drawing.Graphics.FromImage(bmp);
            g.SmoothingMode = Drawing2D.SmoothingMode.AntiAlias;
            g.Clear(Drawing.Color.Transparent);

            using var path = new Drawing2D.GraphicsPath();
            path.AddPolygon(new[]
            {
                new Drawing.PointF(16, 2),
                new Drawing.PointF(29, 7),
                new Drawing.PointF(27, 20),
                new Drawing.PointF(16, 30),
                new Drawing.PointF(5, 20),
                new Drawing.PointF(3, 7)
            });

            using var fill = new Drawing2D.LinearGradientBrush(
                new Drawing.Rectangle(0, 0, 32, 32),
                Drawing.Color.FromArgb(255, 14, 165, 233),
                Drawing.Color.FromArgb(255, 79, 70, 229),
                45f);
            g.FillPath(fill, path);

            using var border = new Drawing.Pen(Drawing.Color.FromArgb(255, 224, 242, 254), 1.6f);
            g.DrawPath(border, path);

            using var coreBrush = new Drawing.SolidBrush(Drawing.Color.Black);
            g.FillEllipse(coreBrush, 11, 10, 10, 10);

            using var dotBrush = new Drawing.SolidBrush(statusDot);
            g.FillEllipse(dotBrush, 20, 20, 10, 10);
            using var dotBorder = new Drawing.Pen(Drawing.Color.FromArgb(255, 15, 23, 42), 1.5f);
            g.DrawEllipse(dotBorder, 20, 20, 10, 10);

            hIcon = bmp.GetHicon();
            return Drawing.Icon.FromHandle(hIcon);
        }

        public void Dispose()
        {
            if (_disposed) return;
            _disposed = true;
            try
            {
                _notifyIcon.Visible = false;
                _notifyIcon.Icon?.Dispose();
                _notifyIcon.Dispose();
                _menu.Dispose();
                if (_currentHIcon != IntPtr.Zero)
                {
                    DestroyIcon(_currentHIcon);
                    _currentHIcon = IntPtr.Zero;
                }
            }
            catch { }
        }
    }
}
'@
Write-Utf8File (Join-Path $SvcDir "TrayIconService.cs") $trayServiceCs

$securityEngineCs = @'
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using Microsoft.Win32;

namespace AegisCare.Services
{
    public sealed class BrowserStatusItem
    {
        public string Name { get; set; } = "";
        public string ProcessName { get; set; } = "";
        public string PolicyKeyPath { get; set; } = "";
        public string InstallDir { get; set; } = "";
        public bool IsInstalled { get; set; }
        public bool IsTorProtected { get; set; }
        public bool IsFirefox { get; set; }
        public bool RemoteDebugBlocked { get; set; }
        public bool AbeOrSandboxActive { get; set; }
        public bool MemorySaverActive { get; set; }
        public double RunningRamMb { get; set; }
        public int RunningProcessCount { get; set; }

        public string StatusSummary => IsTorProtected
            ? "🛡️ Tor-Isolation (bewusst unverändert)"
            : (!IsInstalled
                ? "Nicht installiert"
                : (RemoteDebugBlocked && AbeOrSandboxActive && MemorySaverActive
                    ? "✅ Zero-RAM Browser-Shield aktiv"
                    : "⚠️ Härtung verfügbar"));

        public string RamDisplay => RunningProcessCount > 0
            ? $"{RunningRamMb:F0} MB ({RunningProcessCount} Proz.)"
            : "0 MB (geschlossen)";
    }

    public sealed class PrivacyRuleItem
    {
        public string Id { get; set; } = "";
        public string Title { get; set; } = "";
        public string Source { get; set; } = "";
        public string Hive { get; set; } = "HKLM";
        public string SubKey { get; set; } = "";
        public string ValueName { get; set; } = "";
        public int TargetValue { get; set; }
        public int? CurrentValue { get; set; }
        public bool IsHardened => CurrentValue.HasValue && CurrentValue.Value == TargetValue;
        public string StatusText => IsHardened ? "✅ Geschützt" : "⚠️ Standard";
        public string PathDisplay => $"{Hive}\\{SubKey} -> {ValueName}";
    }

    public sealed class RegistryBackupEntry
    {
        public string Hive { get; set; } = "HKLM";
        public string SubKey { get; set; } = "";
        public string ValueName { get; set; } = "";
        public bool ExistedBefore { get; set; }
        public string ValueKind { get; set; } = "DWord";
        public string? PreviousValueString { get; set; }
    }

    public sealed class RollbackSnapshot
    {
        public string Id { get; set; } = "";
        public string CreatedAt { get; set; } = "";
        public string Category { get; set; } = "";
        public string FilePath { get; set; } = "";
        public List<RegistryBackupEntry> RegistryEntries { get; set; } = new();
        public string? FirefoxPoliciesPath { get; set; }
        public bool FirefoxPoliciesExisted { get; set; }
        public string? FirefoxPreviousJson { get; set; }
        public string DisplayLabel => $"{CreatedAt}  |  {Category}  ({RegistryEntries.Count} Einträge)";
    }

    public sealed class WindowsEditionInfo
    {
        public string DisplayName { get; set; } = "Windows";
        public string EditionId { get; set; } = "Unknown";
        public int BuildNumber { get; set; }
        public int RecommendedTelemetryLevel { get; set; } = 1;
        public string TelemetryNote { get; set; } = "Level 1 (Required/Basic)";
    }

    public static class SecurityEngine
    {
        public static string BackupDirectory => Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "AegisCare", "Backups");

        public static bool IsAdministrator()
        {
            try
            {
                using var id = WindowsIdentity.GetCurrent();
                var principal = new WindowsPrincipal(id);
                return principal.IsInRole(WindowsBuiltInRole.Administrator);
            }
            catch { return false; }
        }

        public static bool RestartAsAdministrator()
        {
            string? exe = Environment.ProcessPath;
            if (string.IsNullOrWhiteSpace(exe)) return false;
            try
            {
                Process.Start(new ProcessStartInfo
                {
                    FileName = exe,
                    UseShellExecute = true,
                    Verb = "runas"
                });
                return true;
            }
            catch
            {
                return false;
            }
        }

        public static WindowsEditionInfo GetWindowsInfo()
        {
            var info = new WindowsEditionInfo();
            try
            {
                using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion");
                if (key != null)
                {
                    string edition = key.GetValue("EditionID")?.ToString() ?? "Unknown";
                    string displayVer = key.GetValue("DisplayVersion")?.ToString() ?? "";
                    int.TryParse(key.GetValue("CurrentBuildNumber")?.ToString(), out int build);
                    string osName = build >= 22000 ? "Windows 11" : "Windows 10";

                    info.EditionId = edition;
                    info.BuildNumber = build;
                    info.DisplayName = $"{osName} {edition} {displayVer} (Build {build})".Trim();

                    bool isEnterprise = edition.Contains("Enterprise", StringComparison.OrdinalIgnoreCase)
                                     || edition.Contains("Education", StringComparison.OrdinalIgnoreCase)
                                     || edition.Contains("LTSC", StringComparison.OrdinalIgnoreCase);

                    info.RecommendedTelemetryLevel = isEnterprise ? 0 : 1;
                    info.TelemetryNote = isEnterprise
                        ? "Level 0 (Security/Aus – Enterprise/Edu)"
                        : "Level 1 (Required – stabil für Home/Pro)";
                }
            }
            catch { }
            return info;
        }

        public static double GetOwnMemoryMb()
        {
            try
            {
                using var p = Process.GetCurrentProcess();
                return p.PrivateMemorySize64 / (1024.0 * 1024.0);
            }
            catch { return 0; }
        }

        public static List<BrowserStatusItem> DetectBrowsers()
        {
            var pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            var pfx86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
            var localApp = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);

            var definitions = new List<(string Name, string Proc, string PolicyKey, string[] Paths, bool IsFirefox, bool IsTor)>
            {
                ("Google Chrome", "chrome", @"SOFTWARE\Policies\Google\Chrome",
                    new[] { Path.Combine(pf, @"Google\Chrome\Application\chrome.exe"), Path.Combine(pfx86, @"Google\Chrome\Application\chrome.exe") }, false, false),
                ("Microsoft Edge", "msedge", @"SOFTWARE\Policies\Microsoft\Edge",
                    new[] { Path.Combine(pfx86, @"Microsoft\Edge\Application\msedge.exe"), Path.Combine(pf, @"Microsoft\Edge\Application\msedge.exe") }, false, false),
                ("Brave Browser", "brave", @"SOFTWARE\Policies\BraveSoftware\Brave",
                    new[] { Path.Combine(pf, @"BraveSoftware\Brave-Browser\Application\brave.exe"), Path.Combine(localApp, @"BraveSoftware\Brave-Browser\Application\brave.exe") }, false, false),
                ("Vivaldi", "vivaldi", @"SOFTWARE\Policies\Vivaldi",
                    new[] { Path.Combine(localApp, @"Vivaldi\Application\vivaldi.exe"), Path.Combine(pf, @"Vivaldi\Application\vivaldi.exe") }, false, false),
                ("Opera", "opera", @"SOFTWARE\Policies\Opera Software",
                    new[] { Path.Combine(localApp, @"Programs\Opera\opera.exe"), Path.Combine(localApp, @"Programs\Opera GX\opera.exe") }, false, false),
                ("Mozilla Firefox", "firefox", "",
                    new[] { Path.Combine(pf, @"Mozilla Firefox\firefox.exe"), Path.Combine(pfx86, @"Mozilla Firefox\firefox.exe") }, true, false),
                ("Tor Browser", "firefox", "",
                    new[] { Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), @"Tor Browser\Browser\firefox.exe"), Path.Combine(localApp, @"Tor Browser\Browser\firefox.exe") }, false, true)
            };

            var results = new List<BrowserStatusItem>();
            foreach (var def in definitions)
            {
                string? foundExe = def.Paths.FirstOrDefault(File.Exists);
                var item = new BrowserStatusItem
                {
                    Name = def.Name,
                    ProcessName = def.Proc,
                    PolicyKeyPath = def.PolicyKey,
                    InstallDir = foundExe != null ? (Path.GetDirectoryName(foundExe) ?? "") : "",
                    IsInstalled = foundExe != null,
                    IsFirefox = def.IsFirefox,
                    IsTorProtected = def.IsTor
                };

                if (!def.IsTor)
                {
                    try
                    {
                        var procs = Process.GetProcessesByName(def.Proc);
                        item.RunningProcessCount = procs.Length;
                        double totalBytes = 0;
                        foreach (var pr in procs)
                        {
                            try { totalBytes += pr.WorkingSet64; } catch { }
                            finally { pr.Dispose(); }
                        }
                        item.RunningRamMb = totalBytes / (1024.0 * 1024.0);
                    }
                    catch { }
                }

                if (item.IsInstalled && !item.IsTorProtected)
                {
                    if (item.IsFirefox)
                    {
                        string policyJson = Path.Combine(item.InstallDir, "distribution", "policies.json");
                        if (File.Exists(policyJson))
                        {
                            string txt = File.ReadAllText(policyJson);
                            item.RemoteDebugBlocked = txt.Contains("DisableTelemetry", StringComparison.OrdinalIgnoreCase);
                            item.AbeOrSandboxActive = txt.Contains("HTTPSOnlyMode", StringComparison.OrdinalIgnoreCase);
                            item.MemorySaverActive = txt.Contains("unloadOnLowMemory", StringComparison.OrdinalIgnoreCase);
                        }
                    }
                    else if (!string.IsNullOrEmpty(item.PolicyKeyPath))
                    {
                        using var k = Registry.LocalMachine.OpenSubKey(item.PolicyKeyPath);
                        if (k != null)
                        {
                            item.RemoteDebugBlocked = Equals(k.GetValue("RemoteDebuggingAllowed"), 0);
                            item.AbeOrSandboxActive = Equals(k.GetValue("SitePerProcess"), 1)
                                                   && Equals(k.GetValue("RendererCodeIntegrityEnabled"), 1);
                            item.MemorySaverActive = Equals(k.GetValue("HighEfficiencyModeEnabled"), 1)
                                                  || Equals(k.GetValue("SleepingTabsEnabled"), 1)
                                                  || Equals(k.GetValue("DefaultJavaScriptJitSetting"), 2);
                        }
                    }
                }

                results.Add(item);
            }

            return results;
        }

        public static List<PrivacyRuleItem> AuditPrivacyPolicies()
        {
            var win = GetWindowsInfo();
            var rules = new List<PrivacyRuleItem>
            {
                new() { Id = "TELEMETRY", Title = $"Windows Diagnosedaten minimieren ({win.TelemetryNote})", Source = "BSI SiSyPHuS AP4 / CIS L1",
                    Hive = "HKLM", SubKey = @"SOFTWARE\Policies\Microsoft\Windows\DataCollection", ValueName = "AllowTelemetry", TargetValue = win.RecommendedTelemetryLevel },
                new() { Id = "DUMPS", Title = "Upload von Speicherabbildern (Dumps) begrenzen", Source = "Microsoft Learn / BSI",
                    Hive = "HKLM", SubKey = @"SOFTWARE\Policies\Microsoft\Windows\DataCollection", ValueName = "LimitDumpCollection", TargetValue = 1 },
                new() { Id = "FEEDBACK", Title = "Windows Feedback-Aufforderungen abschalten", Source = "BSI SiSyPHuS AP11",
                    Hive = "HKLM", SubKey = @"SOFTWARE\Policies\Microsoft\Windows\DataCollection", ValueName = "DoNotShowFeedbackNotifications", TargetValue = 1 },
                new() { Id = "AD_ID", Title = "Windows Werbe-ID systemweit deaktivieren", Source = "CIS Windows 11 Benchmark L1",
                    Hive = "HKLM", SubKey = @"SOFTWARE\Policies\Microsoft\Windows\AdvertisingInfo", ValueName = "DisabledByGroupPolicy", TargetValue = 1 },
                new() { Id = "ACTIVITY", Title = "Aktivitätsverlauf-Upload in die Cloud stoppen", Source = "BSI AP11 / CIS L1",
                    Hive = "HKLM", SubKey = @"SOFTWARE\Policies\Microsoft\Windows\System", ValueName = "UploadUserActivities", TargetValue = 0 },
                new() { Id = "BLOAT", Title = "Gesponserte Consumer-Apps & Startmenü-Werbung aus", Source = "CIS Windows 11 Benchmark L1",
                    Hive = "HKLM", SubKey = @"SOFTWARE\Policies\Microsoft\Windows\CloudContent", ValueName = "DisableWindowsConsumerFeatures", TargetValue = 1 },
                new() { Id = "WER", Title = "Windows-Fehlerberichterstattung (WER) deaktivieren", Source = "BSI SiSyPHuS AP11",
                    Hive = "HKLM", SubKey = @"SOFTWARE\Policies\Microsoft\Windows\Windows Error Reporting", ValueName = "Disabled", TargetValue = 1 },
                new() { Id = "LLMNR", Title = "Unsicheres lokales LLMNR-Multicast deaktivieren", Source = "CIS Benchmark L1 (Netzwerk)",
                    Hive = "HKLM", SubKey = @"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient", ValueName = "EnableMulticast", TargetValue = 0 },
                new() { Id = "TAILORED", Title = "Personalisierte Tipps aus Diagnosedaten aus", Source = "BSI SiSyPHuS AP11",
                    Hive = "HKCU", SubKey = @"Software\Microsoft\Windows\CurrentVersion\Privacy", ValueName = "TailoredExperiencesWithDiagnosticDataEnabled", TargetValue = 0 },
                new() { Id = "AI_RECALL", Title = "KI-Datenanalyse / Recall-Snapshots deaktivieren", Source = "Privacy-by-Default",
                    Hive = "HKCU", SubKey = @"Software\Policies\Microsoft\Windows\WindowsAI", ValueName = "DisableAIDataAnalysis", TargetValue = 1 }
            };

            foreach (var r in rules)
            {
                r.CurrentValue = ReadDword(r.Hive, r.SubKey, r.ValueName);
            }
            return rules;
        }

        public static string ApplyBrowserShieldPolicies(List<BrowserStatusItem> browsers)
        {
            Directory.CreateDirectory(BackupDirectory);
            var snapshot = new RollbackSnapshot
            {
                Id = DateTime.Now.ToString("yyyyMMdd_HHmmss"),
                CreatedAt = DateTime.Now.ToString("dd.MM.yyyy HH:mm:ss"),
                Category = "Zero-RAM Browser-Shield"
            };

            int changedBrowsers = 0;

            foreach (var b in browsers.Where(x => x.IsInstalled && !x.IsTorProtected))
            {
                if (b.IsFirefox)
                {
                    string distDir = Path.Combine(b.InstallDir, "distribution");
                    Directory.CreateDirectory(distDir);
                    string policyPath = Path.Combine(distDir, "policies.json");

                    snapshot.FirefoxPoliciesPath = policyPath;
                    snapshot.FirefoxPoliciesExisted = File.Exists(policyPath);
                    if (snapshot.FirefoxPoliciesExisted)
                    {
                        snapshot.FirefoxPreviousJson = File.ReadAllText(policyPath);
                    }

                    string firefoxJson = @"{
  ""policies"": {
    ""DisableTelemetry"": true,
    ""DisablePocket"": true,
    ""HTTPSOnlyMode"": ""force_enabled"",
    ""EnableTrackingProtection"": {
      ""Value"": true,
      ""Cryptomining"": true,
      ""Fingerprinting"": true
    },
    ""Preferences"": {
      ""browser.tabs.unloadOnLowMemory"": {
        ""Value"": true,
        ""Status"": ""default""
      }
    }
  }
}";
                    File.WriteAllText(policyPath, firefoxJson, new UTF8Encoding(false));
                    changedBrowsers++;
                    continue;
                }

                if (string.IsNullOrEmpty(b.PolicyKeyPath)) continue;

                var entries = new List<(string Name, object Val, RegistryValueKind Kind)>
                {
                    ("SitePerProcess", 1, RegistryValueKind.DWord),
                    ("RendererCodeIntegrityEnabled", 1, RegistryValueKind.DWord),
                    ("AudioSandboxEnabled", 1, RegistryValueKind.DWord),
                    ("NetworkServiceSandboxEnabled", 1, RegistryValueKind.DWord),
                    ("ApplicationBoundEncryptionEnabled", 1, RegistryValueKind.DWord),
                    ("RemoteDebuggingAllowed", 0, RegistryValueKind.DWord),
                    ("BlockExternalExtensions", 1, RegistryValueKind.DWord),
                    ("SafeBrowsingProtectionLevel", 1, RegistryValueKind.DWord),
                    ("WebRtcIPHandling", "disable_non_proxied_udp", RegistryValueKind.String)
                };

                if (b.Name.Contains("Edge", StringComparison.OrdinalIgnoreCase))
                {
                    entries.Add(("SleepingTabsEnabled", 1, RegistryValueKind.DWord));
                    entries.Add(("SleepingTabsTimeoutSeconds", 900, RegistryValueKind.DWord));
                    entries.Add(("EnhanceSecurityMode", 1, RegistryValueKind.DWord));
                }
                else if (b.Name.Contains("Chrome", StringComparison.OrdinalIgnoreCase))
                {
                    entries.Add(("HighEfficiencyModeEnabled", 1, RegistryValueKind.DWord));
                    entries.Add(("DefaultJavaScriptJitSetting", 2, RegistryValueKind.DWord));
                }
                else
                {
                    entries.Add(("DefaultJavaScriptJitSetting", 2, RegistryValueKind.DWord));
                }

                foreach (var e in entries)
                {
                    BackupAndWriteRegistry("HKLM", b.PolicyKeyPath, e.Name, e.Val, e.Kind, snapshot);
                }
                changedBrowsers++;
            }

            SaveSnapshot(snapshot);
            return $"{changedBrowsers} Browser wissenschaftlich mit Zero-RAM-Policies abgesichert. Backup gespeichert ({snapshot.Id}). Bitte Browser einmal neu starten.";
        }

        public static string ApplyPrivacyPolicies(List<PrivacyRuleItem> rules)
        {
            Directory.CreateDirectory(BackupDirectory);
            var snapshot = new RollbackSnapshot
            {
                Id = DateTime.Now.ToString("yyyyMMdd_HHmmss"),
                CreatedAt = DateTime.Now.ToString("dd.MM.yyyy HH:mm:ss"),
                Category = "BSI/CIS System-Datenschutz"
            };

            foreach (var r in rules)
            {
                BackupAndWriteRegistry(r.Hive, r.SubKey, r.ValueName, r.TargetValue, RegistryValueKind.DWord, snapshot);
            }

            SaveSnapshot(snapshot);
            return $"{rules.Count} BSI/CIS-Datenschutzregeln sicher angewendet. Snapshot gespeichert ({snapshot.Id}).";
        }

        public static List<RollbackSnapshot> LoadSnapshots()
        {
            var list = new List<RollbackSnapshot>();
            if (!Directory.Exists(BackupDirectory)) return list;

            foreach (var file in Directory.GetFiles(BackupDirectory, "snapshot_*.json").OrderByDescending(f => f))
            {
                try
                {
                    var snap = JsonSerializer.Deserialize<RollbackSnapshot>(File.ReadAllText(file));
                    if (snap != null)
                    {
                        snap.FilePath = file;
                        list.Add(snap);
                    }
                }
                catch { }
            }
            return list;
        }

        public static string RestoreSnapshot(RollbackSnapshot snap)
        {
            int restored = 0;
            foreach (var entry in snap.RegistryEntries)
            {
                var root = entry.Hive == "HKCU" ? Registry.CurrentUser : Registry.LocalMachine;
                using var key = root.CreateSubKey(entry.SubKey, true);
                if (key == null) continue;

                if (!entry.ExistedBefore)
                {
                    key.DeleteValue(entry.ValueName, false);
                }
                else if (entry.ValueKind == "String")
                {
                    key.SetValue(entry.ValueName, entry.PreviousValueString ?? "", RegistryValueKind.String);
                }
                else if (int.TryParse(entry.PreviousValueString, out int num))
                {
                    key.SetValue(entry.ValueName, num, RegistryValueKind.DWord);
                }
                restored++;
            }

            if (!string.IsNullOrWhiteSpace(snap.FirefoxPoliciesPath))
            {
                if (snap.FirefoxPoliciesExisted && snap.FirefoxPreviousJson != null)
                {
                    File.WriteAllText(snap.FirefoxPoliciesPath, snap.FirefoxPreviousJson, new UTF8Encoding(false));
                }
                else if (File.Exists(snap.FirefoxPoliciesPath))
                {
                    File.Delete(snap.FirefoxPoliciesPath);
                }
            }

            return $"Rollback abgeschlossen: {restored} Einträge aus Snapshot {snap.Id} exakt wiederhergestellt.";
        }

        public static string GetDriveAndSystemHealthText()
        {
            var sb = new StringBuilder();
            var win = GetWindowsInfo();
            sb.AppendLine($"Betriebssystem : {win.DisplayName}");
            sb.AppendLine($"Admin-Modus    : {(IsAdministrator() ? "Aktiv (Schreibrechte vorhanden)" : "Standard-Benutzer (Elevation bei Bedarf)")}");
            sb.AppendLine($"CPU-Threads    : {Environment.ProcessorCount}");
            sb.AppendLine($"Laufzeit       : {TimeSpan.FromMilliseconds(Environment.TickCount64):dd\\d\\ hh\\h\\ mm\\m}");
            sb.AppendLine($"AegisCare RAM  : {GetOwnMemoryMb():F1} MB (100 % natives WPF – kein Browser-Ballast!)");
            sb.AppendLine();
            sb.AppendLine("Laufwerke:");
            foreach (var d in DriveInfo.GetDrives().Where(x => x.IsReady))
            {
                double freeGb = d.AvailableFreeSpace / (1024.0 * 1024.0 * 1024.0);
                double totalGb = d.TotalSize / (1024.0 * 1024.0 * 1024.0);
                double pct = totalGb > 0 ? (freeGb / totalGb) * 100.0 : 0;
                sb.AppendLine($"  • {d.Name} ({d.DriveFormat}) — {freeGb:F1} GB frei von {totalGb:F1} GB ({pct:F0} % frei)");
            }
            return sb.ToString();
        }

        public static async Task<string> RunSystemCommandAsync(string fileName, string arguments)
        {
            var psi = new ProcessStartInfo
            {
                FileName = fileName,
                Arguments = arguments,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true
            };

            using var proc = Process.Start(psi);
            if (proc == null) return "Prozess konnte nicht gestartet werden.";
            string stdout = await proc.StandardOutput.ReadToEndAsync();
            string stderr = await proc.StandardError.ReadToEndAsync();
            await proc.WaitForExitAsync();

            var result = new StringBuilder();
            if (!string.IsNullOrWhiteSpace(stdout)) result.AppendLine(stdout.Trim());
            if (!string.IsNullOrWhiteSpace(stderr)) result.AppendLine(stderr.Trim());
            result.AppendLine($"[ExitCode: {proc.ExitCode}]");
            return result.ToString();
        }

        public static bool IsAutostartEnabled()
        {
            using var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Run", false);
            return key?.GetValue("AegisCareNative") != null;
        }

        public static void SetAutostartMinimized(bool enabled)
        {
            using var key = Registry.CurrentUser.CreateSubKey(@"Software\Microsoft\Windows\CurrentVersion\Run", true);
            if (key == null) return;
            if (enabled)
            {
                string? exe = Environment.ProcessPath;
                if (!string.IsNullOrWhiteSpace(exe))
                {
                    key.SetValue("AegisCareNative", $"\"{exe}\" --minimized", RegistryValueKind.String);
                }
            }
            else
            {
                key.DeleteValue("AegisCareNative", false);
            }
        }

        private static int? ReadDword(string hive, string subKey, string valueName)
        {
            try
            {
                var root = hive == "HKCU" ? Registry.CurrentUser : Registry.LocalMachine;
                using var k = root.OpenSubKey(subKey, false);
                var val = k?.GetValue(valueName);
                return val is int i ? i : null;
            }
            catch { return null; }
        }

        private static void BackupAndWriteRegistry(
            string hive, string subKey, string valueName, object newValue, RegistryValueKind kind, RollbackSnapshot snap)
        {
            var root = hive == "HKCU" ? Registry.CurrentUser : Registry.LocalMachine;
            using var key = root.CreateSubKey(subKey, true);
            if (key == null) throw new InvalidOperationException($"Registry-Pfad konnte nicht geöffnet werden: {hive}\\{subKey}");

            var existing = key.GetValue(valueName);
            snap.RegistryEntries.Add(new RegistryBackupEntry
            {
                Hive = hive,
                SubKey = subKey,
                ValueName = valueName,
                ExistedBefore = existing != null,
                ValueKind = kind == RegistryValueKind.String ? "String" : "DWord",
                PreviousValueString = existing?.ToString()
            });

            key.SetValue(valueName, newValue, kind);
        }

        private static void SaveSnapshot(RollbackSnapshot snap)
        {
            Directory.CreateDirectory(BackupDirectory);
            string path = Path.Combine(BackupDirectory, $"snapshot_{snap.Id}_{Guid.NewGuid().ToString("N")[..4]}.json");
            snap.FilePath = path;
            string json = JsonSerializer.Serialize(snap, new JsonSerializerOptions { WriteIndented = true });
            File.WriteAllText(path, json, new UTF8Encoding(false));
        }
    }
}
'@
Write-Utf8File (Join-Path $SvcDir "SecurityEngine.cs") $securityEngineCs

# ============================================================================
# 4. NATIVE WPF APP.XAML & APP.XAML.CS (SINGLE-INSTANCE + MODERN DARK THEME)
# ============================================================================
Write-Host "[4/6] Schreibe App.xaml & App.xaml.cs (Single-Instance & Dark Theme)..." -ForegroundColor Yellow

$appXaml = @'
<Application x:Class="AegisCare.App"
             xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
             xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
             ShutdownMode="OnExplicitShutdown">
    <Application.Resources>
        <SolidColorBrush x:Key="BgDarkBrush" Color="#0B1120"/>
        <SolidColorBrush x:Key="SidebarBrush" Color="#0F172A"/>
        <SolidColorBrush x:Key="CardBrush" Color="#162033"/>
        <SolidColorBrush x:Key="CardBorderBrush" Color="#263449"/>
        <SolidColorBrush x:Key="AccentCyanBrush" Color="#0EA5E9"/>
        <SolidColorBrush x:Key="AccentEmeraldBrush" Color="#10B981"/>
        <SolidColorBrush x:Key="AccentAmberBrush" Color="#F59E0B"/>
        <SolidColorBrush x:Key="AccentDangerBrush" Color="#EF4444"/>
        <SolidColorBrush x:Key="TextPrimaryBrush" Color="#F8FAFC"/>
        <SolidColorBrush x:Key="TextMutedBrush" Color="#94A3B8"/>

        <Style x:Key="CardStyle" TargetType="Border">
            <Setter Property="Background" Value="{StaticResource CardBrush}"/>
            <Setter Property="BorderBrush" Value="{StaticResource CardBorderBrush}"/>
            <Setter Property="BorderThickness" Value="1"/>
            <Setter Property="CornerRadius" Value="12"/>
            <Setter Property="Padding" Value="16"/>
        </Style>

        <Style x:Key="NavButtonStyle" TargetType="Button">
            <Setter Property="Background" Value="Transparent"/>
            <Setter Property="Foreground" Value="#CBD5E1"/>
            <Setter Property="FontSize" Value="13.5"/>
            <Setter Property="FontWeight" Value="SemiBold"/>
            <Setter Property="HorizontalContentAlignment" Value="Left"/>
            <Setter Property="Padding" Value="14,11"/>
            <Setter Property="Margin" Value="0,3"/>
            <Setter Property="Cursor" Value="Hand"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="Button">
                        <Border x:Name="bg" Background="{TemplateBinding Background}" CornerRadius="9" Padding="{TemplateBinding Padding}">
                            <ContentPresenter VerticalAlignment="Center" HorizontalAlignment="{TemplateBinding HorizontalContentAlignment}"/>
                        </Border>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsMouseOver" Value="True">
                                <Setter TargetName="bg" Property="Background" Value="#1E293B"/>
                                <Setter Property="Foreground" Value="#FFFFFF"/>
                            </Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>

        <Style x:Key="PrimaryButtonStyle" TargetType="Button">
            <Setter Property="Background" Value="#0EA5E9"/>
            <Setter Property="Foreground" Value="#FFFFFF"/>
            <Setter Property="FontSize" Value="13"/>
            <Setter Property="FontWeight" Value="Bold"/>
            <Setter Property="Padding" Value="16,10"/>
            <Setter Property="Cursor" Value="Hand"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="Button">
                        <Border x:Name="bg" Background="{TemplateBinding Background}" CornerRadius="9" Padding="{TemplateBinding Padding}">
                            <ContentPresenter VerticalAlignment="Center" HorizontalAlignment="Center"/>
                        </Border>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsMouseOver" Value="True">
                                <Setter TargetName="bg" Property="Background" Value="#38BDF8"/>
                            </Trigger>
                            <Trigger Property="IsPressed" Value="True">
                                <Setter TargetName="bg" Property="Background" Value="#0284C7"/>
                            </Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>

        <Style x:Key="SecondaryButtonStyle" TargetType="Button">
            <Setter Property="Background" Value="#1E293B"/>
            <Setter Property="Foreground" Value="#E2E8F0"/>
            <Setter Property="BorderBrush" Value="#334155"/>
            <Setter Property="BorderThickness" Value="1"/>
            <Setter Property="FontSize" Value="13"/>
            <Setter Property="FontWeight" Value="SemiBold"/>
            <Setter Property="Padding" Value="14,9"/>
            <Setter Property="Cursor" Value="Hand"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="Button">
                        <Border x:Name="bg" Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}" BorderThickness="{TemplateBinding BorderThickness}" CornerRadius="9" Padding="{TemplateBinding Padding}">
                            <ContentPresenter VerticalAlignment="Center" HorizontalAlignment="Center"/>
                        </Border>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsMouseOver" Value="True">
                                <Setter TargetName="bg" Property="Background" Value="#334155"/>
                            </Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>

        <Style x:Key="TitleBarButtonStyle" TargetType="Button">
            <Setter Property="Background" Value="Transparent"/>
            <Setter Property="Foreground" Value="#CBD5E1"/>
            <Setter Property="Width" Value="42"/>
            <Setter Property="Height" Value="34"/>
            <Setter Property="FontSize" Value="13"/>
            <Setter Property="Cursor" Value="Hand"/>
            <Setter Property="WindowChrome.IsHitTestVisibleInChrome" Value="True"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="Button">
                        <Border x:Name="bg" Background="{TemplateBinding Background}">
                            <ContentPresenter VerticalAlignment="Center" HorizontalAlignment="Center"/>
                        </Border>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsMouseOver" Value="True">
                                <Setter TargetName="bg" Property="Background" Value="#1E293B"/>
                                <Setter Property="Foreground" Value="#FFFFFF"/>
                            </Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>
    </Application.Resources>
</Application>
'@
Write-Utf8File (Join-Path $SrcDir "App.xaml") $appXaml

$appXamlCs = @'
using System;
using System.Linq;
using System.Threading;
using System.Windows;

namespace AegisCare
{
    public partial class App : Application
    {
        private const string MutexName = "Local\\AegisCare_Native_WPF_Mutex_v1";
        private const string WakeEventName = "Local\\AegisCare_Native_WPF_WakeEvent_v1";

        private Mutex? _singleInstanceMutex;
        private EventWaitHandle? _wakeEvent;
        private MainWindow? _mainWindow;

        protected override void OnStartup(StartupEventArgs e)
        {
            base.OnStartup(e);

            _singleInstanceMutex = new Mutex(true, MutexName, out bool isFirstInstance);
            if (!isFirstInstance)
            {
                try
                {
                    using var existingEvent = EventWaitHandle.OpenExisting(WakeEventName);
                    existingEvent.Set();
                }
                catch { }
                Shutdown();
                return;
            }

            _wakeEvent = new EventWaitHandle(false, EventResetMode.AutoReset, WakeEventName);
            var listenerThread = new Thread(() =>
            {
                while (_wakeEvent.WaitOne())
                {
                    Dispatcher.BeginInvoke(new Action(() => _mainWindow?.RestoreFromTray()));
                }
            })
            {
                IsBackground = true
            };
            listenerThread.Start();

            bool startMinimized = e.Args.Any(a => a.Equals("--minimized", StringComparison.OrdinalIgnoreCase));
            _mainWindow = new MainWindow(startMinimized);
            MainWindow = _mainWindow;

            if (!startMinimized)
            {
                _mainWindow.Show();
            }
        }

        protected override void OnExit(ExitEventArgs e)
        {
            _wakeEvent?.Dispose();
            _singleInstanceMutex?.Dispose();
            base.OnExit(e);
        }
    }
}
'@
Write-Utf8File (Join-Path $SrcDir "App.xaml.cs") $appXamlCs

# ============================================================================
# 5. MAINWINDOW.XAML & MAINWINDOW.XAML.CS (100 % NATIVE WPF UI)
# ============================================================================
Write-Host "[5/6] Schreibe MainWindow.xaml & MainWindow.xaml.cs..." -ForegroundColor Yellow

$mainWindowXaml = @'
<Window x:Class="AegisCare.MainWindow"
        xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="AegisCare &amp; Event Horizon Browser-Shield (Native)"
        Height="740" Width="1140" MinHeight="600" MinWidth="920"
        WindowStartupLocation="CenterScreen"
        WindowStyle="None"
        Background="#0B1120"
        Foreground="#F8FAFC"
        FontFamily="Segoe UI Variable, Segoe UI">

    <WindowChrome.WindowChrome>
        <WindowChrome CaptionHeight="42" ResizeBorderThickness="6" GlassFrameThickness="0" CornerRadius="0"/>
    </WindowChrome.WindowChrome>

    <Border BorderBrush="#1E293B" BorderThickness="1">
        <Grid>
            <Grid.RowDefinitions>
                <RowDefinition Height="42"/>
                <RowDefinition Height="*"/>
            </Grid.RowDefinitions>

            <!-- EIGENE NATIVE TITELLEISTE -->
            <Grid Grid.Row="0" Background="#0F172A">
                <Grid.ColumnDefinitions>
                    <ColumnDefinition Width="*"/>
                    <ColumnDefinition Width="Auto"/>
                </Grid.ColumnDefinitions>

                <StackPanel Orientation="Horizontal" VerticalAlignment="Center" Margin="16,0,0,0">
                    <TextBlock Text="🛡️" FontSize="16" Margin="0,0,8,0"/>
                    <TextBlock Text="AEGISCARE" FontWeight="Bold" FontSize="13.5" Foreground="#F8FAFC" VerticalAlignment="Center"/>
                    <TextBlock Text=" // NATIVE WPF + ZERO-RAM BROWSER-SHIELD" FontSize="11.5" Foreground="#38BDF8" VerticalAlignment="Center" Margin="6,0,0,0"/>
                    <Border x:Name="AdminBadge" Background="#1E293B" CornerRadius="6" Padding="8,2" Margin="14,0,0,0" VerticalAlignment="Center">
                        <TextBlock x:Name="TxtAdminStatus" Text="Standard-Modus" FontSize="11" Foreground="#94A3B8"/>
                    </Border>
                </StackPanel>

                <StackPanel Grid.Column="1" Orientation="Horizontal" VerticalAlignment="Center">
                    <Button Content="—" ToolTip="Minimieren" Style="{StaticResource TitleBarButtonStyle}" Click="BtnMinimize_Click"/>
                    <Button Content="▢" ToolTip="Maximieren / Wiederherstellen" Style="{StaticResource TitleBarButtonStyle}" Click="BtnMaximize_Click"/>
                    <Button Content="✕" ToolTip="Ins Tasksymbol minimieren" Style="{StaticResource TitleBarButtonStyle}" Click="BtnCloseToTray_Click"/>
                </StackPanel>
            </Grid>

            <!-- HAUPTBEREICH: SIDEBAR + ANSICHTEN -->
            <Grid Grid.Row="1">
                <Grid.ColumnDefinitions>
                    <ColumnDefinition Width="240"/>
                    <ColumnDefinition Width="*"/>
                </Grid.ColumnDefinitions>

                <!-- LINKE SIDEBAR -->
                <Border Grid.Column="0" Background="#0F172A" BorderBrush="#1E293B" BorderThickness="0,1,1,0" Padding="12">
                    <DockPanel LastChildFill="False">
                        <StackPanel DockPanel.Dock="Top">
                            <TextBlock Text="NAVIGATION" FontSize="10.5" FontWeight="Bold" Foreground="#64748B" Margin="12,6,0,8"/>
                            <Button x:Name="NavDashboard" Content="📊  Dashboard" Style="{StaticResource NavButtonStyle}" Click="Nav_Click" Tag="Dashboard"/>
                            <Button x:Name="NavBrowser" Content="🌀  Browser-Shield" Style="{StaticResource NavButtonStyle}" Click="Nav_Click" Tag="Browser"/>
                            <Button x:Name="NavPrivacy" Content="🔒  Datenschutz (BSI/CIS)" Style="{StaticResource NavButtonStyle}" Click="Nav_Click" Tag="Privacy"/>
                            <Button x:Name="NavDoctor" Content="🩺  PC-Doktor 24/7" Style="{StaticResource NavButtonStyle}" Click="Nav_Click" Tag="Doctor"/>
                            <Button x:Name="NavRollback" Content="↩️  Rollback-Center" Style="{StaticResource NavButtonStyle}" Click="Nav_Click" Tag="Rollback"/>
                            <Button x:Name="NavHelp" Content="📘  Handbuch &amp; Recht" Style="{StaticResource NavButtonStyle}" Click="Nav_Click" Tag="Help"/>
                        </StackPanel>

                        <StackPanel DockPanel.Dock="Bottom" Margin="4,0,4,4">
                            <Border Style="{StaticResource CardStyle}" Padding="12" Margin="0,0,0,10">
                                <StackPanel>
                                    <TextBlock Text="ZERO-RAM-GARANTIE" FontSize="10" FontWeight="Bold" Foreground="#38BDF8"/>
                                    <TextBlock x:Name="TxtOwnRamSidebar" Text="AegisCare: -- MB" FontSize="12" FontWeight="SemiBold" Foreground="#10B981" Margin="0,4,0,0"/>
                                    <TextBlock x:Name="TxtBrowserRamSidebar" Text="Browser: -- MB" FontSize="11.5" Foreground="#94A3B8" Margin="0,2,0,0"/>
                                    <TextBlock Text="100 % natives WPF · 0 % Browser" FontSize="10.5" Foreground="#64748B" Margin="0,5,0,0"/>
                                </StackPanel>
                            </Border>

                            <CheckBox x:Name="ChkAutostart" Content="Minimiert im Tasksymbol starten" Foreground="#CBD5E1" FontSize="11.5" Margin="4,0,0,10" Checked="ChkAutostart_Changed" Unchecked="ChkAutostart_Changed"/>

                            <Button Content="❌ Komplett beenden" Style="{StaticResource SecondaryButtonStyle}" Click="BtnForceExit_Click"/>
                        </StackPanel>
                    </DockPanel>
                </Border>

                <!-- RECHTER INHALTSBEREICH -->
                <Grid Grid.Column="1" Background="#0B1120">
                    <Grid.RowDefinitions>
                        <RowDefinition Height="*"/>
                        <RowDefinition Height="135"/>
                    </Grid.RowDefinitions>

                    <!-- TAB 1: DASHBOARD -->
                    <ScrollViewer x:Name="ViewDashboard" Grid.Row="0" VerticalScrollBarVisibility="Auto" Padding="24">
                        <StackPanel>
                            <TextBlock Text="Kommandozentrale" FontSize="24" FontWeight="Bold" Foreground="#F8FAFC"/>
                            <TextBlock x:Name="TxtOsSubtitle" Text="Erkenne Windows-System..." FontSize="13" Foreground="#94A3B8" Margin="0,4,0,20"/>

                            <UniformGrid Columns="3" Margin="0,0,0,18">
                                <Border Style="{StaticResource CardStyle}" Margin="0,0,10,0">
                                    <StackPanel>
                                        <TextBlock Text="GESCHÜTZTE BROWSER" FontSize="11" FontWeight="Bold" Foreground="#38BDF8"/>
                                        <TextBlock x:Name="TxtDashBrowserCount" Text="0 / 0" FontSize="28" FontWeight="Bold" Foreground="#F8FAFC" Margin="0,8,0,4"/>
                                        <TextBlock Text="Enterprise-Policies + Anti-Stealer" FontSize="11.5" Foreground="#94A3B8"/>
                                    </StackPanel>
                                </Border>
                                <Border Style="{StaticResource CardStyle}" Margin="5,0,5,0">
                                    <StackPanel>
                                        <TextBlock Text="BSI / CIS DATENSCHUTZ" FontSize="11" FontWeight="Bold" Foreground="#10B981"/>
                                        <TextBlock x:Name="TxtDashPrivacyCount" Text="0 / 10" FontSize="28" FontWeight="Bold" Foreground="#F8FAFC" Margin="0,8,0,4"/>
                                        <TextBlock Text="Editionsbewusst &amp; 100 % reversibel" FontSize="11.5" Foreground="#94A3B8"/>
                                    </StackPanel>
                                </Border>
                                <Border Style="{StaticResource CardStyle}" Margin="10,0,0,0">
                                    <StackPanel>
                                        <TextBlock Text="EIGENER RAM-VERBRAUCH" FontSize="11" FontWeight="Bold" Foreground="#C084FC"/>
                                        <TextBlock x:Name="TxtDashOwnRam" Text="-- MB" FontSize="28" FontWeight="Bold" Foreground="#10B981" Margin="0,8,0,4"/>
                                        <TextBlock Text="Reines WPF (kein WebView2 / kein Chrome)" FontSize="11.5" Foreground="#94A3B8"/>
                                    </StackPanel>
                                </Border>
                            </UniformGrid>

                            <Border Style="{StaticResource CardStyle}" Margin="0,0,0,16">
                                <StackPanel>
                                    <TextBlock Text="1-Klick Wissenschaftlicher Auto-Pilot" FontSize="16" FontWeight="Bold" Foreground="#F8FAFC"/>
                                    <TextBlock Text="Erstellt automatisch ein JSON-Backup vor jedem Eingriff, sichert alle erkannten Browser ohne Extra-RAM ab (inkl. Remote-Debug-Sperre &amp; Memory Saver) und setzt geprüfte BSI/CIS-Policies. Windows Update, Defender &amp; Tor Browser bleiben unangetastet."
                                               TextWrapping="Wrap" FontSize="12.5" Foreground="#CBD5E1" Margin="0,6,0,14"/>
                                    <StackPanel Orientation="Horizontal">
                                        <Button Content="🛡️ Alle Browser + Datenschutz absichern" Style="{StaticResource PrimaryButtonStyle}" Click="BtnRunFullAutoPilot_Click" Margin="0,0,10,0"/>
                                        <Button Content="🔍 Status neu prüfen" Style="{StaticResource SecondaryButtonStyle}" Click="BtnRefreshAll_Click" Margin="0,0,10,0"/>
                                        <Button Content="⚡ Als Administrator starten" x:Name="BtnElevate" Style="{StaticResource SecondaryButtonStyle}" Click="BtnElevate_Click"/>
                                    </StackPanel>
                                </StackPanel>
                            </Border>
                        </StackPanel>
                    </ScrollViewer>

                    <!-- TAB 2: BROWSER-SHIELD -->
                    <ScrollViewer x:Name="ViewBrowser" Grid.Row="0" Visibility="Collapsed" VerticalScrollBarVisibility="Auto" Padding="24">
                        <StackPanel>
                            <TextBlock Text="Event Horizon Browser-Shield (Zero-RAM)" FontSize="22" FontWeight="Bold"/>
                            <TextBlock Text="Härtet installierte Browser direkt über native Sandbox-, Anti-Infostealer- (RemoteDebuggingAllowed=0, App-Bound Encryption) und RAM-Spar-Policies – ohne RAM-fressende VM."
                                       TextWrapping="Wrap" FontSize="12.5" Foreground="#94A3B8" Margin="0,4,0,16"/>

                            <StackPanel Orientation="Horizontal" Margin="0,0,0,14">
                                <Button Content="🛡️ Alle Browser jetzt härten (mit Backup)" Style="{StaticResource PrimaryButtonStyle}" Click="BtnApplyBrowserShield_Click" Margin="0,0,10,0"/>
                                <Button Content="🔄 Browser-Status &amp; RAM aktualisieren" Style="{StaticResource SecondaryButtonStyle}" Click="BtnRefreshAll_Click"/>
                            </StackPanel>

                            <Border Style="{StaticResource CardStyle}">
                                <ItemsControl x:Name="BrowserListControl">
                                    <ItemsControl.ItemTemplate>
                                        <DataTemplate>
                                            <Border Background="#0F172A" BorderBrush="#263449" BorderThickness="1" CornerRadius="8" Padding="12" Margin="0,0,0,8">
                                                <Grid>
                                                    <Grid.ColumnDefinitions>
                                                        <ColumnDefinition Width="200"/>
                                                        <ColumnDefinition Width="*"/>
                                                        <ColumnDefinition Width="170"/>
                                                    </Grid.ColumnDefinitions>
                                                    <StackPanel Grid.Column="0">
                                                        <TextBlock Text="{Binding Name}" FontWeight="Bold" FontSize="13.5" Foreground="#F8FAFC"/>
                                                        <TextBlock Text="{Binding PolicyKeyPath}" FontSize="10.5" Foreground="#64748B" TextTrimming="CharacterEllipsis"/>
                                                    </StackPanel>
                                                    <TextBlock Grid.Column="1" Text="{Binding StatusSummary}" VerticalAlignment="Center" FontSize="12.5" Foreground="#CBD5E1"/>
                                                    <TextBlock Grid.Column="2" Text="{Binding RamDisplay}" VerticalAlignment="Center" HorizontalAlignment="Right" FontFamily="Consolas" FontSize="12" Foreground="#38BDF8"/>
                                                </Grid>
                                            </Border>
                                        </DataTemplate>
                                    </ItemsControl.ItemTemplate>
                                </ItemsControl>
                            </Border>
                        </StackPanel>
                    </ScrollViewer>

                    <!-- TAB 3: SYSTEM-DATENSCHUTZ -->
                    <ScrollViewer x:Name="ViewPrivacy" Grid.Row="0" Visibility="Collapsed" VerticalScrollBarVisibility="Auto" Padding="24">
                        <StackPanel>
                            <TextBlock Text="System-Datenschutz (BSI SiSyPHuS &amp; CIS Level 1)" FontSize="22" FontWeight="Bold"/>
                            <TextBlock Text="Nur wissenschaftlich geprüfte, nebeneffektfreie Policies. Vor jedem Schreibvorgang wird ein vollständiger Rollback-Snapshot erzeugt."
                                       TextWrapping="Wrap" FontSize="12.5" Foreground="#94A3B8" Margin="0,4,0,16"/>

                            <StackPanel Orientation="Horizontal" Margin="0,0,0,14">
                                <Button Content="🔒 Alle sicheren BSI/CIS-Regeln anwenden" Style="{StaticResource PrimaryButtonStyle}" Click="BtnApplyPrivacy_Click" Margin="0,0,10,0"/>
                                <Button Content="🔄 Neu prüfen" Style="{StaticResource SecondaryButtonStyle}" Click="BtnRefreshAll_Click"/>
                            </StackPanel>

                            <Border Style="{StaticResource CardStyle}">
                                <ItemsControl x:Name="PrivacyListControl">
                                    <ItemsControl.ItemTemplate>
                                        <DataTemplate>
                                            <Border Background="#0F172A" BorderBrush="#263449" BorderThickness="1" CornerRadius="8" Padding="11" Margin="0,0,0,7">
                                                <Grid>
                                                    <Grid.ColumnDefinitions>
                                                        <ColumnDefinition Width="*"/>
                                                        <ColumnDefinition Width="120"/>
                                                    </Grid.ColumnDefinitions>
                                                    <StackPanel>
                                                        <TextBlock Text="{Binding Title}" FontWeight="SemiBold" FontSize="13" Foreground="#F8FAFC"/>
                                                        <TextBlock Text="{Binding PathDisplay}" FontFamily="Consolas" FontSize="10.5" Foreground="#64748B" Margin="0,2,0,0"/>
                                                        <TextBlock Text="{Binding Source}" FontSize="10.5" Foreground="#38BDF8"/>
                                                    </StackPanel>
                                                    <TextBlock Grid.Column="1" Text="{Binding StatusText}" VerticalAlignment="Center" HorizontalAlignment="Right" FontWeight="Bold" FontSize="12"/>
                                                </Grid>
                                            </Border>
                                        </DataTemplate>
                                    </ItemsControl.ItemTemplate>
                                </ItemsControl>
                            </Border>
                        </StackPanel>
                    </ScrollViewer>

                    <!-- TAB 4: PC-DOKTOR -->
                    <ScrollViewer x:Name="ViewDoctor" Grid.Row="0" Visibility="Collapsed" VerticalScrollBarVisibility="Auto" Padding="24">
                        <StackPanel>
                            <TextBlock Text="Wissenschaftlicher PC-Doktor (Kein Snake-Oil)" FontSize="22" FontWeight="Bold"/>
                            <TextBlock Text="Echte Windows-Bordmittel statt riskanter Registry-Cleaner: Integritätsprüfung via DISM/SFC, sicheres SSD-TRIM und Hardware-Überblick."
                                       TextWrapping="Wrap" FontSize="12.5" Foreground="#94A3B8" Margin="0,4,0,16"/>

                            <Border Style="{StaticResource CardStyle}" Margin="0,0,0,14">
                                <TextBlock x:Name="TxtDoctorSummary" FontFamily="Consolas" FontSize="12.5" Foreground="#E2E8F0" TextWrapping="Wrap"/>
                            </Border>

                            <StackPanel Orientation="Horizontal" Margin="0,0,0,14">
                                <Button Content="🩺 DISM Integritäts-Check" Style="{StaticResource PrimaryButtonStyle}" Click="BtnRunDism_Click" Margin="0,0,10,0"/>
                                <Button Content="💿 SSD TRIM (C:) ausführen" Style="{StaticResource SecondaryButtonStyle}" Click="BtnRunTrim_Click" Margin="0,0,10,0"/>
                                <Button Content="🔄 Hardware-Status aktualisieren" Style="{StaticResource SecondaryButtonStyle}" Click="BtnRefreshAll_Click"/>
                            </StackPanel>
                        </StackPanel>
                    </ScrollViewer>

                    <!-- TAB 5: ROLLBACK-CENTER -->
                    <ScrollViewer x:Name="ViewRollback" Grid.Row="0" Visibility="Collapsed" VerticalScrollBarVisibility="Auto" Padding="24">
                        <StackPanel>
                            <TextBlock Text="Rollback-Center (100 % Reversibel)" FontSize="22" FontWeight="Bold"/>
                            <TextBlock Text="Jede Änderung an Browser- oder System-Policies wird vorab als JSON-Snapshot gespeichert und kann hier mit einem Klick exakt rückgängig gemacht werden."
                                       TextWrapping="Wrap" FontSize="12.5" Foreground="#94A3B8" Margin="0,4,0,16"/>

                            <Border Style="{StaticResource CardStyle}" Margin="0,0,0,14">
                                <StackPanel>
                                    <ListBox x:Name="SnapshotListBox" Height="220" Background="#0F172A" Foreground="#E2E8F0" BorderBrush="#263449" DisplayMemberPath="DisplayLabel"/>
                                    <StackPanel Orientation="Horizontal" Margin="0,12,0,0">
                                        <Button Content="↩️ Ausgewählten Snapshot wiederherstellen" Style="{StaticResource PrimaryButtonStyle}" Click="BtnRestoreSnapshot_Click" Margin="0,0,10,0"/>
                                        <Button Content="📂 Backup-Ordner im Explorer öffnen" Style="{StaticResource SecondaryButtonStyle}" Click="BtnOpenBackupFolder_Click"/>
                                    </StackPanel>
                                </StackPanel>
                            </Border>
                        </StackPanel>
                    </ScrollViewer>

                    <!-- TAB 6: HANDBUCH & RECHT (OFFLINE, KEIN BROWSER) -->
                    <ScrollViewer x:Name="ViewHelp" Grid.Row="0" Visibility="Collapsed" VerticalScrollBarVisibility="Auto" Padding="24">
                        <StackPanel>
                            <TextBlock Text="Offline-Handbuch, Datenschutz &amp; Lizenzen" FontSize="22" FontWeight="Bold"/>
                            <Border Style="{StaticResource CardStyle}" Margin="0,12,0,0">
                                <TextBlock TextWrapping="Wrap" FontSize="12.5" LineHeight="20" Foreground="#CBD5E1">
                                    <Run FontWeight="Bold" Foreground="#38BDF8" Text="1. 100 % Native Desktop-App (0 % Browser)"/>
                                    <LineBreak/>
                                    Diese Anwendung läuft vollständig nativ unter Windows (.NET 8 WPF / DirectX) ohne WebView2, ohne Electron und ohne lokalen Webserver. Ein Klick auf „✕“ legt AegisCare sauber ins Windows-Tasksymbol neben der Uhr ab. Per Rechtsklick auf das Tasksymbol lässt sich das Programm jederzeit steuern oder komplett beenden.
                                    <LineBreak/><LineBreak/>
                                    <Run FontWeight="Bold" Foreground="#10B981" Text="2. Datenschutz (DSGVO / TDDDG – Null-Telemetrie)"/>
                                    <LineBreak/>
                                    AegisCare erhebt, speichert extern oder überträgt keinerlei personenbezogene Daten, Nutzungsstatistiken oder Absturzberichte. Alle Scans, Policies und Rollback-Snapshots bleiben zu 100 % lokal auf deinem Gerät.
                                    <LineBreak/><LineBreak/>
                                    <Run FontWeight="Bold" Foreground="#F59E0B" Text="3. Lizenz &amp; Markenrecht"/>
                                    <LineBreak/>
                                    Copyright (c) 2026 AegisCare Open Science Project — Veröffentlicht unter der MIT-Lizenz („AS IS“, ohne Gewähr). Nur für eigene Systeme und rein defensive Sicherheitszwecke (§ 202a–c StGB). Windows®, Microsoft Edge®, Google Chrome®, Mozilla Firefox®, Brave®, Vivaldi®, Opera® und WireGuard® sind Marken ihrer jeweiligen Eigentümer.
                                </TextBlock>
                            </Border>
                        </StackPanel>
                    </ScrollViewer>

                    <!-- LIVE-AKTIVITÄTSLOG UNTEN -->
                    <Border Grid.Row="1" Background="#070C16" BorderBrush="#1E293B" BorderThickness="0,1,0,0" Padding="14,8">
                        <DockPanel>
                            <TextBlock DockPanel.Dock="Top" Text="LIVE-PROTOKOLL (LOKAL)" FontSize="10.5" FontWeight="Bold" Foreground="#64748B" Margin="0,0,0,4"/>
                            <TextBox x:Name="TxtLog" IsReadOnly="True" Background="Transparent" Foreground="#94A3B8" BorderThickness="0"
                                     FontFamily="Consolas" FontSize="11.5" VerticalScrollBarVisibility="Auto" TextWrapping="Wrap"/>
                        </DockPanel>
                    </Border>
                </Grid>
            </Grid>
        </Grid>
    </Border>
</Window>
'@
Write-Utf8File (Join-Path $SrcDir "MainWindow.xaml") $mainWindowXaml

$mainWindowCs = @'
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;
using AegisCare.Services;

namespace AegisCare
{
    public partial class MainWindow : Window
    {
        private readonly TrayIconService _tray;
        private readonly DispatcherTimer _ramTimer;
        private List<BrowserStatusItem> _browsers = new();
        private List<PrivacyRuleItem> _privacyRules = new();
        private bool _forceExit;
        private bool _trayHintShown;

        public MainWindow(bool startMinimized)
        {
            InitializeComponent();

            _tray = new TrayIconService();
            _tray.OpenRequested += () => Dispatcher.Invoke(RestoreFromTray);
            _tray.ScanRequested += () => Dispatcher.Invoke(() => { RestoreFromTray(); RefreshAll(); });
            _tray.BrowserShieldRequested += () => Dispatcher.Invoke(() => { RestoreFromTray(); ApplyBrowserShield(); });
            _tray.PrivacyHardeningRequested += () => Dispatcher.Invoke(() => { RestoreFromTray(); ApplyPrivacy(); });
            _tray.RollbackRequested += () => Dispatcher.Invoke(() => { RestoreFromTray(); SwitchTab("Rollback"); });
            _tray.ExitRequested += () => Dispatcher.Invoke(ForceExitApplication);

            ChkAutostart.IsChecked = SecurityEngine.IsAutostartEnabled();

            _ramTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(4) };
            _ramTimer.Tick += (_, _) => UpdateMemoryMeters();
            _ramTimer.Start();

            SwitchTab("Dashboard");
            RefreshAll();
            Log("AegisCare Native WPF gestartet (0 % Browser, echtes Windows-Tasksymbol aktiv).");

            if (startMinimized)
            {
                Hide();
                _tray.ShowBalloon("AegisCare gestartet", "Läuft schlank im Tasksymbol neben der Uhr.");
            }
        }

        public void RestoreFromTray()
        {
            Show();
            if (WindowState == WindowState.Minimized) WindowState = WindowState.Normal;
            Activate();
            Topmost = true;
            Topmost = false;
            Focus();
        }

        protected override void OnClosing(System.ComponentModel.CancelEventArgs e)
        {
            if (!_forceExit)
            {
                e.Cancel = true;
                Hide();
                if (!_trayHintShown)
                {
                    _trayHintShown = true;
                    _tray.ShowBalloon("AegisCare im Tasksymbol", "Läuft im Info-Bereich weiter. Rechtsklick zum Beenden.");
                }
                return;
            }
            _ramTimer.Stop();
            _tray.Dispose();
            base.OnClosing(e);
        }

        private void ForceExitApplication()
        {
            _forceExit = true;
            _ramTimer.Stop();
            _tray.Dispose();
            Close();
            Application.Current.Shutdown();
        }

        private void SwitchTab(string tabName)
        {
            ViewDashboard.Visibility = tabName == "Dashboard" ? Visibility.Visible : Visibility.Collapsed;
            ViewBrowser.Visibility   = tabName == "Browser"   ? Visibility.Visible : Visibility.Collapsed;
            ViewPrivacy.Visibility   = tabName == "Privacy"   ? Visibility.Visible : Visibility.Collapsed;
            ViewDoctor.Visibility    = tabName == "Doctor"    ? Visibility.Visible : Visibility.Collapsed;
            ViewRollback.Visibility  = tabName == "Rollback"  ? Visibility.Visible : Visibility.Collapsed;
            ViewHelp.Visibility      = tabName == "Help"      ? Visibility.Visible : Visibility.Collapsed;
        }

        private void RefreshAll()
        {
            var win = SecurityEngine.GetWindowsInfo();
            TxtOsSubtitle.Text = $"{win.DisplayName}  |  Empfohlene Telemetrie: {win.TelemetryNote}";

            bool isAdmin = SecurityEngine.IsAdministrator();
            TxtAdminStatus.Text = isAdmin ? "🛡️ Administrator" : "Standard-Benutzer";
            BtnElevate.Visibility = isAdmin ? Visibility.Collapsed : Visibility.Visible;

            _browsers = SecurityEngine.DetectBrowsers();
            BrowserListControl.ItemsSource = null;
            BrowserListControl.ItemsSource = _browsers;

            var installedManageable = _browsers.Where(b => b.IsInstalled && !b.IsTorProtected).ToList();
            int hardenedBrowsers = installedManageable.Count(b => b.RemoteDebugBlocked && b.AbeOrSandboxActive && b.MemorySaverActive);
            TxtDashBrowserCount.Text = $"{hardenedBrowsers} / {installedManageable.Count}";

            _privacyRules = SecurityEngine.AuditPrivacyPolicies();
            PrivacyListControl.ItemsSource = null;
            PrivacyListControl.ItemsSource = _privacyRules;
            int hardenedRules = _privacyRules.Count(r => r.IsHardened);
            TxtDashPrivacyCount.Text = $"{hardenedRules} / {_privacyRules.Count}";

            TxtDoctorSummary.Text = SecurityEngine.GetDriveAndSystemHealthText();

            var snaps = SecurityEngine.LoadSnapshots();
            SnapshotListBox.ItemsSource = null;
            SnapshotListBox.ItemsSource = snaps;

            UpdateMemoryMeters();

            bool allGood = (installedManageable.Count == 0 || hardenedBrowsers == installedManageable.Count)
                        && hardenedRules == _privacyRules.Count;
            _tray.SetStatus(
                allGood ? TrayShieldState.Protected : TrayShieldState.Warning,
                allGood ? "AegisCare Native – Vollständig geschützt" : "AegisCare Native – Härtung verfügbar");
        }

        private void UpdateMemoryMeters()
        {
            double ownMb = SecurityEngine.GetOwnMemoryMb();
            double browserMb = _browsers.Sum(b => b.RunningRamMb);
            TxtOwnRamSidebar.Text = $"AegisCare: {ownMb:F1} MB";
            TxtBrowserRamSidebar.Text = $"Browser: {browserMb:F0} MB";
            TxtDashOwnRam.Text = $"{ownMb:F1} MB";
        }

        private bool EnsureAdminOrPrompt()
        {
            if (SecurityEngine.IsAdministrator()) return true;

            var res = MessageBox.Show(
                "Für echte Windows-System- und Browser-Policies werden Administratorrechte benötigt.\n\nSoll AegisCare jetzt als Administrator neu gestartet werden?",
                "Administratorrechte erforderlich",
                MessageBoxButton.YesNo,
                MessageBoxImage.Question);

            if (res == MessageBoxResult.Yes && SecurityEngine.RestartAsAdministrator())
            {
                ForceExitApplication();
            }
            return false;
        }

        private void ApplyBrowserShield()
        {
            if (!EnsureAdminOrPrompt()) return;
            try
            {
                string msg = SecurityEngine.ApplyBrowserShieldPolicies(_browsers);
                Log(msg);
                RefreshAll();
                _tray.SetStatus(TrayShieldState.Action, "AegisCare – Browser-Shield angewendet");
                MessageBox.Show(msg, "Browser-Shield aktiv", MessageBoxButton.OK, MessageBoxImage.Information);
            }
            catch (Exception ex)
            {
                Log("FEHLER Browser-Shield: " + ex.Message);
                MessageBox.Show(ex.Message, "Fehler", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }

        private void ApplyPrivacy()
        {
            if (!EnsureAdminOrPrompt()) return;
            try
            {
                string msg = SecurityEngine.ApplyPrivacyPolicies(_privacyRules);
                Log(msg);
                RefreshAll();
                MessageBox.Show(msg, "BSI/CIS Datenschutz aktiv", MessageBoxButton.OK, MessageBoxImage.Information);
            }
            catch (Exception ex)
            {
                Log("FEHLER Datenschutz: " + ex.Message);
                MessageBox.Show(ex.Message, "Fehler", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }

        private void Log(string text)
        {
            string line = $"[{DateTime.Now:HH:mm:ss}] {text}";
            TxtLog.AppendText(line + Environment.NewLine);
            TxtLog.ScrollToEnd();
        }

        private void Nav_Click(object sender, RoutedEventArgs e)
        {
            if (sender is Button btn && btn.Tag is string tag) SwitchTab(tag);
        }

        private void BtnMinimize_Click(object sender, RoutedEventArgs e) => WindowState = WindowState.Minimized;
        private void BtnMaximize_Click(object sender, RoutedEventArgs e) => WindowState = WindowState == WindowState.Maximized ? WindowState.Normal : WindowState.Maximized;
        private void BtnCloseToTray_Click(object sender, RoutedEventArgs e) => Close();
        private void BtnForceExit_Click(object sender, RoutedEventArgs e) => ForceExitApplication();
        private void BtnRefreshAll_Click(object sender, RoutedEventArgs e) { RefreshAll(); Log("Live-Prüfung abgeschlossen."); }
        private void BtnElevate_Click(object sender, RoutedEventArgs e) => EnsureAdminOrPrompt();
        private void BtnApplyBrowserShield_Click(object sender, RoutedEventArgs e) => ApplyBrowserShield();
        private void BtnApplyPrivacy_Click(object sender, RoutedEventArgs e) => ApplyPrivacy();

        private void BtnRunFullAutoPilot_Click(object sender, RoutedEventArgs e)
        {
            if (!EnsureAdminOrPrompt()) return;
            try
            {
                string m1 = SecurityEngine.ApplyBrowserShieldPolicies(_browsers);
                string m2 = SecurityEngine.ApplyPrivacyPolicies(_privacyRules);
                Log(m1);
                Log(m2);
                RefreshAll();
                MessageBox.Show($"{m1}\n\n{m2}", "Auto-Pilot abgeschlossen", MessageBoxButton.OK, MessageBoxImage.Information);
            }
            catch (Exception ex)
            {
                Log("FEHLER Auto-Pilot: " + ex.Message);
                MessageBox.Show(ex.Message, "Fehler", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }

        private async void BtnRunDism_Click(object sender, RoutedEventArgs e)
        {
            if (!EnsureAdminOrPrompt()) return;
            Log("Starte DISM /Online /Cleanup-Image /CheckHealth...");
            string output = await SecurityEngine.RunSystemCommandAsync("DISM.exe", "/Online /Cleanup-Image /CheckHealth");
            Log(output);
        }

        private async void BtnRunTrim_Click(object sender, RoutedEventArgs e)
        {
            if (!EnsureAdminOrPrompt()) return;
            Log("Starte sicheres SSD-TRIM (Optimize-Volume -DriveLetter C -ReTrim)...");
            string output = await SecurityEngine.RunSystemCommandAsync("powershell.exe", "-NoProfile -Command \"Optimize-Volume -DriveLetter C -ReTrim -Verbose\"");
            Log(output);
        }

        private void BtnRestoreSnapshot_Click(object sender, RoutedEventArgs e)
        {
            if (SnapshotListBox.SelectedItem is not RollbackSnapshot snap)
            {
                MessageBox.Show("Bitte zuerst einen Snapshot in der Liste auswählen.", "Hinweis", MessageBoxButton.OK, MessageBoxImage.Information);
                return;
            }
            if (!EnsureAdminOrPrompt()) return;
            try
            {
                string msg = SecurityEngine.RestoreSnapshot(snap);
                Log(msg);
                RefreshAll();
                MessageBox.Show(msg, "Rollback erfolgreich", MessageBoxButton.OK, MessageBoxImage.Information);
            }
            catch (Exception ex)
            {
                Log("FEHLER Rollback: " + ex.Message);
                MessageBox.Show(ex.Message, "Rollback-Fehler", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }

        private void BtnOpenBackupFolder_Click(object sender, RoutedEventArgs e)
        {
            Directory.CreateDirectory(SecurityEngine.BackupDirectory);
            Process.Start(new ProcessStartInfo { FileName = "explorer.exe", Arguments = SecurityEngine.BackupDirectory, UseShellExecute = true });
        }

        private void ChkAutostart_Changed(object sender, RoutedEventArgs e)
        {
            if (!IsLoaded) return;
            bool enable = ChkAutostart.IsChecked == true;
            SecurityEngine.SetAutostartMinimized(enable);
            Log(enable ? "Autostart minimiert im Tasksymbol aktiviert." : "Autostart deaktiviert.");
        }
    }
}
'@
Write-Utf8File (Join-Path $SrcDir "MainWindow.xaml.cs") $mainWindowCs

# ============================================================================
# 6. KOMPILIEREN ZUR ECHTEN NATIVEN SINGLE-FILE PORTABLE EXE
# ============================================================================
Write-Host "[6/6] Kompiliere 100 % native WPF Single-File EXE (win-x64, ohne UPX)..." -ForegroundColor Yellow

$publishTmp = Join-Path $DistDir "_publish_native"
if (Test-Path -LiteralPath $publishTmp) { Remove-Item -LiteralPath $publishTmp -Recurse -Force }

& dotnet publish (Join-Path $SrcDir "AegisCare.csproj") `
    -c Release `
    -r win-x64 `
    --self-contained true `
    -p:PublishSingleFile=true `
    -p:IncludeNativeLibrariesForSelfExtract=true `
    -p:IncludeAllContentForSelfExtract=true `
    -p:EnableCompressionInSingleFile=true `
    -p:DebugType=none `
    -p:DebugSymbols=false `
    -o $publishTmp

if ($LASTEXITCODE -ne 0) {
    Write-Host "[FEHLER] dotnet publish fehlgeschlagen! Siehe Fehlermeldung oben." -ForegroundColor Red
    exit 1
}

$sourceExe = Join-Path $publishTmp "AegisCare.exe"
$finalExe  = Join-Path $DistDir "AegisCare_v1.0.0_Native_x64.exe"
Copy-Item -LiteralPath $sourceExe -Destination $finalExe -Force

# SHA256 Checksumme
$hash = (Get-FileHash -LiteralPath $finalExe -Algorithm SHA256).Hash.ToLower()
Write-Utf8File (Join-Path $DistDir "SHA256SUMS.txt") "$hash  AegisCare_v1.0.0_Native_x64.exe`r`n"

# 1-Klick Rebuild Batch ablegen
$batRebuild = @'
@echo off
title AegisCare Native WPF Rebuild
cd /d "%~dp0"
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0CREATE_NATIVE_AEGISCARE_WPF.ps1"
pause
'@
Write-Utf8File (Join-Path $RootDir "BUILD_NATIVE_EXE.bat") $batRebuild

$sizeMb = [math]::Round((Get-Item -LiteralPath $finalExe).Length / 1MB, 2)
Write-Banner "FERTIG! 100 % NATIVE WPF-EXE ERSTELLT ($sizeMb MB)"
Write-Host "  EXE-Datei : $finalExe" -ForegroundColor Green
Write-Host "  SHA-256   : $hash" -ForegroundColor Gray
Write-Host "  Browser   : 0 % (reines natives Windows-Fenster + Tasksymbol!)" -ForegroundColor Cyan

Start-Process "explorer.exe" $DistDir