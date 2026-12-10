<#
.SYNOPSIS
    Tool tim ten tai khoan Gmail / Email tu dien thoai Vivo (qua ADB hoac thu muc sao chep + Windows OCR).
    Chi doc du lieu cuc bo, an toan, khong can thiep he thong, khong thu thap du lieu ra ngoai.
#>
[CmdletBinding()]
param(
    [ValidateSet("Menu", "ADB", "Folder", "CheckADB", "ADBPull")]
    [string]$Mode = "Menu",

    [string]$Path = "",

    [switch]$GmailOnly,

    [switch]$SkipOcr,

    [switch]$IncludeCamera,

    [string]$OutputDir = ""
)

$ErrorActionPreference = "Continue"
try {
    [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
    $OutputEncoding = [System.Text.Encoding]::UTF8
} catch {}

if ([string]::IsNullOrWhiteSpace($OutputDir)) {
    $OutputDir = Join-Path $PSScriptRoot "ket_qua"
}

# --- Cau hinh regex & danh sach loai tru ---
$script:EmailRegex = [regex]::new(
    '(?i)(?<![a-z0-9._%+\-])[a-z0-9](?:[a-z0-9._%+\-]*[a-z0-9])?@[a-z0-9](?:[a-z0-9\-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9\-]*[a-z0-9])?)*\.[a-z]{2,}(?![a-z0-9._%+\-])',
    [System.Text.RegularExpressions.RegexOptions]::Compiled
)
$script:GmailStrictRegex = [regex]::new(
    '(?i)(?<![a-z0-9._%+\-])[a-z0-9](?:[a-z0-9._%+\-]*[a-z0-9])?@(?:gmail|googlemail)\.com(?![a-z0-9._%+\-])',
    [System.Text.RegularExpressions.RegexOptions]::Compiled
)
$script:IgnoredTlds = @("png", "jpg", "jpeg", "gif", "webp", "svg", "bmp", "ico", "css", "js", "xml", "json", "mp3", "mp4", "ttf", "woff", "woff2")
$script:TextExtensions = @(
    ".txt", ".log", ".csv", ".tsv", ".json", ".xml", ".html", ".htm", ".mhtml", ".mht", ".md", ".rtf",
    ".vcf", ".ics", ".eml", ".mbox", ".ini", ".cfg", ".conf", ".yaml", ".yml",
    ".sql", ".bak", ".prop", ".plist", ".url", ".webloc", ".reg"
)
$script:ImageExtensions = @(".png", ".jpg", ".jpeg", ".bmp", ".webp", ".tif", ".tiff", ".gif")
$script:ArchiveExtensions = @(".zip", ".docx", ".xlsx")
$script:SkipBinaryExtensions = @(
    ".mp4", ".mov", ".avi", ".mkv", ".3gp", ".mp3", ".m4a", ".wav", ".flac", ".aac", ".ogg",
    ".apk", ".aab", ".exe", ".dll", ".so", ".sys", ".iso", ".img", ".7z", ".rar", ".tar", ".gz"
)

# --- Bo nho luu ket qua ---
function New-ScanState {
    return [PSCustomObject]@{
        Findings    = @{}   # key: lowercase email -> List of source strings
        Candidates  = [System.Collections.Generic.List[object]]::new()
        Stats       = [PSCustomObject]@{
            TextFilesScanned  = 0
            ImagesOcrScanned  = 0
            ArchivesScanned   = 0
            BinaryFallback    = 0
            AdbSourcesScanned = 0
            Errors            = [System.Collections.Generic.List[string]]::new()
        }
    }
}

function Test-ValidEmailCandidate {
    param([string]$Email)
    if ([string]::IsNullOrWhiteSpace($Email)) { return $false }
    $lower = $Email.ToLowerInvariant().Trim()
    if ($lower.Length -gt 120) { return $false }
    $parts = $lower.Split("@")
    if ($parts.Count -ne 2) { return $false }
    $domain = $parts[1]
    $dotIdx = $domain.LastIndexOf(".")
    if ($dotIdx -lt 1) { return $false }
    $tld = $domain.Substring($dotIdx + 1)
    if ($script:IgnoredTlds -contains $tld) { return $false }
    if ($lower -match '\.\.') { return $false }
    return $true
}

function Add-EmailFinding {
    param(
        $State,
        [string]$Email,
        [string]$Source
    )
    if ([string]::IsNullOrWhiteSpace($Email)) { return }
    $normalizedEmail = $Email.Trim().ToLowerInvariant()
    if ($Source -match 'notification') {
        # Loai bo tien to kenh thong bao cua Gmail Android (nc_1_mail_, ncg_1_account_, account_)
        $normalizedEmail = $normalizedEmail -replace '^(?:nc_\d+_mail_|ncg_\d+_account_|account_)', ''
    }
    if (-not (Test-ValidEmailCandidate -Email $normalizedEmail)) { return }
    $key = $normalizedEmail
    if ($GmailOnly -and ($key -notmatch '@(gmail|googlemail)\.com$')) {
        return
    }
    if (-not $State.Findings.ContainsKey($key)) {
        $State.Findings[$key] = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    }
    $null = $State.Findings[$key].Add($Source)
}

function Add-OcrCandidateLine {
    param(
        $State,
        [string]$LineText,
        [string]$Source
    )
    $clean = ($LineText -replace '\s+', ' ').Trim()
    if ([string]::IsNullOrWhiteSpace($clean)) { return }
    if ($clean.Length -gt 200) {
        $clean = $clean.Substring(0, 200) + "..."
    }
    $State.Candidates.Add([PSCustomObject]@{
        Line   = $clean
        Source = $Source
    })
}

function Extract-EmailsFromText {
    param(
        $State,
        [string]$Text,
        [string]$Source,
        [switch]$IsOcr
    )
    if ([string]::IsNullOrWhiteSpace($Text)) { return }

    $lines = $Text -split "`r?`n"
    foreach ($line in $lines) {
        if ([string]::IsNullOrWhiteSpace($line)) { continue }

        $foundInLine = $false
        $emailMatches = $script:EmailRegex.Matches($line)
        foreach ($m in $emailMatches) {
            Add-EmailFinding -State $State -Email $m.Value -Source $Source
            $foundInLine = $true
        }

        if ($IsOcr) {
            # Thu ghep khoang trang do OCR tach ky tu quanh '@' va '.'
            $normalized = $line -replace '\s*@\s*', '@' -replace '(?i)@\s*g\s*mail\s*\.\s*com', '@gmail.com' -replace '(?i)\s*\.\s*com\b', '.com'
            if ($normalized -ne $line) {
                $normMatches = $script:EmailRegex.Matches($normalized)
                foreach ($m in $normMatches) {
                    Add-EmailFinding -State $State -Email $m.Value -Source ($Source + " [OCR ghep]")
                    $foundInLine = $true
                }
            }

            if (-not $foundInLine -and ($line -match '(?i)(gmail|googlemail|@\s*[a-z0-9])')) {
                Add-OcrCandidateLine -State $State -LineText $line -Source $Source
            }
        }
    }
}

# --- Windows OCR (WinRT) ---
$script:OcrContext = $null

function Initialize-WindowsOcr {
    if ($null -ne $script:OcrContext) {
        return $script:OcrContext.Available
    }

    try {
        Add-Type -AssemblyName System.Runtime.WindowsRuntime -ErrorAction Stop
        $null = [Windows.Storage.Streams.IRandomAccessStream, Windows.Storage.Streams, ContentType=WindowsRuntime]
        $null = [Windows.Graphics.Imaging.BitmapDecoder, Windows.Graphics.Imaging, ContentType=WindowsRuntime]
        $null = [Windows.Graphics.Imaging.SoftwareBitmap, Windows.Graphics.Imaging, ContentType=WindowsRuntime]
        $null = [Windows.Graphics.Imaging.BitmapPixelFormat, Windows.Graphics.Imaging, ContentType=WindowsRuntime]
        $null = [Windows.Graphics.Imaging.BitmapAlphaMode, Windows.Graphics.Imaging, ContentType=WindowsRuntime]
        $null = [Windows.Media.Ocr.OcrEngine, Windows.Media.Ocr, ContentType=WindowsRuntime]
        $null = [Windows.Media.Ocr.OcrResult, Windows.Media.Ocr, ContentType=WindowsRuntime]
        $null = [Windows.Globalization.Language, Windows.Globalization, ContentType=WindowsRuntime]

        $asTaskGeneric = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {
            $_.Name -eq 'AsTask' -and
            $_.GetParameters().Count -eq 1 -and
            $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1'
        })[0]

        $engine = $null
        try {
            $enLang = [Windows.Globalization.Language]::new("en-US")
            if ([Windows.Media.Ocr.OcrEngine]::IsLanguageSupported($enLang)) {
                $engine = [Windows.Media.Ocr.OcrEngine]::TryCreateFromLanguage($enLang)
            }
        } catch {}

        if ($null -eq $engine) {
            $engine = [Windows.Media.Ocr.OcrEngine]::TryCreateFromUserProfileLanguages()
        }

        if ($null -eq $engine) {
            $avail = [Windows.Media.Ocr.OcrEngine]::AvailableRecognizerLanguages
            if ($avail -and $avail.Count -gt 0) {
                $engine = [Windows.Media.Ocr.OcrEngine]::TryCreateFromLanguage($avail[0])
            }
        }

        if ($null -eq $engine) {
            $script:OcrContext = [PSCustomObject]@{ Available = $false; Reason = "Khong co goi ngon ngu Windows OCR nao duoc cai." }
            return $false
        }

        $script:OcrContext = [PSCustomObject]@{
            Available     = $true
            Engine        = $engine
            AsTaskGeneric = $asTaskGeneric
            Language      = $engine.RecognizerLanguage.LanguageTag
        }
        return $true
    }
    catch {
        $script:OcrContext = [PSCustomObject]@{ Available = $false; Reason = $_.Exception.Message }
        return $false
    }
}

function Invoke-AwaitWinRT {
    param($WinRtTask, [Type]$ResultType)
    $asTask = $script:OcrContext.AsTaskGeneric.MakeGenericMethod($ResultType)
    $netTask = $asTask.Invoke($null, @($WinRtTask))
    $netTask.Wait(-1) | Out-Null
    return $netTask.Result
}

function Invoke-WindowsOcrOnImage {
    param([string]$ImagePath)

    if (-not (Initialize-WindowsOcr)) {
        return $null
    }

    $fs = $null
    $stream = $null
    $decoder = $null
    $rawBitmap = $null
    $bitmap = $null

    try {
        $fs = [System.IO.File]::OpenRead($ImagePath)
        $stream = [System.IO.WindowsRuntimeStreamExtensions]::AsRandomAccessStream($fs)
        $decoder = Invoke-AwaitWinRT ([Windows.Graphics.Imaging.BitmapDecoder]::CreateAsync($stream)) ([Windows.Graphics.Imaging.BitmapDecoder])
        $rawBitmap = Invoke-AwaitWinRT ($decoder.GetSoftwareBitmapAsync()) ([Windows.Graphics.Imaging.SoftwareBitmap])

        if ($rawBitmap.BitmapPixelFormat -ne [Windows.Graphics.Imaging.BitmapPixelFormat]::Bgra8 -or
            $rawBitmap.BitmapAlphaMode -ne [Windows.Graphics.Imaging.BitmapAlphaMode]::Premultiplied) {
            $bitmap = [Windows.Graphics.Imaging.SoftwareBitmap]::Convert(
                $rawBitmap,
                [Windows.Graphics.Imaging.BitmapPixelFormat]::Bgra8,
                [Windows.Graphics.Imaging.BitmapAlphaMode]::Premultiplied
            )
        } else {
            $bitmap = $rawBitmap
        }

        $ocrResult = Invoke-AwaitWinRT ($script:OcrContext.Engine.RecognizeAsync($bitmap)) ([Windows.Media.Ocr.OcrResult])
        if ($null -eq $ocrResult) { return "" }

        $lines = foreach ($line in $ocrResult.Lines) { $line.Text }
        return ($lines -join "`n")
    }
    finally {
        if ($null -ne $bitmap -and ($bitmap -ne $rawBitmap)) { $bitmap.Dispose() }
        if ($null -ne $rawBitmap) { $rawBitmap.Dispose() }
        if ($null -ne $stream) { $stream.Dispose() }
        if ($null -ne $fs) { $fs.Dispose() }
    }
}

# --- Quet file van ban / archive / thu muc (Che do 2) ---
function Read-FileTextSmart {
    param([string]$FilePath)
    $bytes = [System.IO.File]::ReadAllBytes($FilePath)
    if ($bytes.Length -eq 0) { return "" }

    # Phat hien BOM UTF-16 / UTF-8
    if ($bytes.Length -ge 2 -and $bytes[0] -eq 0xFF -and $bytes[1] -eq 0xFE) {
        return [System.Text.Encoding]::Unicode.GetString($bytes, 2, $bytes.Length - 2)
    }
    if ($bytes.Length -ge 2 -and $bytes[0] -eq 0xFE -and $bytes[1] -eq 0xFF) {
        return [System.Text.Encoding]::BigEndianUnicode.GetString($bytes, 2, $bytes.Length - 2)
    }
    if ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) {
        return [System.Text.Encoding]::UTF8.GetString($bytes, 3, $bytes.Length - 3)
    }
    return [System.Text.Encoding]::UTF8.GetString($bytes)
}

function Scan-ArchiveFile {
    param($State, [string]$ArchivePath, [string]$RelPath)
    try {
        Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction SilentlyContinue
        $zip = [System.IO.Compression.ZipFile]::OpenRead($ArchivePath)
        try {
            $State.Stats.ArchivesScanned++
            foreach ($entry in $zip.Entries) {
                if ($entry.Length -le 0 -or $entry.Length -gt 5MB) { continue }
                $ext = [System.IO.Path]::GetExtension($entry.Name).ToLowerInvariant()
                if (($script:TextExtensions -contains $ext) -or $entry.FullName -match '(?i)\.(xml|txt|vcf|csv|json|html|rels)$') {
                    $s = $entry.Open()
                    $sr = New-Object System.IO.StreamReader($s, [System.Text.Encoding]::UTF8, $true)
                    try {
                        $content = $sr.ReadToEnd()
                        # Neu la XML cua docx/xlsx thi bo tag de ghep lai chuoi sach hon
                        if ($ext -eq ".xml") {
                            $content = $content -replace '<[^>]+>', ' '
                        }
                        Extract-EmailsFromText -State $State -Text $content -Source "$RelPath -> $($entry.FullName)"
                    } finally {
                        $sr.Dispose()
                        $s.Dispose()
                    }
                }
            }
        } finally {
            $zip.Dispose()
        }
    } catch {
        $State.Stats.Errors.Add("Archive error ($RelPath): $($_.Exception.Message)")
    }
}

function Select-FolderDialog {
    try {
        Add-Type -AssemblyName System.Windows.Forms -ErrorAction Stop
        $dlg = New-Object System.Windows.Forms.FolderBrowserDialog
        $dlg.Description = "Chon thu muc chua du lieu da chep tu dien thoai Vivo (VD: Download, Screenshots, VivoBackup)"
        $dlg.ShowNewFolderButton = $false
        $res = $dlg.ShowDialog()
        if ($res -eq [System.Windows.Forms.DialogResult]::OK) {
            return $dlg.SelectedPath
        }
    } catch {}
    return $null
}

function Invoke-FolderGmailScan {
    param(
        $State,
        [string]$TargetFolder
    )

    if ([string]::IsNullOrWhiteSpace($TargetFolder)) {
        Write-Host ""
        Write-Host "Nhap duong dan thu muc can quet (hoac nhan Enter de mo hop thoai chon thu muc):" -ForegroundColor Cyan
        $inputPath = Read-Host "Duong dan"
        if ([string]::IsNullOrWhiteSpace($inputPath)) {
            $TargetFolder = Select-FolderDialog
        } else {
            $TargetFolder = $inputPath.Trim().Trim('"')
        }
    } else {
        $TargetFolder = $TargetFolder.Trim().Trim('"')
    }

    if ([string]::IsNullOrWhiteSpace($TargetFolder) -or -not (Test-Path -LiteralPath $TargetFolder -PathType Container)) {
        Write-Host "[!] Thu muc khong ton tai hoac ban da huy chon thu muc." -ForegroundColor Red
        return $false
    }

    Write-Host ""
    Write-Host "Dang liet ke file trong: $TargetFolder ..." -ForegroundColor Cyan
    $allFiles = @(Get-ChildItem -LiteralPath $TargetFolder -Recurse -File -ErrorAction SilentlyContinue)
    $total = $allFiles.Count
    Write-Host "Tim thay $total file. Bat dau quet..." -ForegroundColor Cyan

    if (-not $SkipOcr) {
        if (Initialize-WindowsOcr) {
            Write-Host "Windows OCR san sang (Ngon ngu: $($script:OcrContext.Language))." -ForegroundColor DarkGreen
        } else {
            Write-Host "[!] Khong khoi tao duoc Windows OCR: $($script:OcrContext.Reason)" -ForegroundColor Yellow
            Write-Host "    Tool van se tiep tuc quet cac file van ban/danh ba." -ForegroundColor Yellow
        }
    }

    $rootFull = (Resolve-Path -LiteralPath $TargetFolder).Path.TrimEnd('\')
    $idx = 0

    foreach ($file in $allFiles) {
        $idx++
        if ($idx % 25 -eq 0 -or $idx -eq $total) {
            $pct = if ($total -gt 0) { [int](($idx / $total) * 100) } else { 100 }
            try {
                Write-Progress -Activity "Dang quet thu muc tim Gmail" -Status "$idx / $total file ($pct%)" -PercentComplete $pct -ErrorAction Stop
            } catch {
                if ($idx % 100 -eq 0 -or $idx -eq $total) {
                    Write-Host ("  ... Tien do: {0}/{1} file ({2}%)" -f $idx, $total, $pct) -ForegroundColor DarkGray
                }
            }
        }

        $ext = $file.Extension.ToLowerInvariant()
        $rel = $file.FullName
        if ($rel.StartsWith($rootFull, [System.StringComparison]::OrdinalIgnoreCase)) {
            $rel = $rel.Substring($rootFull.Length).TrimStart('\')
        }
        if ([string]::IsNullOrWhiteSpace($rel)) { $rel = $file.Name }

        if ($script:TextExtensions -contains $ext) {
            if ($file.Length -le 20MB) {
                try {
                    $State.Stats.TextFilesScanned++
                    $content = Read-FileTextSmart -FilePath $file.FullName
                    Extract-EmailsFromText -State $State -Text $content -Source "File: $rel"
                } catch {
                    $State.Stats.Errors.Add("Doc file loi ($rel): $($_.Exception.Message)")
                }
            }
            continue
        }

        if ($script:ArchiveExtensions -contains $ext) {
            if ($file.Length -le 50MB) {
                Scan-ArchiveFile -State $State -ArchivePath $file.FullName -RelPath "Archive: $rel"
            }
            continue
        }

        if ($script:ImageExtensions -contains $ext) {
            if (-not $SkipOcr -and $script:OcrContext -and $script:OcrContext.Available) {
                if ($file.Length -gt 0 -and $file.Length -le 25MB) {
                    try {
                        $State.Stats.ImagesOcrScanned++
                        $ocrText = Invoke-WindowsOcrOnImage -ImagePath $file.FullName
                        if (-not [string]::IsNullOrWhiteSpace($ocrText)) {
                            Extract-EmailsFromText -State $State -Text $ocrText -Source "OCR Anh: $rel" -IsOcr
                        }
                    } catch {
                        $State.Stats.Errors.Add("OCR loi ($rel): $($_.Exception.Message)")
                    }
                }
            }
            continue
        }

        # Fallback cho file khong ro duoi hoac file du lieu (pdf, db, sqlite, khong duoi...) <= 10MB:
        # Chi bat chuoi @gmail.com / @googlemail.com de tranh nhieu tu file nhi phan.
        if (($script:SkipBinaryExtensions -notcontains $ext) -and $file.Length -gt 0 -and $file.Length -le 10MB) {
            try {
                $State.Stats.BinaryFallback++
                $bytes = [System.IO.File]::ReadAllBytes($file.FullName)
                $ascii = [System.Text.Encoding]::ASCII.GetString($bytes)
                $gMatches = $script:GmailStrictRegex.Matches($ascii)
                foreach ($m in $gMatches) {
                    Add-EmailFinding -State $State -Email $m.Value -Source "Du lieu tho: $rel"
                }
            } catch {}
        }
    }

    try {
        Write-Progress -Activity "Dang quet thu muc tim Gmail" -Completed -ErrorAction Stop
    } catch {}
    return $true
}

# --- Quet qua cap USB ADB (Che do 1) ---
function Find-AdbExecutable {
    $candidates = @(
        (Join-Path $PSScriptRoot "platform-tools\adb.exe"),
        (Join-Path $PSScriptRoot "adb.exe")
    )
    foreach ($c in $candidates) {
        if (Test-Path -LiteralPath $c -PathType Leaf) {
            return $c
        }
    }

    $cmd = Get-Command adb -ErrorAction SilentlyContinue
    if ($cmd -and (Test-Path -LiteralPath $cmd.Source -PathType Leaf)) {
        return $cmd.Source
    }

    $sdkCandidates = @(
        (Join-Path $env:LOCALAPPDATA "Android\Sdk\platform-tools\adb.exe"),
        "C:\platform-tools\adb.exe",
        "D:\platform-tools\adb.exe"
    )
    foreach ($c in $sdkCandidates) {
        if (-not [string]::IsNullOrWhiteSpace($c) -and (Test-Path -LiteralPath $c -PathType Leaf)) {
            return $c
        }
    }

    return $null
}

function Show-AdbSetupHelp {
    Write-Host ""
    Write-Host "=== CHUA TIM THAY ADB (Android Platform-Tools) ===" -ForegroundColor Yellow
    Write-Host "De dung che do quet qua cap USB (ADB), ban can:" -ForegroundColor White
    Write-Host "1. Tai 'SDK Platform-Tools for Windows' tu trang chinh thuc cua Google:" -ForegroundColor Gray
    Write-Host "   https://developer.android.com/tools/releases/platform-tools" -ForegroundColor Cyan
    Write-Host "2. Giai nen thu muc 'platform-tools' vao ben trong:" -ForegroundColor Gray
    Write-Host "   $PSScriptRoot\platform-tools\adb.exe" -ForegroundColor Cyan
    Write-Host "3. Tren dien thoai Vivo:" -ForegroundColor Gray
    Write-Host "   - Vao Cai dat -> Gioi thieu dien thoai -> cham 7 lan vao 'So phien ban' (Build number)" -ForegroundColor Gray
    Write-Host "   - Vao Cai dat he thong -> Tuy chon nha phat trien -> bat 'Go loi USB' (USB debugging)" -ForegroundColor Gray
    Write-Host "   - Cam cap USB vao PC va bam 'Cho phep' tren man hinh Vivo." -ForegroundColor Gray
    Write-Host ""
    Write-Host "Neu khong bat duoc Go loi USB, ban co the dung Che do 2 (Truyen tep + OCR anh)." -ForegroundColor Green
}

function Invoke-AdbCommand {
    param(
        [string]$AdbPath,
        [string]$Serial,
        [string[]]$Arguments
    )
    $allArgs = @()
    if (-not [string]::IsNullOrWhiteSpace($Serial)) {
        $allArgs += @("-s", $Serial)
    }
    foreach ($a in $Arguments) {
        # PowerShell 5.1 strips literal '"' when passing args to native .exe unless escaped as '\"'
        $allArgs += $a.Replace('"', '\"')
    }
    $output = & $AdbPath @allArgs 2>&1
    return (($output | ForEach-Object { "$_" }) -join "`n")
}

function Get-AdbDeviceStates {
    param([string]$AdbPath)
    $null = & $AdbPath start-server 2>&1
    $devOut = & $AdbPath devices 2>$null
    $result = @()
    foreach ($raw in $devOut) {
        $line = "$raw".Trim()
        if ([string]::IsNullOrWhiteSpace($line)) { continue }
        if ($line -match '^List of devices' -or $line -match '^\*') { continue }
        if ($line -match '^(\S+)\s+(\S+)$') {
            $result += [PSCustomObject]@{
                Serial = $Matches[1]
                Status = $Matches[2]
            }
        }
    }
    return $result
}

function Connect-AdbDevice {
    $adb = Find-AdbExecutable
    if ($null -eq $adb) {
        Show-AdbSetupHelp
        return $null
    }

    Write-Host ""
    Write-Host "Dang dung ADB tai: $adb" -ForegroundColor DarkGreen

    $devices = @(Get-AdbDeviceStates -AdbPath $adb)
    if ($devices.Count -eq 0) {
        Write-Host "[!] Khong phat hien dien thoai nao qua ADB." -ForegroundColor Red
        Write-Host "    Kiem tra lai cap USB va chac chan da bat 'Go loi USB' tren Vivo." -ForegroundColor Yellow
        return $null
    }

    $readyDevices = @($devices | Where-Object { $_.Status -eq "device" } | ForEach-Object { $_.Serial })

    if ($readyDevices.Count -eq 0) {
        $pending = @($devices | Where-Object { $_.Status -in @("authorizing", "unauthorized") })
        if ($pending.Count -gt 0) {
            Write-Host "[!] Thiet bi $($pending[0].Serial) dang o trang thai '$($pending[0].Status)'." -ForegroundColor Yellow
            Write-Host "    Tool dang cho toi da 15 giay de Vivo hoan tat xac nhan..." -ForegroundColor Cyan
            Write-Host "    -> Hay mo khoa man hinh Vivo va bam 'Cho phep' neu thay hop thoai Go loi USB!" -ForegroundColor Yellow
            for ($w = 1; $w -le 15; $w++) {
                Start-Sleep -Seconds 1
                $devices = @(Get-AdbDeviceStates -AdbPath $adb)
                $readyDevices = @($devices | Where-Object { $_.Status -eq "device" } | ForEach-Object { $_.Serial })
                if ($readyDevices.Count -gt 0) {
                    Write-Host ""
                    break
                }
                Write-Host "." -NoNewline -ForegroundColor DarkGray
            }
            Write-Host ""
        }
    }

    if ($readyDevices.Count -eq 0) {
        foreach ($d in $devices) {
            Write-Host "[!] Thiet bi $($d.Serial) van dang o trang thai: $($d.Status)" -ForegroundColor Red
        }
        Write-Host ""
        Write-Host "Cach khac phuc nhanh tren Vivo:" -ForegroundColor Cyan
        Write-Host "  1. Keo thanh thong bao tren Vivo xuong -> chon che do USB la 'Truyen tep (File Transfer)'." -ForegroundColor Gray
        Write-Host "  2. Vao 'Tuy chon nha phat trien' -> bam 'Thu hoi uy quyen go loi USB' (Revoke USB debugging authorizations)." -ForegroundColor Gray
        Write-Host "  3. Tat roi bat lai 'Go loi USB', rut cap cam lai va bam 'Cho phep' tren man hinh Vivo." -ForegroundColor Gray
        Write-Host "  4. Hoac dung Che do [2] (chep thu muc tu Vivo sang PC de quet + OCR anh)." -ForegroundColor Green
        return $null
    }

    $targetSerial = $readyDevices[0]
    if ($readyDevices.Count -gt 1) {
        Write-Host "Phat hien nhieu thiet bi ADB, dang chon: $targetSerial" -ForegroundColor Cyan
    } else {
        Write-Host "Da ket noi thiet bi Vivo/Android: $targetSerial" -ForegroundColor Green
    }

    return [PSCustomObject]@{
        AdbPath = $adb
        Serial  = $targetSerial
    }
}

function Invoke-AdbGmailScan {
    param(
        $State,
        $Connection = $null
    )

    if ($null -eq $Connection) {
        $Connection = Connect-AdbDevice
    }
    if ($null -eq $Connection) {
        return $false
    }

    $adb = $Connection.AdbPath
    $targetSerial = $Connection.Serial

    $queries = @(
        @{ Name = "ADB: dumpsys account"; Args = @("shell", "dumpsys", "account") },
        @{ Name = "ADB: dumpsys backup"; Args = @("shell", "dumpsys", "backup") },
        @{ Name = "ADB: dumpsys autofill"; Args = @("shell", "dumpsys", "autofill") },
        @{ Name = "ADB: Thong bao he thong (notification)"; Args = @("shell", "dumpsys", "notification", "--noredact") },
        @{ Name = "ADB: Danh ba (raw_contacts)"; Args = @("shell", "content", "query", "--uri", "content://com.android.contacts/raw_contacts") },
        @{ Name = "ADB: Danh ba (data/email)"; Args = @("shell", "content", "query", "--uri", "content://com.android.contacts/data") },
        @{ Name = "ADB: Tin nhan SMS"; Args = @("shell", "content", "query", "--uri", "content://sms") },
        @{ Name = "ADB: Lich (Calendar events)"; Args = @("shell", "content", "query", "--uri", "content://com.android.calendar/events") },
        @{ Name = "ADB: Lich su tai ve (Downloads)"; Args = @("shell", "content", "query", "--uri", "content://downloads/my_downloads") },
        @{ Name = "ADB: Tu dien ban phim (User dictionary)"; Args = @("shell", "content", "query", "--uri", "content://user_dictionary/words") },
        @{ Name = "ADB: Settings (secure)"; Args = @("shell", "settings", "list", "secure") },
        @{ Name = "ADB: Settings (global)"; Args = @("shell", "settings", "list", "global") },
        @{ Name = "ADB: Settings (system)"; Args = @("shell", "settings", "list", "system") }
    )

    foreach ($q in $queries) {
        Write-Host "  -> Dang truy van $($q.Name)..." -ForegroundColor Cyan
        $State.Stats.AdbSourcesScanned++
        try {
            $res = Invoke-AdbCommand -AdbPath $adb -Serial $targetSerial -Arguments $q.Args
            Extract-EmailsFromText -State $State -Text $res -Source $q.Name
        } catch {
            $State.Stats.Errors.Add("$($q.Name): $($_.Exception.Message)")
        }
    }

    Write-Host "  -> Dang ra soat sau file van ban/danh ba/luu trang trong /sdcard..." -ForegroundColor Cyan
    $State.Stats.AdbSourcesScanned++
    try {
        $shellCmd = 'find /sdcard \( -path "/sdcard/Android/data" -o -path "/sdcard/Android/obb" \) -prune -o -type f \( -iname "*.txt" -o -iname "*.vcf" -o -iname "*.csv" -o -iname "*.json" -o -iname "*.html" -o -iname "*.htm" -o -iname "*.mhtml" -o -iname "*.mht" -o -iname "*.xml" -o -iname "*.log" -o -iname "*.eml" -o -iname "*.ics" -o -iname "*.ini" -o -iname "*.conf" -o -iname "*.bak" \) -size -4096k -print 2>/dev/null | while IFS= read -r f; do echo "===FILE:$f==="; grep -Ei "@" "$f" 2>/dev/null; done'
        $sdRes = Invoke-AdbCommand -AdbPath $adb -Serial $targetSerial -Arguments @("shell", $shellCmd)
        $currentFile = "/sdcard"
        foreach ($line in ($sdRes -split "`r?`n")) {
            if ($line -match '^===FILE:(.+)===$') {
                $currentFile = $Matches[1]
            } elseif (-not [string]::IsNullOrWhiteSpace($line)) {
                Extract-EmailsFromText -State $State -Text $line -Source "ADB File: $currentFile"
            }
        }
    } catch {
        $State.Stats.Errors.Add("ADB /sdcard scan: $($_.Exception.Message)")
    }

    return $true
}

function Invoke-AdbPullAndOcrScan {
    param(
        $State,
        [switch]$AllowPrompt
    )

    $conn = Connect-AdbDevice
    if ($null -eq $conn) {
        return $false
    }

    $scanCamera = [bool]$IncludeCamera
    if (-not $scanCamera -and $AllowPrompt) {
        Write-Host ""
        $ans = Read-Host "Co keo them anh trong DCIM/Camera (anh chup thuong) de quet OCR khong? (y/N)"
        if ($ans -match '^(y|yes|co)$') {
            $scanCamera = $true
        }
    }

    # Chay quet ADB truc tiep truoc (account, sms, calendar, user_dictionary, sdcard text)
    $null = Invoke-AdbGmailScan -State $State -Connection $conn

    $adb = $conn.AdbPath
    $serial = $conn.Serial
    $stamp = Get-Date -Format "yyyyMMdd_HHmmss"
    $pullRoot = Join-Path $PSScriptRoot "vivo_pulled\$stamp"
    New-Item -ItemType Directory -Path $pullRoot -Force | Out-Null

    Write-Host ""
    Write-Host "Dang tim toan bo anh, tai lieu, PDF, file nen trong /sdcard de keo ve PC quet OCR..." -ForegroundColor Cyan

    $pruneClause = '-path "/sdcard/Android/data" -o -path "/sdcard/Android/obb"'
    if (-not $scanCamera) {
        $pruneClause += ' -o -path "/sdcard/DCIM/Camera"'
    }
    $findCmd = 'find /sdcard \( ' + $pruneClause + ' \) -prune -o -type f \( -iname "*.png" -o -iname "*.jpg" -o -iname "*.jpeg" -o -iname "*.webp" -o -iname "*.bmp" -o -iname "*.pdf" -o -iname "*.doc*" -o -iname "*.xls*" -o -iname "*.zip" -o -iname "*.vcf" -o -iname "*.txt" -o -iname "*.csv" -o -iname "*.html" -o -iname "*.mhtml" -o -iname "*.mht" -o -iname "*.json" -o -iname "*.db" -o -iname "*.sqlite" \) -size -20480k -print 2>/dev/null'
    $fileListRaw = Invoke-AdbCommand -AdbPath $adb -Serial $serial -Arguments @("shell", $findCmd)
    $remoteFiles = @($fileListRaw -split "`r?`n" | ForEach-Object { $_.Trim() } | Where-Object { $_ -match '^/sdcard/' } | Select-Object -Unique)

    if ($remoteFiles.Count -eq 0) {
        Write-Host "[!] Khong tim thay them anh chup man hinh hay tai lieu nao trong cac thu muc pho bien tren /sdcard." -ForegroundColor Yellow
        return $true
    }

    Write-Host "Tim thay $($remoteFiles.Count) file (anh/tai lieu/backup). Dang keo ve PC..." -ForegroundColor Cyan
    $pulledCount = 0
    for ($i = 0; $i -lt $remoteFiles.Count; $i++) {
        $rf = $remoteFiles[$i]
        $relLocal = ($rf -replace '^/sdcard/', '') -replace '/', '\'
        $localTarget = Join-Path $pullRoot $relLocal
        $localParent = Split-Path -Path $localTarget -Parent
        if (-not (Test-Path -LiteralPath $localParent)) {
            New-Item -ItemType Directory -Path $localParent -Force | Out-Null
        }
        $null = & $adb -s $serial pull $rf $localTarget 2>$null
        if (Test-Path -LiteralPath $localTarget -PathType Leaf) {
            $pulledCount++
        }
        if ((($i + 1) % 25 -eq 0) -or (($i + 1) -eq $remoteFiles.Count)) {
            Write-Host ("  ... Da keo {0}/{1} file" -f ($i + 1), $remoteFiles.Count) -ForegroundColor DarkGray
        }
    }

    Write-Host "Da keo xong $pulledCount file ve: $pullRoot" -ForegroundColor Green
    Write-Host "Bat dau quet noi dung & Windows OCR..." -ForegroundColor Cyan
    $null = Invoke-FolderGmailScan -State $State -TargetFolder $pullRoot
    return $true
}

# --- Hien thi & Xuat bao cao ---
function Export-AndShowResults {
    param($State, [string]$ScanLabel)

    $allKeys = @($State.Findings.Keys | Sort-Object)
    $gmailKeys = @($allKeys | Where-Object { $_ -match '@(gmail|googlemail)\.com$' })
    $otherKeys = @($allKeys | Where-Object { $_ -notmatch '@(gmail|googlemail)\.com$' })

    Write-Host ""
    Write-Host "============================================================" -ForegroundColor DarkCyan
    Write-Host "                 KET QUA TIM TAI KHOAN GMAIL                " -ForegroundColor White
    Write-Host "============================================================" -ForegroundColor DarkCyan
    Write-Host "Che do       : $ScanLabel" -ForegroundColor Gray
    Write-Host "Thong ke     : Van ban=$($State.Stats.TextFilesScanned) | OCR Anh=$($State.Stats.ImagesOcrScanned) | Archive=$($State.Stats.ArchivesScanned) | Tho=$($State.Stats.BinaryFallback) | ADB=$($State.Stats.AdbSourcesScanned)" -ForegroundColor Gray
    Write-Host ""

    if ($gmailKeys.Count -gt 0) {
        Write-Host "[1] TAI KHOAN GMAIL TIM THAY ($($gmailKeys.Count)):" -ForegroundColor Green
        foreach ($g in $gmailKeys) {
            $sources = @($State.Findings[$g] | Sort-Object)
            Write-Host ("  * {0}  (xuat hien o {1} nguon)" -f $g, $sources.Count) -ForegroundColor Green
            foreach ($s in ($sources | Select-Object -First 5)) {
                Write-Host "      - $s" -ForegroundColor DarkGray
            }
            if ($sources.Count -gt 5) {
                Write-Host ("      - ... va {0} nguon khac (xem trong file bao cao)" -f ($sources.Count - 5)) -ForegroundColor DarkGray
            }
        }
    } else {
        Write-Host "[1] Khong tim thay dia chi @gmail.com ro rang nao." -ForegroundColor Yellow
    }

    if ($State.Candidates.Count -gt 0) {
        Write-Host ""
        Write-Host "[2] DONG NGHI NGO CO CHU 'GMAIL' TU OCR (CAN MAT THUONG KIEM TRA) ($($State.Candidates.Count)):" -ForegroundColor Yellow
        foreach ($c in ($State.Candidates | Select-Object -First 30)) {
            Write-Host ("  ? {0}" -f $c.Line) -ForegroundColor Yellow
            Write-Host ("      -> Nguon: {0}" -f $c.Source) -ForegroundColor DarkGray
        }
        if ($State.Candidates.Count -gt 30) {
            Write-Host ("  ... con {0} dong nua trong file bao cao." -f ($State.Candidates.Count - 30)) -ForegroundColor DarkGray
        }
    }

    if (-not $GmailOnly -and $otherKeys.Count -gt 0) {
        Write-Host ""
        Write-Host "[3] EMAIL KHAC TIM THAY ($($otherKeys.Count)) (co the la email khoi phuc):" -ForegroundColor Cyan
        foreach ($o in $otherKeys) {
            $sources = @($State.Findings[$o] | Sort-Object)
            Write-Host ("  - {0}  ({1} nguon)" -f $o, $sources.Count) -ForegroundColor Cyan
        }
    }

    # Xuat file TXT & CSV
    if (-not (Test-Path -LiteralPath $OutputDir)) {
        New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null
    }
    $stamp = Get-Date -Format "yyyyMMdd_HHmmss"
    $txtPath = Join-Path $OutputDir "ket_qua_tim_gmail_$stamp.txt"
    $csvPath = Join-Path $OutputDir "ket_qua_tim_gmail_$stamp.csv"

    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine("KET QUA TIM TAI KHOAN GMAIL ($ScanLabel)")
    [void]$sb.AppendLine("Thoi gian: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')")
    [void]$sb.AppendLine("Thong ke: Text=$($State.Stats.TextFilesScanned), OCR=$($State.Stats.ImagesOcrScanned), Archive=$($State.Stats.ArchivesScanned), Tho=$($State.Stats.BinaryFallback), ADB=$($State.Stats.AdbSourcesScanned)")
    [void]$sb.AppendLine("")
    [void]$sb.AppendLine("=== [1] GMAIL TIM THAY ($($gmailKeys.Count)) ===")
    foreach ($g in $gmailKeys) {
        $sources = @($State.Findings[$g] | Sort-Object)
        [void]$sb.AppendLine("* $g ($($sources.Count) nguon)")
        foreach ($s in $sources) {
            [void]$sb.AppendLine("    - $s")
        }
    }
    [void]$sb.AppendLine("")
    [void]$sb.AppendLine("=== [2] DONG NGHI NGO TU OCR ($($State.Candidates.Count)) ===")
    foreach ($c in $State.Candidates) {
        [void]$sb.AppendLine("? $($c.Line)  [Nguon: $($c.Source)]")
    }
    if (-not $GmailOnly) {
        [void]$sb.AppendLine("")
        [void]$sb.AppendLine("=== [3] EMAIL KHAC ($($otherKeys.Count)) ===")
        foreach ($o in $otherKeys) {
            $sources = @($State.Findings[$o] | Sort-Object)
            [void]$sb.AppendLine("- $o ($($sources.Count) nguon)")
            foreach ($s in $sources) {
                [void]$sb.AppendLine("    - $s")
            }
        }
    }
    if ($State.Stats.Errors.Count -gt 0) {
        [void]$sb.AppendLine("")
        [void]$sb.AppendLine("=== GHI CHU LOI DOC FILE ($($State.Stats.Errors.Count)) ===")
        foreach ($e in $State.Stats.Errors) {
            [void]$sb.AppendLine("! $e")
        }
    }

    $utf8Bom = New-Object System.Text.UTF8Encoding($true)
    [System.IO.File]::WriteAllText($txtPath, $sb.ToString(), $utf8Bom)

    $csvRows = New-Object System.Collections.Generic.List[object]
    foreach ($g in $gmailKeys) {
        $sources = @($State.Findings[$g] | Sort-Object)
        $csvRows.Add([PSCustomObject]@{
            Loai          = "Gmail"
            Email         = $g
            SoLanXuatHien = $sources.Count
            NguonChiTiet  = ($sources -join " | ")
        })
    }
    foreach ($o in $otherKeys) {
        $sources = @($State.Findings[$o] | Sort-Object)
        $csvRows.Add([PSCustomObject]@{
            Loai          = "EmailKhac"
            Email         = $o
            SoLanXuatHien = $sources.Count
            NguonChiTiet  = ($sources -join " | ")
        })
    }
    foreach ($c in $State.Candidates) {
        $csvRows.Add([PSCustomObject]@{
            Loai          = "OCR_NghiNgo"
            Email         = $c.Line
            SoLanXuatHien = 1
            NguonChiTiet  = $c.Source
        })
    }

    if ($csvRows.Count -gt 0) {
        $csvText = ($csvRows | ConvertTo-Csv -NoTypeInformation) -join "`r`n"
        [System.IO.File]::WriteAllText($csvPath, $csvText, $utf8Bom)
    }

    Write-Host ""
    Write-Host "Da luu bao cao chi tiet tai:" -ForegroundColor Green
    Write-Host "  - $txtPath" -ForegroundColor White
    if ($csvRows.Count -gt 0) {
        Write-Host "  - $csvPath" -ForegroundColor White
    }
}

# --- Entry point ---
if ($Mode -eq "CheckADB") {
    $adb = Find-AdbExecutable
    if ($adb) {
        Write-Host "ADB san sang: $adb" -ForegroundColor Green
        & $adb devices
    } else {
        Show-AdbSetupHelp
    }
    exit 0
}

if ($Mode -eq "ADB") {
    $state = New-ScanState
    $ok = Invoke-AdbGmailScan -State $state
    if ($ok) {
        Export-AndShowResults -State $state -ScanLabel "USB ADB"
    }
    exit 0
}

if ($Mode -eq "ADBPull") {
    $state = New-ScanState
    $ok = Invoke-AdbPullAndOcrScan -State $state
    if ($ok) {
        Export-AndShowResults -State $state -ScanLabel "USB ADB + Keo anh OCR"
    }
    exit 0
}

if ($Mode -eq "Folder") {
    $state = New-ScanState
    $ok = Invoke-FolderGmailScan -State $state -TargetFolder $Path
    if ($ok) {
        Export-AndShowResults -State $state -ScanLabel "Thu muc + Windows OCR"
    }
    exit 0
}

# Interactive Menu
while ($true) {
    Write-Host ""
    Write-Host "============================================================" -ForegroundColor Cyan
    Write-Host "       TOOL TIM TEN TAI KHOAN GMAIL TU DIEN THOAI      " -ForegroundColor White
    Write-Host "  (Chi doc du lieu an toan, offline, khong can thiep may)   " -ForegroundColor DarkGray
    Write-Host "============================================================" -ForegroundColor Cyan
    Write-Host "  [1] Quet nhanh qua cap USB ADB (Account, SMS, Lich, file chu)"
    Write-Host "  [2] Quet thu muc chep tu Vivo sang PC + OCR anh chup man hinh"
    Write-Host "  [3] Kiem tra trang thai ADB & ket noi cap USB"
    Write-Host "  [4] Quet TOAN DIEN qua ADB (gom ca keo anh chup man hinh + Download de OCR)"
    Write-Host "  [0] Thoat"
    Write-Host ""
    $choice = Read-Host "Chon che do (0-4)"

    switch ($choice) {
        "1" {
            $state = New-ScanState
            $ok = Invoke-AdbGmailScan -State $state
            if ($ok) {
                Export-AndShowResults -State $state -ScanLabel "USB ADB"
            }
        }
        "2" {
            $state = New-ScanState
            $ok = Invoke-FolderGmailScan -State $state -TargetFolder ""
            if ($ok) {
                Export-AndShowResults -State $state -ScanLabel "Thu muc + Windows OCR"
            }
        }
        "3" {
            $adb = Find-AdbExecutable
            if ($adb) {
                Write-Host "Tim thay ADB: $adb" -ForegroundColor Green
                $null = & $adb start-server 2>&1
                & $adb devices
            } else {
                Show-AdbSetupHelp
            }
        }
        "4" {
            $state = New-ScanState
            $ok = Invoke-AdbPullAndOcrScan -State $state -AllowPrompt
            if ($ok) {
                Export-AndShowResults -State $state -ScanLabel "USB ADB + Keo anh OCR"
            }
        }
        "0" {
            exit 0
        }
        default {
            Write-Host "Lua chon khong hop le." -ForegroundColor Yellow
        }
    }
}
