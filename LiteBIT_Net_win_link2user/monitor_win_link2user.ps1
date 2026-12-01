param(
    [string]$DataDir = (Join-Path $env:LOCALAPPDATA 'SrunAutoLogin'),
    [switch]$Once,
    [switch]$LibraryOnly
)
$ErrorActionPreference = 'Stop'
$LogPath = Join-Path $DataDir 'srun-auto-login.log'

function Write-MonitorLog([string]$Message) {
    if (Test-Path -LiteralPath $LogPath) {
        if ((Get-Item -LiteralPath $LogPath).Length -gt 1MB) {
            $Oldest = $LogPath + '.2'
            if (Test-Path -LiteralPath $Oldest) { Remove-Item -LiteralPath $Oldest -Force }
            $Previous = $LogPath + '.1'
            if (Test-Path -LiteralPath $Previous) { Move-Item -LiteralPath $Previous -Destination $Oldest -Force }
            Move-Item -LiteralPath $LogPath -Destination $Previous -Force
        }
    }
    $Line = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss') + ' ' + $Message
    Add-Content -LiteralPath $LogPath -Value $Line -Encoding UTF8
    if ($Once) { Write-Host $Line }
}

function ConvertFrom-PortalJson([string]$Body) {
    $Body = $Body.Trim()
    if (-not $Body.StartsWith('{')) {
        if ($Body -notmatch '(?s)^[^(]*\((.*)\)\s*;?$') { throw '服务器返回的不是有效 JSON/JSONP。 / The server response is not valid JSON/JSONP.' }
        $Body = $Matches[1]
    }
    return ($Body | ConvertFrom-Json)
}

function Get-PortalNetworkType { return [SrunUserNetwork] }
function Get-PortalAdapters {
    $Network = Get-PortalNetworkType
    return $Network::GetAdapters()
}

function Get-PortalAdapter {
    $Adapters = @(Get-PortalAdapters)
    if ($script:PortalAdapter) {
        $Current = @($Adapters | Where-Object {
            $_.Id -eq $script:PortalAdapter.Id -and $_.Address -eq $script:PortalAdapter.Address -and $_.Index -eq $script:PortalAdapter.Index
        })
        if ($Current.Count) { return $Current[0] }
        $script:PortalAdapter = $null
    }
    if (-not $Adapters.Count) { throw '未找到可用的校园网物理网卡。 / No usable physical network adapter was found.' }
    return $Adapters[0]
}

function Get-PortalNetworkKey {
    $Network = Get-PortalNetworkType
    return $Network::NetworkKey($script:Config.server, (Get-PortalAdapter))
}

function Get-SavedNetworkAcID([string]$Key) {
    if ($script:DisableNetworkCache -or $Key -cnotmatch '\A[a-f0-9]{64}\z') { return $null }
    try {
        $Path = Join-Path $DataDir 'ac-id-cache.json'
        if (-not (Test-Path -LiteralPath $Path) -or (Get-Item -LiteralPath $Path).Length -gt 32768) { return $null }
        $Cache = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json
        $Property = $Cache.PSObject.Properties[$Key]
        if ($Property) { return (ConvertTo-PortalAcID ([string]$Property.Value)) }
    } catch {}
    return $null
}

function Set-PortalNetworkKey {
    $Key = Get-PortalNetworkKey
    $script:Config | Add-Member -MemberType NoteProperty -Name ac_id_network_key -Value $Key -Force
}

function Save-NetworkAcID {
    if ($script:DisableNetworkCache) { return }
    try {
        $ID = ConvertTo-PortalAcID ([string]$script:Config.ac_id)
        if (-not $ID -or -not (Test-Path -LiteralPath $DataDir -PathType Container)) { return }
        $Key = Get-PortalNetworkKey
        $Cache = [ordered]@{}
        $Path = Join-Path $DataDir 'ac-id-cache.json'
        if ((Test-Path -LiteralPath $Path) -and (Get-Item -LiteralPath $Path).Length -le 32768) {
            $Previous = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json
            foreach ($Property in @($Previous.PSObject.Properties | Select-Object -Last 63)) {
                $Value = ConvertTo-PortalAcID ([string]$Property.Value)
                if ($Property.Name -cmatch '\A[a-f0-9]{64}\z' -and $Value) { $Cache[$Property.Name] = $Value }
            }
        }
        $Cache[$Key] = $ID
        $TempPath = Join-Path $DataDir ('ac-id-cache-' + [Guid]::NewGuid().ToString('N') + '.tmp')
        try {
            $Cache | ConvertTo-Json -Compress | Set-Content -LiteralPath $TempPath -Encoding UTF8
            Move-Item -LiteralPath $TempPath -Destination $Path -Force
        } finally {
            if ($TempPath -and (Test-Path -LiteralPath $TempPath)) { Remove-Item -LiteralPath $TempPath -Force }
        }
    } catch {} # A cache write failure must not turn a successful login into failure.
}

function Invoke-PortalRequest(
    [string]$Path,
    [System.Collections.IDictionary]$Parameters,
    [ValidateRange(1, 8000)][int]$TimeoutMilliseconds = 8000
) {
    $Pairs = New-Object 'System.Collections.Generic.List[string]'
    foreach ($Key in $Parameters.Keys) {
        $Pairs.Add([Uri]::EscapeDataString([string]$Key) + '=' + [Uri]::EscapeDataString([string]$Parameters[$Key]))
    }
    $Stamp = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
    $Pairs.Add('callback=jQuery_srun_' + $Stamp + '_' + [Guid]::NewGuid().ToString('N'))
    $Pairs.Add('_=' + $Stamp)
    $Url = $script:Config.server.TrimEnd('/') + $Path + '?' + ($Pairs -join '&')
    $Network = Get-PortalNetworkType
    $Adapters = if ($Path -eq '/cgi-bin/rad_user_info' -and -not $script:PortalAdapter) { @(Get-PortalAdapters) } else { @((Get-PortalAdapter)) }
    if (-not $Adapters.Count) { throw '未找到可用的校园网物理网卡。 / No usable physical network adapter was found.' }
    $Budget = [Diagnostics.Stopwatch]::StartNew()
    foreach ($Adapter in $Adapters) {
        try {
            $Remaining = $TimeoutMilliseconds - [int]$Budget.ElapsedMilliseconds
            if ($Remaining -le 0) { throw [TimeoutException]::new() }
            if ($Adapters.Count -gt 1) { $Remaining = [Math]::Min($Remaining, 2500) }
            $Page = $Network::Get($Url, $Adapter, $Remaining, 'LiteBIT_Net/PhysicalPortal', ($script:Config.server + '/srun_portal_pc?ac_id=' + $script:Config.ac_id + '&theme=bit'), $true)
            if ($Page.Status -ne 200) { throw [IO.IOException]::new('Unexpected portal HTTP status.') }
            $Result = ConvertFrom-PortalJson $Page.Body
            if ($Path -eq '/cgi-bin/rad_user_info' -and $Result.error -notin @('ok','not_online','not_online_error')) {
                throw [IO.IOException]::new('Unrecognized portal status response.')
            }
            $script:PortalAdapter = $Adapter
            return $Result
        } catch {
            if ($Path -ne '/cgi-bin/rad_user_info' -or $Adapters.Count -eq 1) { throw }
        }
    }
    throw [IO.IOException]::new('The campus portal was not reachable through a physical network adapter.')
}

# Copyright (c) 2026 LiteBIT_Net contributors
# SPDX-License-Identifier: GPL-3.0-only
# Read-only discovery. Never send account, password or cookies to probe sites.
function ConvertTo-PortalAcID([string]$Value) {
    $Number = 0
    if ($Value -cmatch '\A[1-9][0-9]{0,9}\z' -and [int]::TryParse($Value, [ref]$Number)) { return [string]$Number }
    return $null
}

function Test-AcIDPortalUri([uri]$Uri) {
    $Server = [uri]$script:Config.server
    return ($Uri -and $Uri.IsAbsoluteUri -and -not $Uri.UserInfo -and
        $Uri.Scheme -eq $Server.Scheme -and $Uri.Authority -eq $Server.Authority -and
        $Uri.AbsolutePath -match '\A/(?:srun_portal_(?:pc|phone|success)|index_[0-9]+\.html)?\z')
}

function Get-AcIDFromUri([uri]$Uri) {
    $Values = New-Object 'System.Collections.Generic.List[string]'
    if (Test-AcIDPortalUri $Uri) {
        foreach ($Pair in $Uri.Query.TrimStart('?').Split('&')) {
            $Parts = $Pair.Split('=', 2)
            if ($Parts.Count -eq 2 -and [uri]::UnescapeDataString($Parts[0]) -ceq 'ac_id') {
                $Value = ConvertTo-PortalAcID ([uri]::UnescapeDataString($Parts[1]))
                if (-not $Value) { return [pscustomobject]@{State='Conflict'; Value=$null} }
                if (-not $Values.Contains($Value)) { $Values.Add($Value) }
            }
        }
    }
    if ($Values.Count -gt 1) { return [pscustomobject]@{State='Conflict'; Value=$null} }
    if ($Values.Count -eq 1) { return [pscustomobject]@{State='Detected'; Value=$Values[0]} }
    return [pscustomobject]@{State='Unknown'; Value=$null}
}

function Invoke-AcIDProbe([uri]$Uri, [int]$TimeoutMilliseconds) {
    $Network = Get-PortalNetworkType
    return $Network::Get($Uri.AbsoluteUri, (Get-PortalAdapter), $TimeoutMilliseconds, 'LiteBIT_Net/AcIDDiscovery', '', $false)
}

function Get-AcIDPageRedirects([string]$Body) {
    # Parse only literal redirects; do not run scripts or follow ordinary links.
    $Pattern = '(?is)(?:(?:window\.)?location(?:\.href)?\s*=\s*|(?:window\.)?location\.(?:replace|assign)\s*\(\s*)["''](?<url>[^"''<>]{1,2048})["'']'
    foreach ($Match in [regex]::Matches($Body, $Pattern)) {
        [Net.WebUtility]::HtmlDecode($Match.Groups['url'].Value.Replace('\/', '/'))
    }
    foreach ($Meta in [regex]::Matches($Body, '(?is)<meta\b[^>]{0,2048}>')) {
        if ($Meta.Value -notmatch '(?i)http-equiv\s*=\s*["'']refresh["'']') { continue }
        $Content = [regex]::Match($Meta.Value, '(?is)\bcontent\s*=\s*["''](?<value>[^"'']*)["'']')
        $Target = [regex]::Match($Content.Groups['value'].Value, '(?i)(?:^|;)\s*url\s*=\s*(?<url>.+)\z')
        if ($Target.Success) { [Net.WebUtility]::HtmlDecode($Target.Groups['url'].Value.Trim()) }
    }
}

function Find-PortalAcID {
    $IDs = New-Object 'System.Collections.Generic.List[string]'
    $Conflict = $false
    $Budget = [Diagnostics.Stopwatch]::StartNew()
    # Start without ac_id: let the portal select the value for this client/connection.
    $PortalEntry = $script:Config.server.TrimEnd('/') + '/'
    foreach ($Probe in @($PortalEntry)) {
        $Uri = [uri]$Probe
        for ($Hop = 0; $Hop -lt 4; $Hop++) {
            if ($Budget.ElapsedMilliseconds -ge 6000) { break }
            try {
                $Candidate = Get-AcIDFromUri $Uri
                if ($Candidate.State -eq 'Conflict') { $Conflict = $true; break }
                if ($Candidate.State -eq 'Detected') { $IDs.Add($Candidate.Value); break }
                $Timeout = [Math]::Min(2000, 6000 - [int]$Budget.ElapsedMilliseconds)
                if ($Timeout -lt 1) { break }
                $Page = Invoke-AcIDProbe $Uri $Timeout
                $Targets = @()
                if ($Page.Status -in @(301,302,303,307,308) -and $Page.Location) { $Targets += $Page.Location }
                if ($Page.Status -eq 200) {
                    $Targets += @(Get-AcIDPageRedirects $Page.Body)
                    if (Test-AcIDPortalUri $Uri) {
                        foreach ($InputTag in [regex]::Matches($Page.Body, '(?is)<input\b[^>]{0,2048}>')) {
                            $Attributes = @{}
                            foreach ($Attribute in [regex]::Matches($InputTag.Value, '(?is)\b(?<name>name|id|value)\s*=\s*["''](?<value>[^"'']*)["'']')) {
                                $Attributes[$Attribute.Groups['name'].Value.ToLowerInvariant()] = $Attribute.Groups['value'].Value
                            }
                            if ($Attributes.name -eq 'ac_id' -or $Attributes.id -eq 'ac_id') {
                                $ID = ConvertTo-PortalAcID $Attributes.value
                                if ($ID) { $IDs.Add($ID) } else { $Conflict = $true }
                            }
                        }
                    }
                }
                $NextUris = @()
                foreach ($Target in $Targets) {
                    $Next = [uri]::new($Uri, [Net.WebUtility]::HtmlDecode([string]$Target))
                    if (Test-AcIDPortalUri $Next) { $NextUris += $Next.AbsoluteUri }
                }
                $NextUris = @($NextUris | Select-Object -Unique)
                if ($NextUris.Count -gt 1) { $Conflict = $true; break }
                if ($NextUris.Count -eq 0) { break }
                $Uri = [uri]$NextUris[0]
            } catch { break } # Do not print URLs or response bodies.
        }
        if ($Probe -eq $PortalEntry) {
            $PortalIDs = @($IDs | Select-Object -Unique)
            if ($Conflict -or $PortalIDs.Count -gt 1) { return [pscustomobject]@{State='Conflict'; Value=$null} }
            if ($PortalIDs.Count -eq 1) { return [pscustomobject]@{State='Detected'; Value=$PortalIDs[0]} }
        }
    }
    $UniqueIDs = @($IDs | Select-Object -Unique)
    if ($Conflict -or $UniqueIDs.Count -gt 1) { return [pscustomobject]@{State='Conflict'; Value=$null} }
    if ($UniqueIDs.Count -eq 1) { return [pscustomobject]@{State='Detected'; Value=$UniqueIDs[0]} }
    return [pscustomobject]@{State='Unknown'; Value=$null}
}


function Set-SetupPortalAcID {
    $script:AcIDFallbackPending = $false
    $Detection = Find-PortalAcID
    if ($Detection.State -eq 'Detected') {
        $script:Config.ac_id = $Detection.Value
        $script:Config.ac_id_mode = 'auto'
        Set-PortalNetworkKey
        return
    }
    $Saved = Get-SavedNetworkAcID (Get-PortalNetworkKey)
    if ($Saved) {
        $script:Config.ac_id = $Saved
        $script:Config.ac_id_mode = 'auto'
        Set-PortalNetworkKey
        return
    }
    # Authentication candidates are deferred until the existing verification flow authorizes them.
    $script:Config.ac_id = '1'
    $script:Config.ac_id_mode = 'candidate'
    Set-PortalNetworkKey
    $script:AcIDFallbackPending = $true
}

function Resolve-PortalAcID {
    $Key = Get-PortalNetworkKey
    if ($script:Config.ac_id_mode -in @('manual','candidate') -and
        (-not $script:Config.ac_id_network_key -or $script:Config.ac_id_network_key -eq $Key)) {
        return [bool](ConvertTo-PortalAcID ([string]$script:Config.ac_id))
    }
    $Detection = Find-PortalAcID
    if ($Detection.State -eq 'Detected') {
        $script:Config.ac_id = $Detection.Value
        $script:Config.ac_id_mode = 'auto'
        Set-PortalNetworkKey
        return $true
    }
    $Saved = Get-SavedNetworkAcID $Key
    if ($Saved) { $script:Config.ac_id = $Saved; Set-PortalNetworkKey; return $true }
    if ($Detection.State -eq 'Conflict') { return $false }
    if (-not $script:Config.ac_id_network_key -or $script:Config.ac_id_network_key -eq $Key) {
        return [bool](ConvertTo-PortalAcID ([string]$script:Config.ac_id))
    }
    return $false
}

function Get-PortalLoginChallenge([string]$IP) {
    # A challenge is bound to its request IP. Refresh it before switching IP.
    for ($Attempt = 0; $Attempt -lt 2; $Attempt++) {
        $Challenge = Invoke-PortalRequest '/cgi-bin/get_challenge' @{username=$script:Config.username; ip=$IP}
        if ($Challenge.error -ne 'ok' -or -not $Challenge.challenge) { return $null }
        $ReportedIP = [string]$Challenge.client_ip
        if (-not $ReportedIP -or $ReportedIP -ceq $IP) {
            return [pscustomobject]@{Response=$Challenge; IP=$IP}
        }
        [Net.IPAddress]$ParsedIP = $null
        if ($Attempt -ne 0 -or
            $ReportedIP -cnotmatch '\A[0-9]{1,3}(?:\.[0-9]{1,3}){3}\z' -or
            -not [Net.IPAddress]::TryParse($ReportedIP, [ref]$ParsedIP) -or
            $ParsedIP.ToString() -cne $ReportedIP -or
            $ParsedIP.Equals([Net.IPAddress]::Any)) { return $null }
        $IP = $ReportedIP
    }
}

function Get-PortalRouteIP {
    return (Get-PortalAdapter).Address
}

function Get-VerificationTimeMilliseconds {
    return ([Diagnostics.Stopwatch]::GetTimestamp() * 1000.0 / [Diagnostics.Stopwatch]::Frequency)
}

function Get-SafeVerificationStatusCode([string]$Code) {
    # Never echo arbitrary response text: even an error field may contain credentials.
    if ($Code -in @('ok', 'not_online', 'not_online_error', 'password_error', 'user_not_exist', 'ip_already_online_error', 'logout_error')) { return $Code }
    if ($Code -cmatch '\AE[0-9]{3,6}\z') { return $Code }
    if (-not $Code) { return 'missing_status' }
    return 'unknown_status'
}

function Wait-NewCredentialConfirmation {
    $Started = Get-VerificationTimeMilliseconds
    $Codes = New-Object 'System.Collections.Generic.List[string]'
    # Query immediately, then at one-second intervals, within a five-second budget.
    for ($Attempt = 0; $Attempt -lt 5; $Attempt++) {
        $Elapsed = (Get-VerificationTimeMilliseconds) - $Started
        $Delay = [int][Math]::Ceiling(($Attempt * 1000) - $Elapsed)
        if ($Delay -gt 0) { Start-Sleep -Milliseconds $Delay }
        $Remaining = [int][Math]::Floor(5000 - ((Get-VerificationTimeMilliseconds) - $Started))
        if ($Remaining -le 0) { break }
        try {
            $Verified = Invoke-PortalRequest '/cgi-bin/rad_user_info' @{} -TimeoutMilliseconds $Remaining
            if (((Get-VerificationTimeMilliseconds) - $Started) -ge 5000) {
                $Code = 'request_timeout'
            } elseif ($Verified.error -eq 'ok') {
                if ([string]$Verified.user_name -ceq [string]$script:Config.username) {
                    Write-MonitorLog ('LOGIN_OK 自动登录已核实成功 / Automatic login verified; IP=' + $Verified.online_ip)
                    return 'Verified'
                }
                $Code = if ($Verified.user_name) { 'account_mismatch' } else { 'account_missing' }
            } else {
                $Code = Get-SafeVerificationStatusCode ([string]$Verified.error)
            }
        } catch {
            if ($_.Exception -is [TimeoutException] -or
                ($_.Exception -is [Net.WebException] -and $_.Exception.Status -eq [Net.WebExceptionStatus]::Timeout)) {
                $Code = 'request_timeout'
            } elseif ($_.Exception -is [Net.WebException] -and $_.Exception.Response -is [Net.HttpWebResponse]) {
                $Code = 'http_' + [int]$_.Exception.Response.StatusCode
            } else { $Code = 'request_failed' }
        }
        if (-not $Codes.Contains($Code)) { $Codes.Add($Code) }
    }
    $Remaining = [int][Math]::Floor(5000 - ((Get-VerificationTimeMilliseconds) - $Started))
    if ($Remaining -gt 0) { Start-Sleep -Milliseconds $Remaining }
    if ($Codes.Count -eq 0) { $Codes.Add('request_timeout') }
    Write-MonitorLog 'VERIFY_UNKNOWN 验证结果未知。 / Verification result unknown.'
    Write-MonitorLog ('VERIFY_STATUS 状态码 / Status code: ' + ($Codes -join ', '))
    return 'Unknown'
}

function Invoke-SelectedAcIDLogin([switch]$RequireUsername) {
    $script:CredentialConfirmationUnknown = $false
    $script:StopAcIDCandidates = $false
    if ($script:Config.ac_id_mode -eq 'candidate') {
        Write-MonitorLog ('AC_ID_TRY 正在尝试 ac_id / Trying ac_id: ' + $script:Config.ac_id)
    }
    $IP = Get-PortalRouteIP
    $Selection = Get-PortalLoginChallenge $IP
    if (-not $Selection) {
        $script:StopAcIDCandidates = $true
        Write-MonitorLog 'CHALLENGE_FAILED 获取认证挑战值失败，下次检查时重试。 / Failed to obtain the authentication challenge; retry on the next check.'
        return $false
    }
    $Challenge = $Selection.Response
    $IP = $Selection.IP
    $Parameters = [SrunUserCrypto]::LoginParameters(
        [string]$script:Config.username, $script:Password, $IP,
        [string]$Challenge.challenge, [string]$script:Config.ac_id
    )
    $Result = Invoke-PortalRequest '/cgi-bin/srun_portal' $Parameters
    # The portal may return error=ok with an already-online success message.
    # That is never proof that the submitted password was checked.
    if ($Result.error -eq 'ok' -and [string]$Result.suc_msg -notmatch 'already_online') {
        Write-MonitorLog 'LOGIN_ACCEPTED 登录请求已接受，正在核实认证状态。 / Login request accepted; verifying authentication status.'
        if ($RequireUsername) {
            if ((Wait-NewCredentialConfirmation) -eq 'Verified') { Save-NetworkAcID; return $true }
            $script:CredentialConfirmationUnknown = $true
            return $false
        }
        $Verified = Invoke-PortalRequest '/cgi-bin/rad_user_info' @{}
        if ($Verified.error -eq 'ok') {
            Save-NetworkAcID
            Write-MonitorLog ('LOGIN_OK 自动登录已核实成功 / Automatic login verified; IP=' + $Verified.online_ip)
            return $true
        }
        Write-MonitorLog 'LOGIN_NOT_CONFIRMED 尚未确认认证成功，下次检查时重试。 / Authentication is not confirmed; retry on the next check.'
        return $false
    }
    $script:StopAcIDCandidates = Test-PermanentCredentialFailure $Result
    $Code = if ([string]$Result.suc_msg -match 'already_online') { [string]$Result.suc_msg } else { [string]$Result.error }
    $Code = Get-SafeVerificationStatusCode $Code
    if ($Code -in @('unknown_status','missing_status') -and [string]$Result.ecode -cmatch '\AE[0-9]{3,6}\z') {
        $Code = [string]$Result.ecode
    }
    $Retry = if ($script:Config.ac_id_mode -eq 'candidate') { '' } else { '；下次检查时重试。 / Retry on the next check.' }
    Write-MonitorLog ('LOGIN_FAILED 自动登录失败 / Automatic login failed; code=' + $Code + $Retry)
    return $false
}

function Read-ManualPortalAcID {
    while ($true) {
        $Answer = (Read-Host 'ac_id（无法自动识别，请输入） / ac_id (cannot detect automatically; enter it)').Trim()
        $ID = ConvertTo-PortalAcID $Answer
        if ($ID) {
            $script:Config.ac_id = $ID
            $script:Config.ac_id_mode = 'manual'
            Set-PortalNetworkKey
            $script:AcIDFallbackPending = $false
            return
        }
    }
}

function Test-PermanentCredentialFailure($Result) {
    foreach ($Field in @('error','res','ecode','error_msg','ploy_msg')) {
        $Value = [string]$Result.$Field
        if ($Value.Length -gt 512) { continue }
        if ($Value -cmatch '\A[ \t]*(E[0-9]{3,6})(?=\z|[ \t:：,，.()（）-])' -and
            $Matches[1] -in @('E2531','E2553','E2606','E5992')) { return $true }
        $Word = $Value.Trim() -replace '[_,. \t]', ''
        if ($Word -in @('PasswordError','UserNotExist','UserNotExists','UserDisabled')) { return $true }
    }
    return $false
}

function Invoke-AcIDFallbackLogin {
    $Previous = @{ID=$script:Config.ac_id; Mode=$script:Config.ac_id_mode; Key=$script:Config.ac_id_network_key}
    $Keep = $false
    try {
        foreach ($ID in @('1','8')) {
            $script:Config.ac_id = $ID
            $script:Config.ac_id_mode = 'candidate'
            Set-PortalNetworkKey
            if (Invoke-SelectedAcIDLogin -RequireUsername) {
                $script:Config.ac_id_mode = 'auto'
                $Keep = $true
                return $true
            }
            # An accepted but unconfirmed login is not followed by another login.
            if ($script:CredentialConfirmationUnknown) {
                $script:Config.ac_id_mode = 'auto'
                $Keep = $true
                return $false
            }
            if ($script:StopAcIDCandidates) { return $false }
        }
        Write-MonitorLog 'AC_ID_FAILED 未找到可用的 ac_id，下次检查时重试。 / No usable ac_id found; retry on the next check.'
        return $false
    } finally {
        if (-not $Keep) {
            $script:Config.ac_id = $Previous.ID
            $script:Config.ac_id_mode = $Previous.Mode
            $script:Config | Add-Member -MemberType NoteProperty -Name ac_id_network_key -Value $Previous.Key -Force
        }
    }
}

function Invoke-CredentialLogin([switch]$RequireUsername) {
    $script:CredentialConfirmationUnknown = $false
    $script:StopAcIDCandidates = $false
    if (Resolve-PortalAcID) { return (Invoke-SelectedAcIDLogin -RequireUsername:$RequireUsername) }
    return (Invoke-AcIDFallbackLogin)
}

function Test-NewCredentials([switch]$AllowDisconnect) {
    if (-not $script:AcIDFallbackPending) { return (Test-NewCredentialsCore -AllowDisconnect:$AllowDisconnect) }
    foreach ($ID in @('1','8')) {
        $script:Config.ac_id = $ID
        $script:Config.ac_id_mode = 'candidate'
        Set-PortalNetworkKey
        $script:StopAcIDCandidates = $false
        $Result = Test-NewCredentialsCore -AllowDisconnect:$AllowDisconnect
        if ($Result -eq 'DisconnectRequired') { return $Result }
        if ($Result -in @('Verified','Unknown')) {
            $script:AcIDFallbackPending = $false
            $script:Config.ac_id_mode = 'auto'
            return $Result
        }
        if ($script:StopAcIDCandidates) {
            $script:AcIDFallbackPending = $false
            $script:Config.ac_id = ''
            $script:Config.ac_id_mode = 'auto'
            return 'Failed'
        }
    }
    $script:AcIDFallbackPending = $false
    $script:Config.ac_id = ''
    $script:Config.ac_id_mode = 'auto'
    return 'AcIDRequired'
}

function Test-AndRestoreLogin {
    try {
        $script:PortalAdapter = $null
        $Status = Invoke-PortalRequest '/cgi-bin/rad_user_info' @{}
        if ($Status.error -eq 'ok') {
            Write-MonitorLog ('ONLINE 已认证 / Authenticated; IP=' + $Status.online_ip)
            return $true
        }
        Write-MonitorLog 'OFFLINE 未认证，正在登录 / Unauthenticated; logging in.'
        return (Invoke-CredentialLogin)
    } catch {
        # Never log exceptions containing authentication URLs or response bodies.
        Write-MonitorLog ('CHECK_FAILED 检查或登录失败 / Check or login failed; type=' + $_.Exception.GetType().Name + '；下次检查时重试。 / Retry on the next check.')
        return $false
    }
}

function Test-NewCredentialsCore([switch]$AllowDisconnect) {
    $script:CredentialConfirmationUnknown = $false
    try {
        $Status = Invoke-PortalRequest '/cgi-bin/rad_user_info' @{}
        if ($Status.error -eq 'ok') {
            if (-not $AllowDisconnect) {
                Write-MonitorLog 'VERIFY_ONLINE 当前已在线，新凭据尚未验证。 / Already authenticated; new credentials have not been verified.'
                return 'DisconnectRequired'
            }
            $LogoutParameters = @{action='logout'; ac_id=$script:Config.ac_id; ip=$Status.online_ip}
            if (-not $LogoutParameters.ip) { $LogoutParameters.ip = Get-PortalRouteIP }
            # Sign out the CURRENT account, never the candidate account.
            if ($Status.user_name) { $LogoutParameters.username = [string]$Status.user_name }
            Write-MonitorLog 'VERIFY_LOGOUT 正在注销当前校园网…… / Signing out of the current campus-network session...'
            $LogoutResult = Invoke-PortalRequest '/cgi-bin/srun_portal' $LogoutParameters
            if ($LogoutResult.error -notin @('ok', 'logout_ok')) {
                Write-MonitorLog 'VERIFY_LOGOUT_FAILED 注销失败，未验证新凭据。 / Sign-out failed; new credentials were not verified.'
                return 'Failed'
            }
            # MAC authentication or another client may immediately log in again.
            # Do not accept an existing session as validation.
            for ($Attempt = 0; $Attempt -lt 5; $Attempt++) {
                $Status = Invoke-PortalRequest '/cgi-bin/rad_user_info' @{}
                if ($Status.error -in @('not_online', 'not_online_error')) { break }
                if ($Status.error -ne 'ok') {
                    Write-MonitorLog 'VERIFY_STATE_UNKNOWN 无法确认当前认证状态，未验证新凭据。 / Cannot confirm authentication status; new credentials were not verified.'
                    return 'Failed'
                }
                if ($Attempt -lt 4) { Start-Sleep -Milliseconds 500 }
            }
        }
        if ($Status.error -notin @('not_online', 'not_online_error')) {
            Write-MonitorLog 'VERIFY_NOT_OFFLINE 未确认下线，未验证新凭据。 / Sign-out was not confirmed; new credentials were not verified.'
            return 'Failed'
        }
        if ($script:Config.ac_id_mode -eq 'candidate') { Set-PortalNetworkKey }
        Write-MonitorLog 'VERIFY_LOGIN 正在使用新凭据登录…… / Logging in with the new credentials...'
        if (Invoke-CredentialLogin -RequireUsername) {
            Write-MonitorLog 'CREDENTIALS_VALID 新凭据验证成功。 / New credentials verified.'
            return 'Verified'
        }
        if ($script:CredentialConfirmationUnknown) { return 'Unknown' }
        return 'Failed'
    } catch {
        $script:StopAcIDCandidates = $true
        Write-MonitorLog ('VERIFY_FAILED 新凭据验证未成功 / New credential verification did not succeed; type=' + $_.Exception.GetType().Name)
        return 'Failed'
    }
}

function Initialize-UserConfiguration {
    $script:Config = Get-Content -LiteralPath (Join-Path $DataDir 'config.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    $script:Interval = [int]$script:Config.check_interval_seconds
    if ($script:Interval -lt 15) { throw '检查间隔无效。 / Invalid check interval.' }
    $Encrypted = [Convert]::FromBase64String($script:Config.password_dpapi)
    $RawPassword = [Security.Cryptography.ProtectedData]::Unprotect($Encrypted, $null, [Security.Cryptography.DataProtectionScope]::CurrentUser)
    try { $script:Password = [Text.Encoding]::UTF8.GetString($RawPassword) } finally { [Array]::Clear($RawPassword, 0, $RawPassword.Length) }
}

try {
    Add-Type -AssemblyName System.Security
    if (-not ('SrunUserNetwork' -as [type])) { Add-Type -Path (Join-Path $PSScriptRoot 'network_win_link2user.cs') }
    if (-not ('SrunUserCrypto' -as [type])) { Add-Type -Path (Join-Path $PSScriptRoot 'crypto_win_link2user.cs') }
    if ($LibraryOnly) { return }
    Initialize-UserConfiguration
    Write-MonitorLog ('MONITOR_STARTED 监控已启动 / Monitor started; identity=' + [Security.Principal.WindowsIdentity]::GetCurrent().Name + '；检查间隔 / interval=' + $Interval + 's')
    if ($Once) {
        if (Test-AndRestoreLogin) { exit 0 } else { exit 1 }
    }
    while ($true) {
        $null = Test-AndRestoreLogin
        Start-Sleep -Seconds $Interval
    }
} catch {
    try { Write-MonitorLog ('START_FAILED 监控启动失败 / Monitor startup failed; type=' + $_.Exception.GetType().Name) } catch {}
    exit 1
}
