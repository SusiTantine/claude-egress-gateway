# Keep the fail-closed tunnel alive on 127.0.0.1:<LocalPort>.
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File .\watch-tunnel.ps1
#
# Put a shortcut in shell:startup to make it survive logon. sshd drops tunnels
# silently (sleep, NAT timeout, network switch). The loop rebuilds the port when
# it is gone. A port is treated as healthy only when its owner is ssh.exe *and*
# the command line contains the expected -L forward and host alias, so a foreign
# listener or a leftover forward for another host is never mistaken for ours.

[CmdletBinding(PositionalBinding = $false)]
param(
    [string]$SshHost  = 'claude-vps',
    [int]$LocalPort   = 7891,
    [int]$RemotePort  = 7890,
    [int]$IntervalSec = 20
)

$Forward = "127.0.0.1:{0}:127.0.0.1:{1}" -f $LocalPort, $RemotePort

if ($SshHost -notmatch '^(?!-)[A-Za-z0-9_.@-]+$') {
    throw "Unsafe -SshHost '$SshHost'."
}

# The owner check parses the raw command line into arguments and allows only the
# exact shape Start-Tunnel produces. Substring matching is not enough: it accepts
# `-L <forward> ... -o ProxyCommand=evil <host>`, which looks right but routes the
# tunnel somewhere else. Every token must be accounted for.
$AllowedSshOptionNames = @(
    'batchmode',
    'exitonforwardfailure',
    'connecttimeout',
    'serveraliveinterval',
    'serveralivecountmax',
    'tcpkeepalive'
)

function Split-CommandLine([string]$line) {
    # Windows command-line tokenizer for the quoting Start-Tunnel produces
    # (CommandLineToArgvW-compatible for that subset). Where it differs on
    # pathological quote/non-ASCII-space input it splits more, and every token
    # the allowlist accepts is whitespace-free, so the divergence is fail-closed.
    $tokens = New-Object System.Collections.Generic.List[string]
    $sb = New-Object System.Text.StringBuilder
    $inQuotes = $false
    $hasToken = $false
    $i = 0
    while ($i -lt $line.Length) {
        $ch = $line[$i]
        if ($ch -eq '\' -and $inQuotes) {
            $j = $i
            while ($j -lt $line.Length -and $line[$j] -eq '\') { $j++ }
            $count = $j - $i
            if ($j -lt $line.Length -and $line[$j] -eq '"') {
                [void]$sb.Append(('\' * [Math]::Floor($count / 2)))
                if ($count % 2 -eq 1) { [void]$sb.Append('"'); $j++ }
                $i = $j
                continue
            }
            [void]$sb.Append(('\' * $count))
            $i = $j
            continue
        }
        if ($ch -eq '"') {
            $inQuotes = -not $inQuotes
            $hasToken = $true
            $i++
            continue
        }
        if (-not $inQuotes -and [char]::IsWhiteSpace($ch)) {
            if ($hasToken) {
                $tokens.Add($sb.ToString())
                [void]$sb.Clear()
                $hasToken = $false
            }
            $i++
            continue
        }
        [void]$sb.Append($ch)
        $hasToken = $true
        $i++
    }
    if ($hasToken) { $tokens.Add($sb.ToString()) }
    return ,$tokens.ToArray()
}

function Test-TunnelCommandLine([string]$line) {
    # Accepts only: <ssh.exe> -N -L <Forward> (-o <allowed option>)* <SshHost>
    $tokens = Split-CommandLine $line
    if ($tokens.Count -lt 4) { return $false }
    if ($tokens[0] -ine $SshExe) { return $false }
    if ($tokens[$tokens.Count - 1] -cne $SshHost) { return $false }

    $hasNoCommand = $false
    $hasForward = $false
    $i = 1
    while ($i -lt $tokens.Count - 1) {
        $token = $tokens[$i]
        if ($token -ceq '-N') {
            if ($hasNoCommand) { return $false }
            $hasNoCommand = $true
            $i++
        } elseif ($token -ceq '-L') {
            if ($hasForward) { return $false }
            if ($i + 1 -ge $tokens.Count - 1) { return $false }
            if ($tokens[$i + 1] -cne $Forward) { return $false }
            $hasForward = $true
            $i += 2
        } elseif ($token -ceq '-o') {
            if ($i + 1 -ge $tokens.Count - 1) { return $false }
            $option = $tokens[$i + 1]
            # One directive only: ssh -o takes a single 'Keyword=value'. A value
            # containing whitespace could smuggle a second directive past the
            # name check (e.g. "BatchMode=yes -o ProxyCommand=evil").
            if ($option -match '\s' -or $option -notmatch '=') { return $false }
            $name = ($option -split '=', 2)[0].Trim().ToLowerInvariant()
            if ($AllowedSshOptionNames -notcontains $name) { return $false }
            $i += 2
        } else {
            return $false
        }
    }
    return ($hasNoCommand -and $hasForward)
}

# Resolve ssh.exe to an absolute path: CreateProcess searches the current
# directory first, so a planted ssh.exe could otherwise win.
$SshExe = Join-Path $env:WINDIR 'System32\OpenSSH\ssh.exe'
if (-not (Test-Path -LiteralPath $SshExe)) {
    $sshCmd = Get-Command ssh.exe -CommandType Application -ErrorAction SilentlyContinue |
              Select-Object -First 1
    if (-not $sshCmd) { throw 'ssh.exe not found.' }
    $SshExe = $sshCmd.Source
}

# One watcher per machine: the port is machine-wide, so a second watcher in
# another session would still fight this one. An abandoned mutex (the previous
# watcher crashed without releasing it) is safe to take over.
try {
    $mutex = [System.Threading.Mutex]::new($false, 'Global\ClaudeEgressWatcher')
} catch {
    Write-Warning 'Global mutex unavailable; falling back to a per-session mutex.'
    $mutex = [System.Threading.Mutex]::new($false, 'Local\ClaudeEgressWatcher')
}
$owned = $false
try {
    $owned = $mutex.WaitOne(0)
} catch [System.Threading.AbandonedMutexException] {
    $owned = $true
}
if (-not $owned) {
    throw "Another watch-tunnel.ps1 is already running."
}

function Test-Port([int]$p) {
    return [bool](Get-NetTCPConnection -LocalAddress '127.0.0.1' -LocalPort $p -State Listen -ErrorAction SilentlyContinue)
}

function Get-PortOwner([int]$p) {
    $conn = Get-NetTCPConnection -LocalAddress '127.0.0.1' -LocalPort $p -State Listen -ErrorAction SilentlyContinue |
            Select-Object -First 1
    if (-not $conn) { return $null }
    try {
        return Get-CimInstance Win32_Process -Filter "ProcessId=$($conn.OwningProcess)" -ErrorAction Stop
    } catch {
        return $null
    }
}

function Test-ExpectedTunnelOwner($owner) {
    if (-not $owner) { return $false }
    if ($owner.Name -ne 'ssh.exe') { return $false }
    if (-not $owner.ExecutablePath -or $owner.ExecutablePath -ine $SshExe) { return $false }
    if (-not $owner.CommandLine) { return $false }
    return (Test-TunnelCommandLine $owner.CommandLine)
}

function Get-ForwardingSsh {
    Get-CimInstance Win32_Process -Filter "Name='ssh.exe'" -ErrorAction SilentlyContinue |
        Where-Object {
            $_.CommandLine -and (Test-TunnelCommandLine $_.CommandLine)
        }
}

function ConvertTo-ArgLine([string[]]$items) {
    # Start-Process joins arguments with spaces. Quote only elements that need
    # it: quoting switches such as -N/-L/-o changes the raw CommandLine that
    # Test-ExpectedTunnelOwner reads back, so those tokens must stay unquoted.
    ($items | ForEach-Object {
        if ($_ -match '[\s"]') {
            '"' + ($_ -replace '"', '\"') + '"'
        } else {
            $_
        }
    }) -join ' '
}

# The exact argument vector Start-Tunnel launches. Kept at script scope so the
# self-test below serializes what is actually spawned, not a shorter sample: a
# future -o missing from $AllowedSshOptionNames must fail here rather than after
# ssh is already running.
$SshArgs = @(
    '-N',
    '-L', $Forward,
    '-o', 'BatchMode=yes',
    '-o', 'ExitOnForwardFailure=yes',
    '-o', 'ConnectTimeout=10',
    '-o', 'ServerAliveInterval=15',
    '-o', 'ServerAliveCountMax=4',
    '-o', 'TCPKeepAlive=yes',
    $SshHost
)

# Guard against the serializer and the owner check drifting apart again. The
# image path is quoted the way Win32 reports it in Win32_Process.CommandLine, so
# an ssh.exe under "C:\Program Files\..." still tokenizes as a single token.
$argLineSelfTest = '"' + $SshExe + '" ' + (ConvertTo-ArgLine $SshArgs)
if (-not (Test-TunnelCommandLine $argLineSelfTest)) {
    throw 'Internal error: the owner check does not accept the launcher command line.'
}

function Start-Tunnel {
    # Kill stale ssh processes for this exact forward: a hung connection would
    # otherwise accumulate one process per tick.
    Get-ForwardingSsh | ForEach-Object {
        try { Stop-Process -Id $_.ProcessId -Force -ErrorAction Stop } catch { }
    }

    Start-Process -FilePath $SshExe -WindowStyle Hidden -ArgumentList (ConvertTo-ArgLine $SshArgs)
    for ($i = 0; $i -lt 20; $i++) {
        Start-Sleep -Milliseconds 500
        if (Test-Port $LocalPort) { return $true }
    }
    return $false
}

Write-Host "Watching 127.0.0.1:$LocalPort (every ${IntervalSec}s). Ctrl+C to stop."

while ($true) {
    $stamp = Get-Date -Format 'HH:mm:ss'
    if (Test-Port $LocalPort) {
        $owner = Get-PortOwner $LocalPort
        if (Test-ExpectedTunnelOwner $owner) {
            # Healthy: our forward holds the port.
        } elseif (-not $owner) {
            Write-Warning "[$stamp] $LocalPort is listening but its owner cannot be identified - not touching it."
        } else {
            Write-Warning "[$stamp] $LocalPort is held by '$($owner.Name)' without the expected forward - not touching it."
        }
    } else {
        if (Start-Tunnel) {
            $owner = Get-PortOwner $LocalPort
            if (Test-ExpectedTunnelOwner $owner) {
                Write-Host "[$stamp] tunnel restarted"
            } else {
                Write-Warning "[$stamp] a listener appeared on $LocalPort but it is not the expected forward."
            }
        } else {
            Write-Host "[$stamp] restart failed, retrying next tick"
        }
    }
    Start-Sleep -Seconds $IntervalSec
}
